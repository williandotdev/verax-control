import { DEFAULT_LOGIN_TUNING, type LoginTuning } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { Harness, type LineSpec, SLOT, T0, times } from '../../test/support/alb-lines.js';
import type { WebFindingDraft } from './draft.js';
import type { WebRuleId } from './rules.js';

/**
 * Os parâmetros do caso de uso de login (`@verax/shared` `detection-tuning.ts`) no motor: o limite e a janela da 990405 e
 * da 990406, as falhas e os endereços da 990407 e o teto de cada endereço nela (o limite da 990405). Sem ajuste, o padrão,
 * que é o de sempre; os multiplicadores continuam valendo por cima.
 */
const ATTACKER = '198.51.100.7';

type Patch = Partial<{ [G in keyof LoginTuning]: Partial<LoginTuning[G]> }>;
const tuned = (patch: Patch): LoginTuning => ({
  failuresThenSuccess: { ...DEFAULT_LOGIN_TUNING.failuresThenSuccess, ...patch.failuresThenSuccess },
  bruteForce: { ...DEFAULT_LOGIN_TUNING.bruteForce, ...patch.bruteForce },
  distributed: { ...DEFAULT_LOGIN_TUNING.distributed, ...patch.distributed },
});

const login = (client: string, status: number, time?: number): LineSpec => ({
  client,
  method: 'POST',
  path: '/login',
  status,
  ...(time !== undefined && { time }),
});

/** Cada item é um slot: o último termina em T0. */
function drafts(
  slots: readonly (readonly LineSpec[])[],
  login?: LoginTuning,
  multiplier?: number,
): WebFindingDraft[] {
  const harness = new Harness();
  slots.forEach((lines, i) => harness.feed(lines, T0 - (slots.length - 1 - i) * SLOT, T0));
  return harness.evaluate(T0 + 60_000, {
    ...(login !== undefined && { login }),
    ...(multiplier !== undefined && { multiplier }),
  }).drafts;
}
const of = (list: readonly WebFindingDraft[], rule: WebRuleId) =>
  list.filter((draft) => draft.ruleId === rule);
const levels = (list: readonly WebFindingDraft[], rule: WebRuleId): number[] =>
  of(list, rule).map((draft) => draft.ruleLevel);

/** `count` falhas no slot que termina em `end`, e o sucesso 1 min antes do fim do slot de T0. */
const fails = (count: number, end = T0): LineSpec[] =>
  times(count, () => login(ATTACKER, 401, end - 4 * 60_000));
const success = (): LineSpec => login(ATTACKER, 302, T0 - 60_000);

describe('parâmetros do caso de uso de login no motor', () => {
  it('sem ajuste, o padrão; e o padrão passado de propósito dá o mesmo', () => {
    const lines = [[...fails(10), success(), ...times(20, () => login('198.51.100.8', 401))]];
    const none = drafts(lines).map((draft) => `${draft.ruleId}:${draft.ruleLevel}`);
    expect(none).toEqual(expect.arrayContaining(['990406:10', '990405:7']));
    expect(drafts(lines, DEFAULT_LOGIN_TUNING).map((draft) => `${draft.ruleId}:${draft.ruleLevel}`)).toEqual(
      none,
    );
  });

  describe('990406 falhas seguidas de sucesso', () => {
    const five = tuned({ failuresThenSuccess: { failures: 5 } });

    it.each([
      [4, []],
      [5, [10]],
      [24, [10]],
      [25, [12]],
    ])('com o limite de 5: %i falhas e um sucesso', (count, expected) => {
      expect(levels(drafts([[...fails(count), success()]], five), '990406')).toEqual(expected);
    });

    it('com o limite de 20, as 10 falhas do padrão não bastam', () => {
      const lines = [[...fails(10), success()]];
      expect(levels(drafts(lines), '990406')).toEqual([10]);
      expect(levels(drafts(lines, tuned({ failuresThenSuccess: { failures: 20 } })), '990406')).toEqual([]);
    });

    /** Uma falha por slot, devagar, nos `count` slots até o de T0, e o sucesso no de T0. */
    const slow = (count: number): LineSpec[][] =>
      times(count, (i) =>
        i === count - 1 ? [...fails(1), success()] : fails(1, T0 - (count - 1 - i) * SLOT),
      );

    it('a janela: só as falhas dentro dela somam', () => {
      // 8 falhas em 40 min: com a janela de 30 min, 6 delas contam.
      const window = (minutes: number, failures: number) =>
        levels(
          drafts(slow(8), tuned({ failuresThenSuccess: { failures, windowMinutes: minutes } })),
          '990406',
        );
      expect(window(30, 6)).toEqual([10]);
      expect(window(30, 7)).toEqual([]);
      expect(window(60, 8)).toEqual([10]);
      expect(window(20, 5)).toEqual([]);
      expect(window(20, 4)).toEqual([10]);
    });

    it('o evento e a evidência dizem a janela do caso de uso', () => {
      const [draft] = of(
        drafts(slow(8), tuned({ failuresThenSuccess: { failures: 6, windowMinutes: 30 } })),
        '990406',
      );
      expect(draft?.eventName).toContain('em 30 min');
      const from = new Date(draft?.evidence.windowFrom ?? 0).getTime();
      const to = new Date(draft?.evidence.windowTo ?? 0).getTime();
      expect(to - from).toBe(30 * 60_000);
    });

    it('falhas de endereços diferentes não se somam', () => {
      const spread = times(30, (i) => login(`198.51.100.${i + 10}`, 401, T0 - 4 * 60_000));
      const lines = [[...spread, ...times(30, (i) => login(`198.51.100.${i + 10}`, 302, T0 - 60_000))]];
      expect(levels(drafts(lines, tuned({ failuresThenSuccess: { failures: 3 } })), '990406')).toEqual([]);
    });
  });

  describe('990405 força bruta por um mesmo endereço', () => {
    it.each([
      [7, []],
      [8, [7]],
      [39, [7]],
      [40, [10]],
    ])('com o limite de 8: %i falhas', (count, expected) => {
      const lines = [times(count, () => login(ATTACKER, 401))];
      expect(levels(drafts(lines, tuned({ bruteForce: { failures: 8 } })), '990405')).toEqual(expected);
    });

    it('a janela: 2 falhas por slot em 60 min passam pela de 15 min e não pela de 60', () => {
      const lines = times(12, () => times(2, () => login(ATTACKER, 401)));
      expect(levels(drafts(lines), '990405')).toEqual([]);
      const wide = drafts(lines, tuned({ bruteForce: { windowMinutes: 60 } }));
      expect(levels(wide, '990405')).toEqual([7]);
      expect(of(wide, '990405')[0]?.eventName).toContain('em 60 min');
    });

    it('os multiplicadores valem por cima do limite ajustado', () => {
      const at = (count: number) =>
        levels(
          drafts([times(count, () => login(ATTACKER, 401))], tuned({ bruteForce: { failures: 10 } }), 2),
          '990405',
        );
      expect(at(19)).toEqual([]);
      expect(at(20)).toEqual([7]);
    });
  });

  describe('990407 força bruta distribuída', () => {
    /** `clients` endereços, com `each` falhas cada um. */
    const spread = (clients: number, each: number) =>
      times(clients * each, (i) => login(`192.0.2.${(i % clients) + 1}`, 401));

    it('as falhas somadas e os endereços', () => {
      const small = tuned({ distributed: { failures: 100, clients: 10 } });
      expect(levels(drafts([spread(10, 10)], small), '990407')).toEqual([10]);
      expect(levels(drafts([spread(10, 10).slice(1)], small), '990407')).toEqual([]);
      expect(levels(drafts([spread(9, 12)], small), '990407')).toEqual([]);
      expect(levels(drafts([spread(10, 10)]), '990407')).toEqual([]);
    });

    it('o teto de cada endereço é o limite da força bruta por endereço', () => {
      expect(levels(drafts([spread(30, 25)]), '990407')).toEqual([]);
      const [draft] = of(drafts([spread(30, 25)], tuned({ bruteForce: { failures: 30 } })), '990407');
      expect(draft?.ruleLevel).toBe(10);
      expect(draft?.eventName).toContain('até 30 cada um');
    });
  });
});
