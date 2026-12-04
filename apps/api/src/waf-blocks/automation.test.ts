import { describe, expect, it } from 'vitest';
import {
  type AutomationInput,
  canaryVerdict,
  CircuitBreaker,
  decideAutomation,
  nextMode,
  promotionStatus,
  WAF_AUTOMATION_DEFAULTS,
} from './automation.js';

const NOW = new Date('2026-12-03T12:00:00.000Z');
const MINUTE = 60_000;

const input = (overrides: Partial<AutomationInput> = {}): AutomationInput => ({
  mode: 'block',
  ruleId: '990405',
  attempts: 400,
  threshold: 100,
  directClient: true,
  guardsPass: true,
  sharedSuspected: false,
  canaryAvailable: true,
  ...overrides,
});

describe('degraus automáticos (motor, desligado)', () => {
  it('desligado não faz nada; sombra só registra', () => {
    expect(decideAutomation(input({ mode: 'off' }), new CircuitBreaker(), NOW)).toEqual({
      action: 'none',
      reason: 'off',
    });
    expect(decideAutomation(input({ mode: 'shadow' }), new CircuitBreaker(), NOW)).toEqual({
      action: 'shadow',
      reason: 'shadow',
    });
  });

  it('só a força bruta por IP no login, com o dobro do limiar, cliente direto, sem compartilhado e com canário', () => {
    const breaker = new CircuitBreaker();
    expect(decideAutomation(input(), breaker, NOW)).toEqual({ action: 'block', reason: 'automatic' });
    expect(decideAutomation(input({ mode: 'challenge' }), breaker, NOW).action).toBe('challenge');
    expect(decideAutomation(input({ ruleId: '990407' }), breaker, NOW)).toMatchObject({
      reason: 'not_eligible',
    });
    expect(decideAutomation(input({ ruleId: '990402' }), breaker, NOW)).toMatchObject({
      reason: 'not_eligible',
    });
    expect(decideAutomation(input({ directClient: false }), breaker, NOW)).toMatchObject({
      reason: 'not_eligible',
    });
    expect(decideAutomation(input({ attempts: 199 }), breaker, NOW)).toMatchObject({
      reason: 'below_threshold',
    });
    expect(decideAutomation(input({ threshold: 0 }), breaker, NOW)).toMatchObject({
      reason: 'below_threshold',
    });
    expect(decideAutomation(input({ sharedSuspected: true }), breaker, NOW)).toMatchObject({
      reason: 'shared',
    });
    expect(decideAutomation(input({ guardsPass: false }), breaker, NOW)).toMatchObject({ reason: 'guards' });
    // Sem os dados do ALB para o canário, o automático fica em sombra.
    expect(decideAutomation(input({ canaryAvailable: false }), breaker, NOW)).toMatchObject({
      action: 'shadow',
      reason: 'no_canary',
    });
  });

  it('um bug de detecção dispara 1.000 bloqueios: o disjuntor segura no teto e só volta com ação humana', () => {
    const breaker = new CircuitBreaker();
    const verdicts = Array.from({ length: 1000 }, (_, index) =>
      decideAutomation(input(), breaker, new Date(NOW.getTime() + index * 1000)),
    );
    const blocked = verdicts.filter((verdict) => verdict.action === 'block');
    expect(blocked).toHaveLength(WAF_AUTOMATION_DEFAULTS.maxPerHour);
    expect(verdicts[WAF_AUTOMATION_DEFAULTS.maxPerHour]).toEqual({
      action: 'refused',
      reason: 'breaker_tripped',
    });
    expect(
      verdicts.slice(WAF_AUTOMATION_DEFAULTS.maxPerHour + 1).every((v) => v.reason === 'breaker_open'),
    ).toBe(true);
    expect(breaker.openedAt).not.toBeNull();
    // Uma hora depois, continua aberto: a janela não fecha o disjuntor sozinha.
    expect(decideAutomation(input(), breaker, new Date(NOW.getTime() + 2 * 60 * MINUTE)).action).toBe(
      'refused',
    );
    breaker.reset();
    expect(decideAutomation(input(), breaker, new Date(NOW.getTime() + 2 * 60 * MINUTE)).action).toBe(
      'block',
    );
  });

  it('a janela do disjuntor desliza: ações de mais de uma hora não contam', () => {
    const breaker = new CircuitBreaker(2);
    expect(breaker.admit(NOW)).toBe('admitted');
    expect(breaker.admit(new Date(NOW.getTime() + 30 * MINUTE))).toBe('admitted');
    // A primeira saiu da janela: cabe mais uma.
    expect(breaker.admit(new Date(NOW.getTime() + 61 * MINUTE))).toBe('admitted');
    expect(breaker.admit(new Date(NOW.getTime() + 62 * MINUTE))).toBe('tripped');
    expect(() => new CircuitBreaker(0)).toThrow(RangeError);
    // O canário abre por fora.
    const other = new CircuitBreaker();
    other.trip(NOW);
    expect(other.admit(NOW)).toBe('open');
  });

  it('o canário: a queda das respostas 2xx acima do limite desfaz a leva; sem volume, não decide', () => {
    expect(canaryVerdict({ requests: 1000, ok: 900 }, { requests: 950, ok: 850 })).toMatchObject({
      verdict: 'healthy',
    });
    expect(canaryVerdict({ requests: 1000, ok: 900 }, { requests: 500, ok: 400 })).toMatchObject({
      verdict: 'rollback',
    });
    expect(canaryVerdict({ requests: 100, ok: 90 }, { requests: 0, ok: 0 })).toEqual({
      verdict: 'insufficient',
      drop: 0,
    });
    expect(canaryVerdict({ requests: 1000, ok: 0 }, { requests: 1000, ok: 0 })).toMatchObject({
      verdict: 'insufficient',
    });
    // Mais respostas boas depois não é queda.
    expect(canaryVerdict({ requests: 1000, ok: 500 }, { requests: 2000, ok: 1500 })).toEqual({
      verdict: 'healthy',
      drop: 0,
    });
  });

  it('a promoção pede 7 dias no degrau sem falso positivo, sem canário e sem disjuntor', () => {
    const since = new Date(NOW.getTime() - 8 * 24 * 60 * MINUTE);
    const clean = { since, falsePositives: 0, canaryRollbacks: 0, breakerTrips: 0 };
    expect(promotionStatus(clean, NOW)).toEqual({ eligible: true, daysInStep: 8, blockers: [] });
    expect(
      promotionStatus({ ...clean, since: new Date(NOW.getTime() - 3 * 24 * 60 * MINUTE) }, NOW),
    ).toMatchObject({
      eligible: false,
      blockers: ['3 de 7 dias no degrau'],
    });
    expect(promotionStatus({ ...clean, falsePositives: 1, breakerTrips: 1 }, NOW).blockers).toHaveLength(2);
    expect(nextMode('off')).toBe('shadow');
    expect(nextMode('shadow')).toBe('challenge');
    expect(nextMode('challenge')).toBe('block');
    expect(nextMode('block')).toBeNull();
  });
});
