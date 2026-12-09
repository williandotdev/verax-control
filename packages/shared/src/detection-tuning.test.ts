import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LOGIN_TUNING,
  detectionTuningListSchema,
  detectionTuningWafSignalSchema,
  detectionTuningWriteSchema,
  isDefaultLoginTuning,
  LOGIN_TUNING_GROUPS,
  LOGIN_TUNING_RULES,
  type LoginTuning,
  loginTuningEffects,
  loginTuningSchema,
  VISITOR_HEADER_PATTERN,
  visitorHeaderSchema,
} from './detection-tuning.js';

const tuned = (patch: Partial<{ [G in keyof LoginTuning]: Partial<LoginTuning[G]> }>): LoginTuning => ({
  failuresThenSuccess: { ...DEFAULT_LOGIN_TUNING.failuresThenSuccess, ...patch.failuresThenSuccess },
  bruteForce: { ...DEFAULT_LOGIN_TUNING.bruteForce, ...patch.bruteForce },
  distributed: { ...DEFAULT_LOGIN_TUNING.distributed, ...patch.distributed },
});

describe('parâmetros do caso de uso de login', () => {
  it('o padrão passa pelo schema e é o de sempre do motor', () => {
    expect(loginTuningSchema.parse(DEFAULT_LOGIN_TUNING)).toEqual(DEFAULT_LOGIN_TUNING);
    expect(DEFAULT_LOGIN_TUNING).toEqual({
      failuresThenSuccess: { failures: 10, windowMinutes: 60 },
      bruteForce: { failures: 20, windowMinutes: 15 },
      distributed: { failures: 500, clients: 30 },
    });
    expect(isDefaultLoginTuning(DEFAULT_LOGIN_TUNING)).toBe(true);
    expect(isDefaultLoginTuning(tuned({ bruteForce: { failures: 21 } }))).toBe(false);
  });

  it('cada parâmetro tem padrão dentro dos limites e no passo', () => {
    for (const group of LOGIN_TUNING_GROUPS) {
      for (const param of Object.values(LOGIN_TUNING_RULES[group].params) as {
        default: number;
        min: number;
        max: number;
        step: number;
      }[]) {
        expect(param.default).toBeGreaterThanOrEqual(param.min);
        expect(param.default).toBeLessThanOrEqual(param.max);
        expect(param.default % param.step).toBe(0);
      }
    }
  });

  it.each([
    ['falhas abaixo do mínimo', tuned({ failuresThenSuccess: { failures: 2 } })],
    ['falhas acima do máximo', tuned({ bruteForce: { failures: 1001 } })],
    ['janela fora do passo de 5 min', tuned({ failuresThenSuccess: { windowMinutes: 12 } })],
    ['janela além de 60 min', tuned({ bruteForce: { windowMinutes: 65 } })],
    ['janela de 0', tuned({ bruteForce: { windowMinutes: 0 } })],
    ['número quebrado', tuned({ distributed: { clients: 30.5 } })],
    ['poucos endereços na distribuída', tuned({ distributed: { clients: 4 } })],
  ])('recusa %s', (_name, values) => {
    expect(loginTuningSchema.safeParse(values).success).toBe(false);
  });

  it('recusa campo a mais e grupo faltando', () => {
    expect(loginTuningSchema.safeParse({ ...DEFAULT_LOGIN_TUNING, sameAccount: true }).success).toBe(false);
    const { distributed: _distributed, ...missing } = DEFAULT_LOGIN_TUNING;
    expect(loginTuningSchema.safeParse(missing).success).toBe(false);
    expect(
      detectionTuningWriteSchema.safeParse({ values: DEFAULT_LOGIN_TUNING, enabled: true, tenantId: 'x' })
        .success,
    ).toBe(false);
  });

  it('a frase do efeito diz o agrupamento e acompanha os valores', () => {
    const effects = loginTuningEffects(
      tuned({
        failuresThenSuccess: { failures: 5, windowMinutes: 10 },
        bruteForce: { failures: 30 },
        distributed: { failures: 800, clients: 40 },
      }),
    );
    expect(effects.failuresThenSuccess).toBe(
      'Dispara quando o mesmo endereço erra o login 5 vezes na mesma rota em até 10 min e depois entra. ' +
        'Falhas de endereços diferentes não se somam. Com 25 falhas ou mais, crítica.',
    );
    expect(effects.bruteForce).toContain('erra o login 30 vezes na mesma rota em 15 min');
    expect(effects.bruteForce).toContain('Com 150 ou mais, alta.');
    // O teto de cada endereço na distribuída é o limite da força bruta por endereço.
    expect(effects.distributed).toBe(
      'Dispara quando 40 endereços ou mais, cada um com até 30 falhas, somam 800 falhas de login na mesma rota em 15 min.',
    );
  });

  it('a lista do contrato', () => {
    const list = {
      items: [
        {
          scenarioId: 'SC-0002',
          effective: DEFAULT_LOGIN_TUNING,
          defaults: DEFAULT_LOGIN_TUNING,
          tuning: null,
          sourceOn: false,
        },
      ],
      canWrite: true,
    };
    expect(detectionTuningListSchema.parse(list)).toEqual(list);
    expect(
      detectionTuningListSchema.safeParse({ ...list, items: [{ ...list.items[0], scenarioId: 'SC-0001' }] })
        .success,
    ).toBe(false);
  });
});

describe('o cabeçalho do visitante (o sinal do WAF da 990406)', () => {
  it.each(['x-demo-visitor', 'x-device-id', 'visitor', 'a', 'x-1', 'a'.repeat(64)])('aceita %s', (name) => {
    expect(visitorHeaderSchema.safeParse(name).success).toBe(true);
  });

  // Tudo o que mudaria o texto da consulta do log do WAF (aspas, barra, pipe, colchete, quebra de linha) fica de fora.
  it.each([
    ['vazio', ''],
    ['maiúscula', 'X-Demo-Visitor'],
    ['espaço', 'x visitor'],
    ['aspas', 'x-visitor"id'],
    ['barra da regex', 'x-visitor/'],
    ['pipe da consulta', 'x|stats'],
    ['classe de caracteres', 'x-[a-z]'],
    ['quebra de linha', 'x-visitor\nid'],
    ['quebra de linha no fim', 'x-demo-visitor\n'],
    ['barra invertida', 'x\\d'],
    ['dois-pontos', 'x-visitor:id'],
    ['sublinhado', 'x_visitor'],
    ['ponto', 'x.visitor'],
    ['acento', 'x-visitante-é'],
    ['65 caracteres', 'a'.repeat(65)],
  ])('recusa %s', (_name, name) => {
    expect(visitorHeaderSchema.safeParse(name).success).toBe(false);
    expect(VISITOR_HEADER_PATTERN.test(name)).toBe(false);
  });

  it('a escrita aceita o cabeçalho opcional (ausente: fica o gravado; null: apaga)', () => {
    const body = { values: DEFAULT_LOGIN_TUNING, enabled: true };
    expect(detectionTuningWriteSchema.parse(body)).toEqual(body);
    expect(detectionTuningWriteSchema.parse({ ...body, visitorHeader: null })).toEqual({
      ...body,
      visitorHeader: null,
    });
    expect(detectionTuningWriteSchema.parse({ ...body, visitorHeader: 'x-demo-visitor' })).toEqual({
      ...body,
      visitorHeader: 'x-demo-visitor',
    });
    expect(detectionTuningWriteSchema.safeParse({ ...body, visitorHeader: 'X-Visitor' }).success).toBe(false);
  });

  it('o contrato do sinal do WAF', () => {
    const signal = {
      scenarioId: 'SC-0002',
      visitorHeader: 'x-demo-visitor',
      effectiveVisitorHeader: null,
      wafOn: true,
    };
    expect(detectionTuningWafSignalSchema.parse(signal)).toEqual(signal);
    expect(detectionTuningWafSignalSchema.safeParse({ ...signal, extra: 1 }).success).toBe(false);
    expect(
      detectionTuningWafSignalSchema.safeParse({ ...signal, effectiveVisitorHeader: 'a b' }).success,
    ).toBe(false);
  });
});
