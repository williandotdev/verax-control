import { DEFAULT_LOGIN_TUNING, DETECTION_AI_CONTEXT_LIMITS, detectionAiScenarioSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { paramsOf, ruleSpecSummary, sampleOf } from './context.js';

/** Uma evidência do motor do ALB (versão 1), com dados fictícios das faixas de documentação. */
const evidence = (extra: Record<string, unknown> = {}) => ({
  version: 1,
  ruleId: '990405',
  windowFrom: '2026-12-09T11:00:00.000Z',
  windowTo: '2026-12-09T11:15:00.000Z',
  firstSeenAt: '2026-12-09T11:00:00.000Z',
  lastSeenAt: '2026-12-09T11:14:00.000Z',
  client: '203.0.113.7',
  clientClass: null,
  host: 'loja.exemplo.com.br',
  route: '/entrar',
  routeKind: 'login',
  routeSemantics: null,
  counters: {
    requests: 120,
    blocked: 0,
    errors: 100,
    toolRequests: 0,
    probes: 0,
    distinctPaths: 1,
    attempts: 120,
    failures: 100,
    successes: 0,
    clients: 1,
    answered: 120,
  },
  blockedPercent: 0,
  statuses: [{ status: '401', count: 100 }],
  probeFamilies: [],
  routes: [{ path: '/entrar', count: 120 }],
  clients: [{ client: '203.0.113.7', requests: 120, count: 100 }],
  userAgents: { families: ['curl'], sample: 'curl/8.0' },
  samples: [{ at: '2026-12-09T11:01:00.000Z', method: 'POST', path: '/entrar', status: 401, bytes: 120 }],
  pointers: [
    {
      objectKey: 'AWSLogs/111111111111/elasticloadbalancing/arquivo.log.gz',
      minute: '2026-12-09T11:01:00.000Z',
    },
  ],
  truncated: false,
  notes: [],
  ...extra,
});

describe('o contexto que vai à IA', () => {
  it('a amostra é a evidência mascarada sem os ponteiros para o bucket do cliente, com teto', () => {
    const text = sampleOf(evidence());
    expect(text).not.toBeNull();
    expect(text).not.toContain('AWSLogs');
    expect(text).not.toContain('111111111111');
    expect(text).toContain('/entrar');
    expect(text?.length).toBeLessThanOrEqual(DETECTION_AI_CONTEXT_LIMITS.sampleLength);
    // Fora do contrato da evidência (um campo a mais, como o log bruto), nada vai.
    expect(sampleOf({ ...evidence(), raw: 'GET /entrar?senha=x' })).toBeNull();
  });

  it('a amostra grande perde as listas antes de ser cortada', () => {
    const many = Array.from({ length: 20 }, (_, index) => ({
      client: `203.0.113.${index + 1}`,
      requests: 10,
      count: 5,
    }));
    const text = sampleOf(evidence({ clients: many }));
    expect(text?.length).toBeLessThanOrEqual(DETECTION_AI_CONTEXT_LIMITS.sampleLength);
    expect(text).not.toContain('203.0.113.20');
  });

  it('os parâmetros saem do contrato, com o valor de agora, o padrão, os limites e o passo no rótulo', () => {
    const params = paramsOf({
      ...DEFAULT_LOGIN_TUNING,
      bruteForce: { ...DEFAULT_LOGIN_TUNING.bruteForce, failures: 40 },
    });
    expect(params.find((param) => param.group === 'bruteForce' && param.param === 'failures')).toMatchObject({
      value: 40,
      default: DEFAULT_LOGIN_TUNING.bruteForce.failures,
      min: 3,
    });
    expect(params.find((param) => param.param === 'windowMinutes')?.label).toContain('múltiplo de 5');
    expect(
      detectionAiScenarioSchema.safeParse({
        id: 'SC-0002',
        title: 'Força bruta',
        summary: 'x',
        tunable: true,
        enabled: true,
        params,
      }).success,
    ).toBe(true);
  });

  it('a regra exclusiva em uma linha, sem os valores das listas', () => {
    expect(
      ruleSpecSummary('route_rate', {
        specVersion: 1,
        sourceId: null,
        host: null,
        path: '/entrar',
        methods: ['POST'],
        statusClasses: ['4xx'],
        userAgents: [],
        key: 'client',
        threshold: 30,
        windowMinutes: 5,
        allowListIds: [],
      }),
    ).toBe('rota /entrar; métodos POST; status 4xx; 30 em 5 min por endereço');
    expect(ruleSpecSummary('ioc_match', { nada: 1 })).toBe('configuração fora do formato');
  });
});
