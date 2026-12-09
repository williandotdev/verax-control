import { findingWebEvidenceSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import type { LoginSignalVerdict } from '../../waf-insights/login-signal.js';
import { WAF_SETTLE_MS } from '../../waf-insights/queries.js';
import type { WebFindingDraft } from '../draft.js';
import { sealEvidence, webEvidenceSchema } from '../evidence.js';
import type { WebRoute } from '../routes.js';
import {
  bucketsOf,
  confirmedDraft,
  LOGIN_CHECK_GRACE_MS,
  LOGIN_CHECK_MAX_SPAN_MS,
  LOGIN_CHECK_PAD_MS,
  needsLoginCheck,
  notesOf,
  parseHeldDraft,
  routeMatcher,
  scheduleOf,
} from './login-checks.js';

const FIRST = Date.parse('2026-12-09T15:00:00.000Z');
const LAST = FIRST + 20 * 60_000;
const iso = (ms: number): string => new Date(ms).toISOString();
const KEY = `aws/111111111111/alb:${'a'.repeat(40)}`;

/** Um achado da 990406 como o motor do ALB o monta (`draft.ts`), da conta de exemplo. */
function draft(overrides: Partial<WebFindingDraft> = {}): WebFindingDraft {
  const evidence = sealEvidence({
    version: 1,
    ruleId: '990406',
    windowFrom: iso(FIRST - 40 * 60_000),
    windowTo: iso(LAST + 5 * 60_000),
    firstSeenAt: iso(FIRST),
    lastSeenAt: iso(LAST),
    client: '198.51.100.7',
    clientClass: 'direct',
    host: 'loja.example.com',
    route: '/api/login',
    routeKind: 'login',
    routeSemantics: 'observed',
    counters: {
      requests: 14,
      blocked: 0,
      errors: 0,
      toolRequests: 0,
      probes: 0,
      distinctPaths: 1,
      attempts: 13,
      failures: 12,
      successes: 1,
      clients: 1,
      answered: 0,
    },
    blockedPercent: 0,
    statuses: [
      { status: '401', count: 12 },
      { status: '2xx', count: 1 },
    ],
    probeFamilies: [],
    routes: [{ path: '/api/login', count: 13 }],
    clients: [],
    userAgents: { families: [], sample: null },
    samples: [],
    pointers: [],
    truncated: false,
    notes: ['valid_account_possible'],
  });
  return {
    tenantId: '0193a0b2-0000-7000-8000-000000000001',
    accountId: '111111111111',
    source: 'aws',
    sourceEventId: KEY,
    occurredAt: iso(LAST),
    severity: 'high',
    ruleId: '990406',
    ruleLevel: 10,
    title: 'Falhas de login seguidas de sucesso (possível acesso indevido)',
    logSource: 'alb',
    eventName: '12 falhas de login e depois 1 sucesso na mesma rota, em 60 min',
    region: 'sa-east-1',
    resource: 'alb:app/loja/0123456789abcdef',
    actorUser: null,
    actorType: null,
    accessKeyId: null,
    sourceIp: '198.51.100.7',
    mitreTactics: ['Credential Access', 'Initial Access'],
    mitreTechniques: ['T1078', 'T1110'],
    recurrence: {
      lastSeenAt: '2026-12-09T15:00:00.000Z',
      chainKey: KEY,
      sourceEventId: `${KEY}@2026-12-09T15:00:00.000Z`,
    },
    evidence,
    correlation: { firstSeenAt: iso(FIRST), lastSeenAt: iso(LAST), keys: ['web:actor:198.51.100.7'] },
    ...overrides,
  };
}

const route = (overrides: Partial<WebRoute>): WebRoute => ({
  id: 'rota-1',
  host: null,
  method: 'POST',
  path: '/api/acesso',
  kind: 'login',
  failureCodes: [401],
  successCodes: [200],
  multiplier: 1,
  ...overrides,
});

describe('o que espera a conferência', () => {
  it('só a 990406 de um endereço numa rota', () => {
    expect(needsLoginCheck(draft())).toBe(true);
    expect(needsLoginCheck(draft({ ruleId: '990405' }))).toBe(false);
    const noClient = draft();
    expect(needsLoginCheck({ ...noClient, evidence: { ...noClient.evidence, client: null } })).toBe(false);
    expect(needsLoginCheck({ ...noClient, evidence: { ...noClient.evidence, route: null } })).toBe(false);
  });

  it('pronto quando o log do WAF do período chegou; o prazo conta da gravação', () => {
    const range = { fromMs: FIRST, toMs: LAST };
    const ready = LAST + LOGIN_CHECK_PAD_MS + WAF_SETTLE_MS;
    expect(scheduleOf(range, new Date(LAST + 5 * 60_000))).toEqual({
      readyAt: new Date(ready),
      deadlineAt: new Date(ready + LOGIN_CHECK_GRACE_MS),
    });
    // O atraso lido de uma vez (horas depois): pronto já, e com o prazo inteiro a partir de agora.
    const later = LAST + 6 * 3_600_000;
    expect(scheduleOf(range, new Date(later))).toEqual({
      readyAt: new Date(ready),
      deadlineAt: new Date(later + LOGIN_CHECK_GRACE_MS),
    });
  });

  it('o achado guardado volta igual; fora do formato, não volta', () => {
    const held = draft();
    expect(parseHeldDraft(JSON.parse(JSON.stringify(held)))).toEqual(held);
    expect(parseHeldDraft({ ...held, ruleId: '990405' })).toBeNull();
    expect(parseHeldDraft({ ...held, extra: true })).toBeNull();
    expect(parseHeldDraft({ ...held, evidence: { ...held.evidence, route: '/api/<script>' } })).toBeNull();
    expect(parseHeldDraft(null)).toBeNull();
  });

  it('os achados em grupos de até 2 h, uma consulta por grupo', () => {
    const at = (fromMinute: number, toMinute: number) => ({
      range: { fromMs: FIRST + fromMinute * 60_000, toMs: FIRST + toMinute * 60_000 },
    });
    const items = [at(0, 20), at(5, 30), at(100, 115), at(130, 140), at(400, 410)];
    const buckets = bucketsOf(items);
    expect(buckets.map((bucket) => bucket.length)).toEqual([3, 1, 1]);
    for (const bucket of buckets) {
      const from = Math.min(...bucket.map((item) => item.range.fromMs));
      const to = Math.max(...bucket.map((item) => item.range.toMs));
      expect(to - from).toBeLessThanOrEqual(LOGIN_CHECK_MAX_SPAN_MS);
    }
  });
});

describe('a rota do achado no log do WAF', () => {
  it('sem configuração: o mesmo rótulo que a contagem do ALB, num POST ou PUT', () => {
    const matches = routeMatcher('/api/login', []);
    expect(matches('POST', '/api/login')).toBe(true);
    expect(matches('PUT', '/api/login/')).toBe(true);
    // Abaixo do segmento de login é a mesma rota (trocar o fim não espalha); a recuperação de senha tem a dela.
    expect(matches('POST', '/api/login/callback')).toBe(true);
    expect(matches('POST', '/api/login/reset-password')).toBe(false);
    expect(matches('PATCH', '/api/login')).toBe(false);
    expect(matches('POST', '/api/v2/login')).toBe(false);
    expect(matches('POST', '/login')).toBe(false);
  });

  it('declarada pelo cliente: o método e os segmentos dela, com o `*`', () => {
    const matches = routeMatcher('/api/acesso', [route({})]);
    expect(matches('POST', '/api/acesso')).toBe(true);
    expect(matches('PUT', '/api/acesso')).toBe(false);
    const wild = routeMatcher('/api/*/acesso', [route({ path: '/api/*/acesso', method: 'ANY' })]);
    expect(wild('PATCH', '/api/0/acesso')).toBe(true);
    expect(wild('POST', '/api/0/1/acesso')).toBe(false);
    // A declarada que diz "não é login" não vale como a rota do achado.
    const ignored = routeMatcher('/api/login', [
      route({ path: '/api/login', kind: 'ignore', method: 'PUT' }),
    ]);
    expect(ignored('POST', '/api/login')).toBe(true);
  });
});

describe('o alerta confirmado', () => {
  const signal = (withoutHeader: number, toolJa4: boolean): LoginSignalVerdict => ({
    kind: 'signal',
    logins: 13,
    withoutHeader,
    toolJa4,
  });

  it('as notas do sinal, e a de sem conferência; nenhuma no limpo', () => {
    expect(notesOf(signal(12, false))).toEqual(['waf_no_visitor_header']);
    expect(notesOf(signal(0, true))).toEqual(['waf_tool_ja4']);
    expect(notesOf(signal(3, true))).toEqual(['waf_no_visitor_header', 'waf_tool_ja4']);
    expect(notesOf({ kind: 'unknown', reason: 'no_logins' })).toEqual(['waf_unchecked']);
    expect(notesOf({ kind: 'clean', logins: 13 })).toEqual([]);
  });

  it('a evidência leva a nota (no schema do nó e no do painel) e o nome do evento diz o sinal', () => {
    const held = draft();
    const header = confirmedDraft(held, ['waf_no_visitor_header']);
    expect(header.evidence.notes).toEqual(['valid_account_possible', 'waf_no_visitor_header']);
    expect(header.eventName).toBe(
      '12 falhas de login e depois 1 sucesso na mesma rota, em 60 min, confirmadas no log do WAF: logins sem o cabeçalho do visitante',
    );
    const both = confirmedDraft(held, ['waf_no_visitor_header', 'waf_tool_ja4']);
    expect(both.eventName).toContain('sem o cabeçalho do visitante e com impressão TLS de ferramenta');
    expect(confirmedDraft(held, ['waf_tool_ja4']).eventName).toMatch(/impressão TLS de ferramenta$/);
    // Sem conferência: só a nota; o nome fica.
    const unchecked = confirmedDraft(held, ['waf_unchecked']);
    expect(unchecked.eventName).toBe(held.eventName);
    expect(unchecked.evidence.notes).toContain('waf_unchecked');
    for (const finding of [header, both, unchecked]) {
      expect(webEvidenceSchema.safeParse(finding.evidence).success).toBe(true);
      expect(findingWebEvidenceSchema.safeParse(finding.evidence).success).toBe(true);
      // Nem o valor do cabeçalho, nem a impressão: só as notas.
      expect(JSON.stringify(finding.evidence)).not.toMatch(/[tq]1\dd\d{4}|demo-visitor/i);
    }
    // A chave e o resto do achado não mudam: a atualização cai no mesmo alerta.
    expect(both).toMatchObject({ sourceEventId: KEY, recurrence: held.recurrence, severity: 'high' });
    expect(confirmedDraft(held, [])).toBe(held);
  });

  it('o nome do evento continua no teto de 256', () => {
    const long = confirmedDraft(draft({ eventName: 'x'.repeat(250) }), ['waf_no_visitor_header']);
    expect(long.eventName).toHaveLength(256);
  });
});
