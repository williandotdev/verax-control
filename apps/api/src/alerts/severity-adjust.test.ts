import { describe, expect, it } from 'vitest';
import { containmentSignal } from './containment.js';
import type { FindingDraft } from './finding-draft.js';
import {
  adjustSeverity,
  isConsoleLoginSuccess,
  loginAfterFailuresSignal,
  outcomeSignals,
  type SeveritySignal,
} from './severity-adjust.js';
import type { WebEvidence } from '../weblogs/evidence.js';

const down = (strength: SeveritySignal['strength'] = 'strong'): SeveritySignal => ({
  code: 'waf_blocked',
  direction: 'down',
  strength,
  text: 'barrou',
});
const up = (strength: SeveritySignal['strength'] = 'strong'): SeveritySignal => ({
  code: 'login_after_failures',
  direction: 'up',
  strength,
  text: 'sucesso depois de falhas',
});

function draft(overrides: Partial<FindingDraft> = {}): FindingDraft {
  return {
    tenantId: '00000000-0000-7000-8000-000000000001',
    accountId: '111111111111',
    source: 'wazuh',
    sourceEventId: 'x',
    occurredAt: '2026-12-03T10:00:00.000Z',
    severity: 'high',
    ruleId: '80202',
    ruleLevel: 10,
    title: 'Teste',
    logSource: 'cloudtrail',
    eventName: null,
    region: null,
    resource: null,
    actorUser: null,
    actorType: null,
    accessKeyId: null,
    sourceIp: '198.51.100.1',
    mitreTactics: [],
    mitreTechniques: [],
    ...overrides,
  };
}

function evidence(
  overrides: Partial<WebEvidence> = {},
  counters: Partial<WebEvidence['counters']> = {},
): WebEvidence {
  return {
    version: 1,
    ruleId: '990402',
    windowFrom: '2026-12-03T10:00:00.000Z',
    windowTo: '2026-12-03T10:15:00.000Z',
    firstSeenAt: '2026-12-03T10:00:00.000Z',
    lastSeenAt: '2026-12-03T10:14:00.000Z',
    client: '198.51.100.1',
    clientClass: 'direct',
    host: null,
    route: null,
    routeKind: null,
    routeSemantics: null,
    counters: {
      requests: 120,
      blocked: 0,
      errors: 0,
      toolRequests: 0,
      probes: 120,
      distinctPaths: 40,
      attempts: 0,
      failures: 0,
      successes: 0,
      clients: 1,
      answered: 0,
      ...counters,
    },
    blockedPercent: 0,
    statuses: [
      { status: '404', count: 100 },
      { status: '403', count: 20 },
    ],
    probeFamilies: [],
    routes: [],
    clients: [],
    userAgents: { families: [], sample: null },
    samples: [],
    pointers: [],
    truncated: false,
    notes: [],
    ...overrides,
  };
}

describe('adjustSeverity', () => {
  it('sem sinal, nada muda e não há motivo', () => {
    expect(adjustSeverity('high', [], { logSource: 'waf' })).toEqual({
      severity: 'high',
      baseSeverity: 'high',
      reasons: [],
    });
  });

  it('um degrau para baixo e um para cima, no máximo; os dois juntos se anulam, com os motivos', () => {
    expect(adjustSeverity('critical', [down(), down()], { logSource: 'waf' }).severity).toBe('high');
    expect(adjustSeverity('low', [up()], { logSource: 'cloudtrail' }).severity).toBe('medium');
    const both = adjustSeverity('high', [down(), up()], { logSource: 'cloudtrail' });
    expect(both.severity).toBe('high');
    expect(both.reasons.map((reason) => reason.direction)).toEqual(['down', 'up']);
  });

  it('crítico só cai com sinal forte; o crítico do GuardDuty nunca; o alto do GuardDuty só com forte', () => {
    expect(adjustSeverity('critical', [down('weak')], { logSource: 'waf' })).toMatchObject({
      severity: 'critical',
      reasons: [{ direction: 'info' }],
    });
    expect(adjustSeverity('critical', [down()], { logSource: 'guardduty' }).severity).toBe('critical');
    expect(adjustSeverity('high', [down('weak')], { logSource: 'guardduty' }).severity).toBe('high');
    expect(adjustSeverity('high', [down()], { logSource: 'guardduty' }).severity).toBe('medium');
    expect(adjustSeverity('high', [down('weak')], { logSource: 'cloudtrail' }).severity).toBe('medium');
  });

  it('alerta num incidente nunca cai; baixo não cai; sinal fraco não leva a crítico', () => {
    expect(adjustSeverity('high', [down()], { logSource: 'waf', inIncident: true }).severity).toBe('high');
    expect(adjustSeverity('low', [down()], { logSource: 'waf' })).toMatchObject({
      severity: 'low',
      reasons: [{ direction: 'info' }],
    });
    expect(adjustSeverity('high', [up('weak')], { logSource: 'waf' }).severity).toBe('high');
    expect(adjustSeverity('medium', [up('weak')], { logSource: 'waf' }).severity).toBe('high');
    expect(adjustSeverity('high', [up()], { logSource: 'cloudtrail' }).severity).toBe('critical');
  });

  it('um motivo por código, os que mudaram primeiro, e o texto cortado', () => {
    const long: SeveritySignal = { ...down(), code: 'network_rejected', text: 'x'.repeat(500) };
    const info: SeveritySignal = { ...down(), direction: 'info', code: 'edge_mitigated' };
    const result = adjustSeverity('high', [info, down(), down(), long], { logSource: 'vpc_flow' });
    expect(result.reasons.map((reason) => reason.code)).toEqual([
      'waf_blocked',
      'network_rejected',
      'edge_mitigated',
    ]);
    expect(result.reasons[1]?.text).toHaveLength(200);
  });
});

describe('outcomeSignals', () => {
  it('WAF: BLOCK rebaixa (forte); COUNT e ALLOW elevam (fraco); outra ação não diz nada', () => {
    expect(outcomeSignals(draft({ logSource: 'waf', eventName: 'BLOCK:SQLi_BODY' }))).toEqual([
      expect.objectContaining({ code: 'waf_blocked', direction: 'down', strength: 'strong' }),
    ]);
    expect(outcomeSignals(draft({ logSource: 'waf', eventName: 'COUNT' }))).toEqual([
      expect.objectContaining({ code: 'waf_counted', direction: 'up', strength: 'weak' }),
    ]);
    expect(outcomeSignals(draft({ logSource: 'waf', eventName: 'CAPTCHA:x' }))).toEqual([]);
    expect(outcomeSignals(draft({ logSource: 'waf', eventName: 'block' }))).toEqual([]);
  });

  it('flow logs: só o REJECT', () => {
    expect(outcomeSignals(draft({ logSource: 'vpc_flow', eventName: 'REJECT' }))[0]?.code).toBe(
      'network_rejected',
    );
    expect(outcomeSignals(draft({ logSource: 'vpc_flow', eventName: 'ACCEPT' }))).toEqual([]);
  });

  it('ALB: sondagem sem nenhuma resposta 2xx é contida; com 2xx, não', () => {
    const contained = outcomeSignals(draft({ logSource: 'alb', ruleId: '990402', evidence: evidence() }));
    expect(contained).toEqual([
      expect.objectContaining({
        code: 'http_contained',
        direction: 'down',
        text: 'Nenhuma das 120 requisições teve resposta de sucesso (404: 100, 403: 20).',
      }),
    ]);
    const answered = evidence({
      statuses: [
        { status: '2xx', count: 3 },
        { status: '404', count: 117 },
      ],
    });
    expect(outcomeSignals(draft({ logSource: 'alb', ruleId: '990402', evidence: answered }))).toEqual([]);
  });

  it('ALB: força bruta limitada pela aplicação (429) é contida; com sucesso, eleva (fraco)', () => {
    const limited = evidence(
      {
        ruleId: '990405',
        statuses: [
          { status: '429', count: 30 },
          { status: '401', count: 20 },
        ],
      },
      { attempts: 50, failures: 50 },
    );
    expect(outcomeSignals(draft({ logSource: 'alb', ruleId: '990405', evidence: limited }))).toEqual([
      expect.objectContaining({ code: 'http_contained', direction: 'down' }),
    ]);
    const success = evidence(
      {
        ruleId: '990405',
        statuses: [
          { status: '401', count: 48 },
          { status: '2xx', count: 2 },
        ],
      },
      { attempts: 50, failures: 48, successes: 2 },
    );
    expect(outcomeSignals(draft({ logSource: 'alb', ruleId: '990405', evidence: success }))).toEqual([
      expect.objectContaining({ code: 'http_answered_sensitive', direction: 'up', strength: 'weak' }),
    ]);
  });

  it('ALB: o barrado pelo WAF que a regra já considerou só informa', () => {
    const held = evidence({ notes: ['held_by_waf'], statuses: [{ status: '2xx', count: 1 }] });
    expect(outcomeSignals(draft({ logSource: 'alb', ruleId: '990402', evidence: held }))).toEqual([
      expect.objectContaining({ code: 'waf_blocked', direction: 'info' }),
    ]);
  });

  it('Cloudflare: o mitigado na borda rebaixa; o desafio resolvido em massa eleva (fraco)', () => {
    expect(outcomeSignals(draft({ logSource: 'cloudflare_waf', ruleId: '990331' }))[0]).toMatchObject({
      code: 'edge_mitigated',
      direction: 'down',
    });
    expect(outcomeSignals(draft({ logSource: 'cloudflare_waf', ruleId: '990335' }))[0]).toMatchObject({
      direction: 'up',
      strength: 'weak',
    });
    expect(outcomeSignals(draft({ logSource: 'cloudflare_waf', ruleId: '990334' }))).toEqual([]);
  });

  it('as outras fontes não têm sinal de desfecho no próprio alerta', () => {
    expect(outcomeSignals(draft({ logSource: 'guardduty', eventName: 'BLOCK' }))).toEqual([]);
  });
});

describe('login depois de falhas', () => {
  it('só o login com sucesso no console, com IP', () => {
    expect(isConsoleLoginSuccess(draft({ ruleId: '100302' }))).toBe(true);
    expect(isConsoleLoginSuccess(draft({ ruleId: '100302', sourceIp: null }))).toBe(false);
    expect(isConsoleLoginSuccess(draft({ ruleId: '80254' }))).toBe(false);
  });

  it('a partir de 3 falhas ou de uma rajada', () => {
    expect(loginAfterFailuresSignal(2, 0)).toBeNull();
    expect(loginAfterFailuresSignal(12, 0)?.text).toBe(
      'Login no console depois de 12 falhas do mesmo IP na última hora.',
    );
    expect(loginAfterFailuresSignal(0, 1)?.text).toContain('rajada');
  });
});

describe('containmentSignal', () => {
  const at = new Date('2026-12-03T10:00:00.000Z');
  const blocked = { lookup: () => Promise.resolve({ blocked: true, list: 'bloqueados' }) };

  it('sem fonte, sem IP ou com texto que não é IP, nem pergunta', async () => {
    let asked = 0;
    const source = { lookup: () => ((asked += 1), Promise.resolve({ blocked: true, list: 'x' })) };
    expect(await containmentSignal(undefined, 't', '198.51.100.1', at)).toBeNull();
    expect(await containmentSignal(source, 't', null, at)).toBeNull();
    expect(await containmentSignal(source, 't', 'não-é-ip', at)).toBeNull();
    expect(asked).toBe(0);
  });

  it('bloqueado vira sinal fraco de baixa; liberado, nada; a falha da fonte, nada', async () => {
    expect(await containmentSignal(blocked, 't', '198.51.100.1', at)).toEqual({
      code: 'ip_contained',
      direction: 'down',
      strength: 'weak',
      text: 'O IP já está bloqueado no WAF (lista bloqueados).',
    });
    const allowed = { lookup: () => Promise.resolve({ blocked: false, list: 'liberados' }) };
    expect(await containmentSignal(allowed, 't', '198.51.100.1', at)).toBeNull();
    const failing = {
      lookup: () => Promise.reject(new Error('fora do ar')),
    };
    expect(await containmentSignal(failing, 't', '198.51.100.1', at)).toBeNull();
  });

  it('o nome da lista fora do formato não entra no texto', async () => {
    const odd = { lookup: () => Promise.resolve({ blocked: true, list: '<script>' }) };
    expect((await containmentSignal(odd, 't', '2001:db8::1', at))?.text).toBe(
      'O IP já está bloqueado no WAF.',
    );
  });
});
