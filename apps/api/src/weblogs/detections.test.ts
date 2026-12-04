import { describe, expect, it } from 'vitest';
import { Harness, type LineSpec, SLOT, T0, times } from '../../test/support/alb-lines.js';
import { compileDetections, type DetectionRuleRow, detectionsForSource } from '../detection-rules/compile.js';
import { IpIndex } from '../detection-rules/ip-index.js';
import { DETECTION_UA_FAMILIES } from '@verax/shared';
import { DEFAULT_LIMITS } from './limits.js';
import { UA_FAMILIES } from './user-agent.js';
import { compileRouteGlob, matchesRouteGlob } from './routes.js';
import { webEvidenceSchema } from './evidence.js';

const MINUTE = 60_000;
const ATTACKER = '198.51.100.7';
const RULE = '0193b7a4-6f1c-7a00-8000-0000000000a1';
const IOC_RULE = '0193b7a4-6f1c-7a00-8000-0000000000a2';
const ALLOW = '0193b7a4-6f1c-7a00-8000-0000000000b1';
const IOCS = '0193b7a4-6f1c-7a00-8000-0000000000b2';
const SOURCE = '0193b7a4-6f1c-7a00-8000-0000000000c1';
const NOW = new Date(T0);

const rateRow = (
  spec: Record<string, unknown> = {},
  extra: Partial<DetectionRuleRow> = {},
): DetectionRuleRow => ({
  id: RULE,
  kind: 'route_rate',
  name: 'Consulta pública',
  spec: {
    specVersion: 1,
    sourceId: null,
    host: null,
    path: '/api/v2/lookup',
    methods: ['GET'],
    statusClasses: [],
    userAgents: [],
    key: 'client',
    threshold: 30,
    windowMinutes: 1,
    allowListIds: [],
    ...spec,
  },
  level: 10,
  mitre: 'T1499.002',
  mode: 'alert',
  observeUntil: null,
  ...extra,
});
const iocRow = (extra: Partial<DetectionRuleRow> = {}): DetectionRuleRow => ({
  id: IOC_RULE,
  kind: 'ioc_match',
  name: 'IOCs do incidente',
  spec: { specVersion: 1, listIds: [IOCS], albTraffic: true, findings: false },
  level: 12,
  mitre: null,
  mode: 'alert',
  observeUntil: null,
  ...extra,
});
const lists = new Map([
  [ALLOW, { kind: 'ip_cidr', purpose: 'allow', values: ['192.0.2.0/24'] }],
  [IOCS, { kind: 'ip_cidr', purpose: 'ioc', values: ['198.51.100.66/32', '2001:db8:66::/48'] }],
]);

function harness(rows: DetectionRuleRow[], limits = DEFAULT_LIMITS): Harness {
  return new Harness({
    detections: detectionsForSource(compileDetections(rows, lists, NOW), SOURCE),
    limits,
  });
}

const lookup = (client: string, extra: LineSpec = {}): LineSpec => ({
  client,
  method: 'GET',
  path: '/api/v2/lookup?documento=1',
  status: 200,
  userAgent: 'python-requests/2.32',
  ...extra,
});

describe('regras por cliente: o caminho com curingas', () => {
  it('as famílias de User-Agent do contrato são as do motor, na mesma ordem', () => {
    expect([...DETECTION_UA_FAMILIES]).toEqual([...UA_FAMILIES]);
  });

  it('`*` vale um segmento; `**`, nenhum ou mais; os literais passam pela normalização do caminho', () => {
    const segments = (path: string) => path.slice(1).split('/').filter(Boolean);
    const glob = (path: string) => compileRouteGlob(path);
    expect(matchesRouteGlob(glob('/api/v2/lookup'), segments('/api/v2/lookup'))).toBe(true);
    expect(matchesRouteGlob(glob('/api/v2/lookup'), segments('/api/v2/lookup/x'))).toBe(false);
    expect(matchesRouteGlob(glob('/api/*/lookup'), segments('/api/v9/lookup'))).toBe(true);
    expect(matchesRouteGlob(glob('/api/*/lookup'), segments('/api/lookup'))).toBe(false);
    expect(matchesRouteGlob(glob('/api/**'), segments('/api'))).toBe(true);
    expect(matchesRouteGlob(glob('/api/**'), segments('/api/v2/a/b/c'))).toBe(true);
    expect(matchesRouteGlob(glob('/api/**'), segments('/apix/v2'))).toBe(false);
    expect(matchesRouteGlob(glob('/**/export'), segments('/a/b/export'))).toBe(true);
    expect(matchesRouteGlob(glob('/**/export'), segments('/export'))).toBe(true);
    expect(matchesRouteGlob(glob('/**/export'), segments('/export/a'))).toBe(false);
    expect(matchesRouteGlob(glob('/a/**/z'), segments('/a/z'))).toBe(true);
    expect(matchesRouteGlob(glob('/a/**/z'), segments('/a'))).toBe(false);
    expect(matchesRouteGlob(glob('/'), [])).toBe(true);
    expect(matchesRouteGlob(glob('/**'), [])).toBe(true);
  });

  it('o índice de redes acha o endereço e a faixa, IPv4 e IPv6, e mais nada', () => {
    const index = new IpIndex();
    for (const value of ['203.0.113.7/32', '198.51.100.0/25', '2001:db8:66::/48', 'lixo']) index.add(value);
    expect(index.size).toBe(3);
    expect(index.hasText('203.0.113.7')).toBe(true);
    expect(index.hasText('203.0.113.8')).toBe(false);
    expect(index.hasText('198.51.100.127')).toBe(true);
    expect(index.hasText('198.51.100.128')).toBe(false);
    expect(index.hasText('2001:db8:66:1::9')).toBe(true);
    expect(index.hasText('2001:db8:67::9')).toBe(false);
    expect(index.hasText('::ffff:203.0.113.7')).toBe(true);
    expect(index.hasText('não é ip')).toBe(false);
  });
});

describe('regras por cliente no motor dos logs do ALB', () => {
  it('limite por endereço: o 30º pedido no mesmo minuto vira um achado 990600, com a regra no recurso e no evento', () => {
    const below = harness([rateRow()]);
    below.feed(times(29, () => lookup(ATTACKER)));
    expect(below.evaluate().detections).toEqual([]);

    const over = harness([rateRow()]);
    over.feed(times(30, () => lookup(ATTACKER)));
    const [found, ...rest] = over.evaluate().detections;
    expect(rest).toEqual([]);
    expect(found?.ruleId).toBe(RULE);
    expect(found?.alerting).toBe(true);
    const draft = found?.draft;
    expect(draft).toMatchObject({
      ruleId: '990600',
      ruleLevel: 10,
      severity: 'high',
      title: 'Limite de requisições numa rota ultrapassado',
      logSource: 'alb',
      resource: `detection:${RULE}`,
      sourceIp: ATTACKER,
      // A regra do cliente só traz a técnica: a tática sai da matriz do ATT&CK.
      mitreTactics: ['Impact'],
      mitreTechniques: ['T1499.002'],
    });
    expect(draft?.eventName).toBe('Consulta pública: 30 requisições em 1 min (limite 30)');
    expect(draft?.recurrence?.sourceEventId).toBe(
      `${draft?.sourceEventId}@${new Date(T0 - 60 * MINUTE).toISOString()}`,
    );
    expect(webEvidenceSchema.parse(draft?.evidence)).toMatchObject({
      ruleId: '990600',
      client: ATTACKER,
      route: '/api/v2/lookup',
      counters: { requests: 30, clients: 1 },
      statuses: [{ status: '2xx', count: 30 }],
      userAgents: { families: ['python'] },
    });
    // Nada de query na evidência.
    expect(JSON.stringify(draft?.evidence)).not.toContain('documento');
  });

  it('a janela desliza por minuto: 15 + 15 em minutos vizinhos passam numa de 2 min e não numa de 1 min', () => {
    const lines = [
      ...times(15, () => lookup(ATTACKER, { time: T0 - 2 * MINUTE + 1_000 })),
      ...times(15, () => lookup(ATTACKER, { time: T0 - MINUTE + 1_000 })),
    ];
    const narrow = harness([rateRow()]);
    narrow.feed(lines);
    expect(narrow.evaluate().detections).toEqual([]);
    const wide = harness([rateRow({ windowMinutes: 2 })]);
    wide.feed(lines);
    expect(wide.evaluate().detections.map((item) => item.draft.evidence.counters.requests)).toEqual([30]);
  });

  it('a janela atravessa slots: 20 no fim de um e 20 no começo do seguinte, numa de 5 min', () => {
    const rules = [rateRow({ threshold: 40, windowMinutes: 5 })];
    const split = harness(rules);
    split.feed(
      times(20, () => lookup(ATTACKER, { time: T0 - MINUTE + 5_000 })),
      T0,
      T0 + MINUTE,
    );
    split.feed(
      times(20, () => lookup(ATTACKER, { time: T0 + 5_000 })),
      T0 + SLOT,
      T0 + SLOT + MINUTE,
    );
    expect(split.evaluate(T0 + SLOT + MINUTE).detections).toHaveLength(1);
  });

  it('os filtros: método, classe do status, família do User-Agent e host; a rota com `**`', () => {
    const count = (spec: Record<string, unknown>, lines: LineSpec[]): number => {
      const item = harness([rateRow({ threshold: 10, ...spec })]);
      item.feed(lines);
      return item.evaluate().detections.length;
    };
    const ten = (extra: LineSpec) => times(10, () => lookup(ATTACKER, extra));
    expect(count({}, ten({ method: 'POST' }))).toBe(0);
    expect(count({ methods: [] }, ten({ method: 'POST' }))).toBe(1);
    expect(count({ statusClasses: ['4xx'] }, ten({ status: 200 }))).toBe(0);
    expect(count({ statusClasses: ['4xx'] }, ten({ status: 404 }))).toBe(1);
    expect(count({ userAgents: ['browser'] }, ten({}))).toBe(0);
    expect(count({ userAgents: ['script'] }, ten({}))).toBe(1);
    expect(count({ userAgents: ['curl'] }, ten({ userAgent: 'curl/8.5.0' }))).toBe(1);
    expect(count({ host: 'api.exemplo' }, ten({ domain: 'www.exemplo' }))).toBe(0);
    expect(count({ host: 'api.exemplo' }, ten({ domain: 'api.exemplo' }))).toBe(1);
    expect(count({ path: '/api/**' }, ten({ path: '/api/v2/clientes/123/pedidos' }))).toBe(1);
    expect(count({ path: '/api/*/lookup' }, ten({ path: '/API/V3/lookup' }))).toBe(1);
    expect(count({}, ten({ path: '/api/v2/lookup/extra' }))).toBe(0);
  });

  it('pela família do User-Agent: muitos endereços com o mesmo script somam, sem acusar endereço', () => {
    const item = harness([rateRow({ key: 'user_agent', threshold: 40, userAgents: ['script'] })]);
    item.feed(times(40, (i) => lookup(`198.51.100.${i + 1}`)));
    const [found] = item.evaluate().detections;
    expect(found?.draft).toMatchObject({ sourceIp: null, resource: `detection:${RULE}` });
    expect(found?.draft.eventName).toContain('da família python');
    expect(found?.draft.evidence).toMatchObject({ client: null, counters: { requests: 40 } });
  });

  it('a lista de isenção da regra e a fonte confiável do cliente calam o limite por endereço', () => {
    const allowed = harness([rateRow({ allowListIds: [ALLOW] })]);
    allowed.feed(times(40, () => lookup('192.0.2.9')));
    expect(allowed.evaluate().detections).toEqual([]);

    const trusted = new Harness({
      detections: detectionsForSource(compileDetections([rateRow()], lists, NOW), SOURCE),
      trusted: [
        {
          id: 'monitor',
          cidr: `${ATTACKER}/32`,
          kind: 'monitor',
          reason: 'Monitor',
          expiresAt: new Date(T0 + 24 * 60 * MINUTE).toISOString(),
        },
      ],
    });
    trusted.feed(times(40, () => lookup(ATTACKER)));
    expect(trusted.evaluate().detections).toEqual([]);
  });

  it('a regra de outro balanceador não conta neste; a de todos conta', () => {
    const other = new Harness({
      detections: detectionsForSource(
        compileDetections([rateRow({ sourceId: '0193b7a4-6f1c-7a00-8000-0000000000c9' })], lists, NOW),
        SOURCE,
      ),
    });
    other.feed(times(40, () => lookup(ATTACKER)));
    expect(other.evaluate().detections).toEqual([]);
  });

  it('observando (a regra nova, até o fim da observação), a detecção sai marcada: quem grava só conta', () => {
    const item = harness([rateRow({}, { observeUntil: new Date(T0 + 60 * MINUTE) })]);
    item.feed(times(30, () => lookup(ATTACKER)));
    expect(item.evaluate().detections.map((found) => found.alerting)).toEqual([false]);
    const observe = harness([rateRow({}, { mode: 'observe' })]);
    observe.feed(times(30, () => lookup(ATTACKER)));
    expect(observe.evaluate().detections.map((found) => found.alerting)).toEqual([false]);
  });

  it('acima de 10 endereços numa regra, os 10 maiores e um resumo dos outros', () => {
    const item = harness([rateRow({ threshold: 5 })]);
    item.feed(times(12, (i) => times(5 + i, () => lookup(`198.51.100.${i + 10}`))).flat());
    const found = item.evaluate().detections;
    expect(found).toHaveLength(11);
    const summary = found.find((detection) => detection.draft.sourceIp === null);
    expect(summary?.draft.evidence.clients.map((client) => client.client)).toEqual([
      '198.51.100.11',
      '198.51.100.10',
    ]);
    expect(summary?.draft.eventName).toContain('de vários endereços');
  });

  it('no teto de memória, quem tem mais fica: mil endereços de um pedido não escondem quem tem 30', () => {
    const item = harness([rateRow()], { ...DEFAULT_LIMITS, maxDetectionCells: 50 });
    item.feed([
      ...times(15, () => lookup(ATTACKER)),
      ...times(1_000, (i) => lookup(`198.18.${i >> 8}.${i & 255}`)),
    ]);
    item.feed(times(15, () => lookup(ATTACKER)));
    const [found] = item.evaluate().detections;
    expect(found?.draft.sourceIp).toBe(ATTACKER);
    expect(found?.draft.evidence.notes).toContain('counts_are_floor');
  });

  it('IOC no tráfego: um pedido de um endereço da lista vira 990601; o de fora, não', () => {
    const item = harness([iocRow()]);
    item.feed([lookup('198.51.100.66'), lookup('198.51.100.67'), lookup('2001:db8:66::5')]);
    const found = item.evaluate().detections;
    expect(found.map((detection) => detection.draft.sourceIp).sort()).toEqual([
      '198.51.100.66',
      '2001:db8:66::5',
    ]);
    expect(found[0]?.draft).toMatchObject({
      ruleId: '990601',
      ruleLevel: 12,
      severity: 'critical',
      title: 'Endereço da lista de IOCs no tráfego do balanceador',
      resource: `detection:${IOC_RULE}`,
    });
    // Procurar só nos alertas (sem o tráfego) não olha o ALB.
    const off = harness([
      iocRow({ spec: { specVersion: 1, listIds: [IOCS], albTraffic: false, findings: true } }),
    ]);
    off.feed([lookup('198.51.100.66')]);
    expect(off.evaluate().detections).toEqual([]);
  });

  it('a regra com configuração fora do formato ou com lista de outro tipo fica de fora, sem parar as outras', () => {
    const compiled = compileDetections(
      [
        rateRow({ threshold: 0 }),
        { ...iocRow(), spec: { specVersion: 1, listIds: [ALLOW], albTraffic: true, findings: true } },
        { ...rateRow(), id: '0193b7a4-6f1c-7a00-8000-0000000000a3' },
      ],
      lists,
      NOW,
    );
    expect(compiled.routeRates.map((rule) => rule.id)).toEqual(['0193b7a4-6f1c-7a00-8000-0000000000a3']);
    expect(compiled.iocs).toEqual([]);
  });
});
