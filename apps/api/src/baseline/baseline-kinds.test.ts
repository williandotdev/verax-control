import { describe, expect, it } from 'vitest';
import type { FindingDraft } from '../alerts/finding-draft.js';
import { adjustSeverity } from '../alerts/severity-adjust.js';
import type { WebEvidence } from '../weblogs/evidence.js';
import {
  ALERT_BASELINE_KINDS,
  BASELINE_KINDS,
  TRAFFIC_BASELINE_KINDS,
  BASELINE_LEARNING_DAYS,
  baselineDigest,
  isExternalIp,
  learned,
  normalizeActor,
  normalizeAgent,
  observationsOf,
} from './baseline-kinds.js';
import type { IpNetworkLookup } from './ip-network.js';

const A = '00000000-0000-7000-8000-00000000000a';
const B = '00000000-0000-7000-8000-00000000000b';
const DAY_MS = 24 * 60 * 60 * 1000;

function draft(overrides: Partial<FindingDraft> = {}): FindingDraft {
  return {
    tenantId: A,
    accountId: '111111111111',
    source: 'wazuh',
    sourceEventId: 'x',
    occurredAt: '2026-12-03T10:00:00.000Z',
    severity: 'medium',
    ruleId: '100302',
    ruleLevel: 8,
    title: 'Login no console sem MFA',
    logSource: 'cloudtrail',
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    resource: null,
    actorUser: 'arn:aws:iam::111111111111:user/ana',
    actorType: 'IAMUser',
    accessKeyId: null,
    sourceIp: '198.51.100.7',
    mitreTactics: [],
    mitreTechniques: [],
    ...overrides,
  };
}

function loginEvidence(userAgents: WebEvidence['userAgents']): WebEvidence {
  return {
    version: 1,
    ruleId: '990405',
    windowFrom: '2026-12-03T10:00:00.000Z',
    windowTo: '2026-12-03T10:15:00.000Z',
    firstSeenAt: '2026-12-03T10:00:00.000Z',
    lastSeenAt: '2026-12-03T10:14:00.000Z',
    client: '198.51.100.7',
    clientClass: 'direct',
    host: null,
    route: '/login',
    routeKind: 'login',
    routeSemantics: 'observed',
    counters: {
      requests: 40,
      blocked: 0,
      errors: 0,
      toolRequests: 0,
      probes: 0,
      distinctPaths: 1,
      attempts: 40,
      failures: 40,
      successes: 0,
      clients: 1,
      answered: 0,
    },
    blockedPercent: 0,
    statuses: [{ status: '401', count: 40 }],
    probeFamilies: [],
    routes: [],
    clients: [],
    userAgents,
    samples: [],
    pointers: [],
    truncated: false,
    notes: [],
  };
}

const countries = (ip: string): string | null => (ip.startsWith('198.51.100.') ? 'US' : null);
const network =
  (kind: 'hosting' | 'residential'): IpNetworkLookup =>
  () => ({ asn: 64500, org: 'Exemplo', network: kind });

describe('janela de aprendizado', () => {
  it(`nada é novo antes de ${BASELINE_LEARNING_DAYS} dias da primeira observação do tipo`, () => {
    const started = new Date('2026-12-01T00:00:00.000Z');
    expect(learned(started, new Date(started.getTime() + BASELINE_LEARNING_DAYS * DAY_MS - 1))).toBe(false);
    expect(learned(started, new Date(started.getTime() + BASELINE_LEARNING_DAYS * DAY_MS))).toBe(true);
    // Relógio para trás: ainda aprendendo.
    expect(learned(started, new Date(started.getTime() - DAY_MS))).toBe(false);
  });
});

describe('IP externo', () => {
  it.each([
    ['198.51.100.7', true],
    ['8.8.8.8', true],
    ['2001:db8::1', true],
    ['::ffff:8.8.8.8', true],
    ['10.1.2.3', false],
    ['172.20.0.1', false],
    ['192.168.0.10', false],
    ['100.64.1.1', false],
    ['127.0.0.1', false],
    ['169.254.169.254', false],
    ['::1', false],
    ['fd00::1', false],
    ['fe80::1', false],
    ['::ffff:10.0.0.1', false],
    ['AWS Internal', false],
    ['ec2.amazonaws.com', false],
  ])('%s → %s', (ip, external) => {
    expect(isExternalIp(ip)).toBe(external);
  });

  it('sem IP, não é externo', () => {
    expect(isExternalIp(null)).toBe(false);
  });
});

describe('normalização', () => {
  it('o papel assumido perde o nome da sessão; o resto fica como veio', () => {
    expect(normalizeActor('arn:aws:sts::111111111111:assumed-role/Deploy/sessao-123')).toBe(
      'arn:aws:sts::111111111111:assumed-role/Deploy',
    );
    expect(normalizeActor('arn:aws:sts::111111111111:assumed-role/Deploy/ana@exemplo.com')).toBe(
      normalizeActor('arn:aws:sts::111111111111:assumed-role/Deploy/outra'),
    );
    expect(normalizeActor('  arn:aws:iam::111111111111:user/ana ')).toBe(
      'arn:aws:iam::111111111111:user/ana',
    );
    expect(normalizeActor('arn:aws:iam::111111111111:root')).toBe('arn:aws:iam::111111111111:root');
  });

  it('o User-Agent sem versões e espaços repetidos; sem amostra, as famílias em ordem', () => {
    const chrome120 = 'Mozilla/5.0 (Windows NT 10.0)  Chrome/120.0.6099.71 Safari/537.36';
    const chrome131 = 'Mozilla/5.0 (Windows NT 11.0) Chrome/131.0.6778.86 Safari/537.36';
    expect(normalizeAgent(chrome120, [])).toBe(normalizeAgent(chrome131, []));
    expect(normalizeAgent(chrome120, [])).toBe('ua:mozilla/0.0 (windows nt 0.0) chrome/0.0.0.0 safari/0.0');
    expect(normalizeAgent('   ', ['python', 'curl'])).toBe('families:curl,python');
    expect(normalizeAgent(null, [])).toBeNull();
  });

  it('o resumo leva o cliente e o tipo: o mesmo valor em dois clientes não se compara', () => {
    const a = baselineDigest(A, 'external_actor', 'arn:aws:iam::111111111111:user/ana');
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(baselineDigest(B, 'external_actor', 'arn:aws:iam::111111111111:user/ana')).not.toBe(a);
    expect(baselineDigest(A, 'login_agent', 'arn:aws:iam::111111111111:user/ana')).not.toBe(a);
  });
});

describe('o que cada alerta observa', () => {
  it('o login no console com sucesso: país, rede e o usuário', () => {
    const observed = observationsOf(draft(), { countryOf: countries, ipNetwork: network('residential') });
    expect(observed.map(({ kind, value }) => [kind, value])).toEqual([
      ['login_country', 'US'],
      ['login_asn', 'AS64500'],
      ['external_actor', baselineDigest(A, 'external_actor', 'arn:aws:iam::111111111111:user/ana')],
    ]);
    const [country, asn, user] = observed.map((observation) => observation.signal);
    expect(country).toMatchObject({ code: 'first_seen_country', direction: 'up', strength: 'weak' });
    expect(country?.text).toBe('Primeiro login no console deste cliente vindo deste país (US).');
    // A rede residencial só informa.
    expect(asn).toMatchObject({ code: 'first_seen_asn', direction: 'info' });
    expect(user).toMatchObject({ code: 'first_seen_user', direction: 'up', strength: 'weak' });
  });

  it('a rede de nuvem ou hospedagem eleva (fraco)', () => {
    const [, asn] = observationsOf(draft(), { countryOf: countries, ipNetwork: network('hosting') });
    expect(asn?.signal).toMatchObject({ code: 'first_seen_asn', direction: 'up', strength: 'weak' });
    expect(asn?.signal.text).toContain('AS64500');
  });

  it('sem a reputação de IP, a rede não roda; sem a tabela de países, o país não roda', () => {
    const kinds = (lookups: Parameters<typeof observationsOf>[1]) =>
      observationsOf(draft(), lookups).map(({ kind }) => kind);
    expect(kinds({ countryOf: countries })).toEqual(['login_country', 'external_actor']);
    expect(kinds({})).toEqual(['external_actor']);
    // A consulta que lança não derruba nada.
    expect(
      kinds({
        countryOf: () => {
          throw new Error('tabela');
        },
        ipNetwork: () => {
          throw new Error('base');
        },
      }),
    ).toEqual(['external_actor']);
  });

  it('país fora do formato, `ZZ` e ASN fora da faixa ficam de fora', () => {
    const kinds = (country: string | null, asn: number) =>
      observationsOf(draft(), {
        countryOf: () => country,
        ipNetwork: () => ({ asn, org: null, network: 'unknown' }),
      }).map(({ kind }) => kind);
    expect(kinds('ZZ', 0)).toEqual(['external_actor']);
    expect(kinds('us', -1)).toEqual(['external_actor']);
    expect(kinds("U'", 2 ** 32)).toEqual(['external_actor']);
  });

  it('login com falha, de IP privado, ou o serviço da AWS: nada de login', () => {
    expect(observationsOf(draft({ ruleId: '80254' }), { countryOf: countries }).map((o) => o.kind)).toEqual([
      'external_actor',
    ]);
    expect(observationsOf(draft({ sourceIp: '10.0.0.5' }), { countryOf: countries })).toEqual([]);
    expect(
      observationsOf(draft({ ruleId: '80202', actorType: 'AWSService', sourceIp: '198.51.100.7' })),
    ).toEqual([]);
    expect(observationsOf(draft({ ruleId: '80202', sourceIp: 'AWS Internal' }))).toEqual([]);
    expect(observationsOf(draft({ ruleId: '80202', actorUser: '  ' }))).toEqual([]);
  });

  it('o usuário só no CloudTrail; o papel assumido com outra sessão é o mesmo valor', () => {
    expect(observationsOf(draft({ logSource: 'gcp_audit', ruleId: '80202' }))).toEqual([]);
    const one = observationsOf(
      draft({ ruleId: '80202', actorUser: 'arn:aws:sts::111111111111:assumed-role/Deploy/s1' }),
    );
    const two = observationsOf(
      draft({ ruleId: '80202', actorUser: 'arn:aws:sts::111111111111:assumed-role/Deploy/s2' }),
    );
    expect(one[0]?.value).toBe(two[0]?.value);
  });

  it('a rota de login do ALB: o User-Agent, que só informa; as outras regras do ALB, nada', () => {
    const web = (ruleId: string, userAgents: WebEvidence['userAgents']) =>
      draft({
        source: 'aws',
        logSource: 'alb',
        ruleId,
        actorUser: null,
        actorType: null,
        resource: 'alb:app/loja/0123456789abcdef',
        evidence: loginEvidence(userAgents),
      });
    const [agent] = observationsOf(web('990405', { families: ['python'], sample: 'python-requests/2.31.0' }));
    expect(agent).toMatchObject({
      kind: 'login_agent',
      signal: { code: 'first_seen_agent', direction: 'info' },
    });
    expect(agent?.value).toBe(baselineDigest(A, 'login_agent', 'ua:python-requests/0.0.0'));
    // O texto nunca leva o User-Agent.
    expect(agent?.signal.text).not.toContain('python');
    expect(observationsOf(web('990402', { families: ['python'], sample: 'python' }))).toEqual([]);
    expect(observationsOf(web('990406', { families: [], sample: null }))).toEqual([]);
  });

  it('todo valor cabe no CHECK do banco', () => {
    const all = [
      ...observationsOf(draft(), { countryOf: countries, ipNetwork: network('hosting') }),
      ...observationsOf(
        draft({
          source: 'aws',
          logSource: 'alb',
          ruleId: '990407',
          evidence: loginEvidence({ families: [], sample: 'x'.repeat(120) }),
        }),
      ),
    ];
    expect(all.map(({ kind }) => kind).sort()).toEqual([...ALERT_BASELINE_KINDS].sort());
    // O tipo do tráfego não sai dos alertas: quem o grava é a tarefa do log do WAF.
    expect([...BASELINE_KINDS].sort()).toEqual([...ALERT_BASELINE_KINDS, ...TRAFFIC_BASELINE_KINDS].sort());
    for (const { value } of all) expect(value).toMatch(/^[A-Za-z0-9]{2,64}$/);
  });
});

describe('o sinal na severidade', () => {
  it('novo para o cliente sobe um degrau fraco: de médio a alto, nunca a crítico', () => {
    const [country] = observationsOf(draft(), { countryOf: countries });
    if (country === undefined) throw new Error('sem observação');
    const ctx = { logSource: 'cloudtrail' } as const;
    expect(adjustSeverity('medium', [country.signal], ctx)).toMatchObject({ severity: 'high' });
    expect(adjustSeverity('high', [country.signal], ctx)).toMatchObject({
      severity: 'high',
      reasons: [{ code: 'first_seen_country', direction: 'info' }],
    });
    expect(adjustSeverity('critical', [country.signal], ctx).severity).toBe('critical');
  });

  it('com o login depois de falhas, continua um degrau só', () => {
    const signals = observationsOf(draft(), { countryOf: countries }).map(({ signal }) => signal);
    const adjusted = adjustSeverity(
      'low',
      [{ code: 'login_after_failures', direction: 'up', strength: 'strong', text: 'falhas' }, ...signals],
      { logSource: 'cloudtrail' },
    );
    expect(adjusted.severity).toBe('medium');
    expect(adjusted.reasons.map(({ code }) => code)).toEqual([
      'login_after_failures',
      'first_seen_country',
      'first_seen_user',
    ]);
  });
});
