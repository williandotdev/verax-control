import { describe, expect, it } from 'vitest';
import {
  addressSet,
  analyzeAddress,
  analyzeAddresses,
  quietHours,
  WEB_ADDRESS_LIMITS,
  webAddressDetailQuerySchema,
  type WebAddressInput,
  webAddressKind,
  webAddressesQuerySchema,
} from './web-addresses.js';

const T0 = '2026-12-07T10:00:00.000Z';

function address(overrides: Partial<WebAddressInput> = {}): WebAddressInput {
  const requests = overrides.requests ?? 200;
  return {
    address: '203.0.113.10',
    clientClass: 'direct',
    trusted: false,
    reputation: { lists: [], network: 'residential' },
    history: null,
    offHoursRequests: null,
    requests,
    status: { s2xx: requests, s3xx: 0, s4xx: 0, s404: 0, s5xx: 0 },
    blocked: 0,
    ambiguous: 0,
    loginFailures: 0,
    probes: 0,
    tools: 0,
    noAgent: 0,
    routesDistinct: 8,
    agentsDistinct: 1,
    peak5m: Math.ceil(requests / 12),
    activeHours: 1,
    firstSeenAt: T0,
    lastSeenAt: T0,
    methods: [{ method: 'GET', count: requests }],
    routes: [{ path: '/', count: requests }],
    agents: [{ family: 'chrome', count: requests }],
    toolNames: [],
    ...overrides,
  };
}

/** Um conjunto de navegação comum: a mediana fica em 200. */
const crowd = (n = 9): WebAddressInput[] =>
  Array.from({ length: n }, (_, index) => address({ address: `198.51.100.${index + 1}` }));

describe('analyzeAddress', () => {
  it('a navegação comum não sai do padrão', () => {
    const result = analyzeAddresses(crowd(), 2_000);
    for (const item of result) {
      expect(item).toEqual({ state: 'normal', score: 0, reasons: [], skip: null });
    }
  });

  it('varredura: muitos 404 em muitas rotas, com o texto curto', () => {
    const scan = address({
      requests: 400,
      status: { s2xx: 32, s3xx: 0, s4xx: 368, s404: 368, s5xx: 0 },
      routesDistinct: 340,
    });
    const result = analyzeAddress(scan, addressSet(crowd(), 10_000));
    expect(result.state).toBe('outlier');
    expect(result.reasons[0]).toEqual({
      code: 'scan',
      weight: 3,
      text: 'varredura: 92% de 404 em 340 rotas',
    });
    // A varredura já explica os 4xx e as rotas: não repete.
    expect(result.reasons.map((item) => item.code)).not.toContain('client_errors');
    expect(result.reasons.map((item) => item.code)).not.toContain('enumeration');
  });

  it('rajada: o pico em 5 minutos muito acima da média, mas sozinha não marca', () => {
    const burst = address({ requests: 3_000, activeHours: 10, peak5m: 1_200 });
    const result = analyzeAddress(burst, { median: null, total: 100_000 });
    expect(result.reasons.map((item) => item.code)).toEqual(['burst']);
    expect(result.reasons[0]?.text).toBe('rajada: 1.200 requisições em 5 minutos (48× a média)');
    expect(result.state).toBe('normal');
    expect(result.score).toBe(2);
  });

  it('volume contra o conjunto e contra o próprio histórico, juntos, marcam', () => {
    const heavy = address({
      requests: 20_000,
      activeHours: 2,
      peak5m: 900,
      history: { requests: 4_800, activeHours: 48 },
    });
    const result = analyzeAddress(heavy, addressSet(crowd(), 40_000));
    const codes = result.reasons.map((item) => item.code);
    expect(codes).toContain('volume_set');
    expect(codes).toContain('volume_history');
    expect(result.state).toBe('outlier');
  });

  it('o volume contra o conjunto precisa de uma fatia do total', () => {
    const heavy = address({ requests: 5_000, peak5m: 400 });
    // 10× a mediana (200), mas só 1% do total.
    expect(
      analyzeAddress(heavy, { median: 200, total: 500_000 }).reasons.map((item) => item.code),
    ).not.toContain('volume_set');
  });

  it('tentativa de senha em massa, ferramenta e sonda são fortes sozinhas', () => {
    const set = { median: 200, total: 10_000 };
    expect(analyzeAddress(address({ loginFailures: 340 }), set).reasons[0]?.text).toBe(
      'tentativa de senha em massa: 340 falhas de login',
    );
    expect(analyzeAddress(address({ tools: 30, toolNames: ['sqlmap'] }), set).state).toBe('outlier');
    expect(analyzeAddress(address({ probes: 12 }), set).state).toBe('outlier');
    // Uma sonda só soma.
    expect(analyzeAddress(address({ probes: 1 }), set)).toMatchObject({ state: 'normal', score: 1 });
  });

  it('5xx, 4xx, sem user agent e user agent trocando', () => {
    const set = { median: 200, total: 10_000 };
    const result = analyzeAddress(
      address({
        requests: 400,
        status: { s2xx: 0, s3xx: 0, s4xx: 220, s404: 10, s5xx: 180 },
        noAgent: 300,
        agentsDistinct: 35,
      }),
      set,
    );
    expect(result.reasons.map((item) => item.code)).toEqual([
      'server_errors',
      'agent_rotation',
      'client_errors',
      'no_agent',
    ]);
    expect(result.state).toBe('outlier');
  });

  it('as taxas não valem com poucas requisições', () => {
    const few = address({
      requests: 40,
      status: { s2xx: 0, s3xx: 0, s4xx: 40, s404: 40, s5xx: 0 },
      noAgent: 40,
    });
    expect(analyzeAddress(few, { median: 200, total: 10_000 }).reasons).toEqual([]);
  });

  it('reputação: lista de bloqueio é forte; Tor e hospedagem com navegador só somam', () => {
    const set = { median: 200, total: 100_000 };
    expect(
      analyzeAddress(address({ reputation: { lists: ['spamhaus_drop'], network: 'hosting' } }), set).state,
    ).toBe('outlier');
    expect(
      analyzeAddress(address({ reputation: { lists: ['tor_exit'], network: 'unknown' } }), set),
    ).toMatchObject({
      state: 'normal',
      score: 1,
    });
    const bot = address({
      requests: 2_300,
      peak5m: 200,
      reputation: { lists: [], network: 'hosting' },
      agents: [{ family: 'chrome', count: 2_300 }],
    });
    expect(analyzeAddress(bot, set).reasons.map((item) => item.code)).toEqual(['hosting_browser']);
  });

  it('fora do horário só soma', () => {
    const night = address({ requests: 800, peak5m: 70, offHoursRequests: 760 });
    expect(analyzeAddress(night, { median: 200, total: 100_000 })).toMatchObject({
      state: 'normal',
      score: 1,
    });
  });

  it('a fonte confiável e o endereço sem a lista das CDNs ficam fora da análise', () => {
    const set = { median: 200, total: 10_000 };
    expect(analyzeAddress(address({ trusted: true, tools: 99 }), set)).toEqual({
      state: 'skipped',
      score: 0,
      reasons: [],
      skip: 'trusted',
    });
    expect(analyzeAddress(address({ clientClass: 'unverified', tools: 99 }), set).skip).toBe('unverified');
  });

  it('a nota para no máximo', () => {
    const everything = address({
      requests: 5_000,
      status: { s2xx: 0, s3xx: 0, s4xx: 4_000, s404: 4_000, s5xx: 1_000 },
      routesDistinct: 900,
      tools: 10,
      probes: 50,
      loginFailures: 100,
      reputation: { lists: ['spamhaus_drop', 'tor_exit'], network: 'hosting' },
    });
    expect(analyzeAddress(everything, { median: 200, total: 10_000 }).score).toBe(
      WEB_ADDRESS_LIMITS.maxScore,
    );
  });
});

describe('addressSet e quietHours', () => {
  it('a mediana só com endereços suficientes, sem os confiáveis', () => {
    expect(addressSet(crowd(4), 1_000).median).toBeNull();
    const list = [...crowd(5), address({ requests: 9_000, trusted: true })];
    expect(addressSet(list, 1_000).median).toBe(200);
  });

  it('as horas de pouco movimento são as abaixo de 10% da média', () => {
    const profile = Array.from({ length: 24 }, (_, hour) => (hour < 6 ? 1 : 100));
    expect([...quietHours(profile)]).toEqual([0, 1, 2, 3, 4, 5]);
    expect(quietHours(new Array(24).fill(0)).size).toBe(0);
  });
});

describe('contrato', () => {
  it('endereço: o IPv4 ou o /64', () => {
    expect(webAddressKind('203.0.113.7')).toBe('ipv4');
    expect(webAddressKind('2001:db8:0:1::/64')).toBe('ipv6_64');
    expect(webAddressKind('203.0.113.0/24')).toBeNull();
    expect(webAddressKind('2001:db8::1')).toBeNull();
    expect(webAddressKind('999.0.0.1')).toBeNull();
  });

  it('as consultas', () => {
    expect(webAddressesQuerySchema.parse({})).toEqual({ window: '24h' });
    expect(webAddressesQuerySchema.safeParse({ window: '90d' }).success).toBe(false);
    expect(webAddressDetailQuerySchema.safeParse({ address: '203.0.113.7' }).success).toBe(true);
    expect(webAddressDetailQuerySchema.safeParse({ address: 'x' }).success).toBe(false);
  });
});
