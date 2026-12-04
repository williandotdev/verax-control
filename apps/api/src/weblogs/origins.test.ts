import { describe, expect, it } from 'vitest';
import { albLine, Harness, type LineSpec, objectKey, SLOT, T0, times } from '../../test/support/alb-lines.js';
import { MAX_OBJECT_ORIGINS, OBJECT_ORIGINS_PER_COUNTRY, ORIGIN_ROUTES, SuspectOrigins } from './origins.js';
import { type CountryLookup, ObjectTraffic } from './traffic.js';

const SOURCE = { tenantId: 't', sourceId: 's' };
/** O intervalo das 11:55: a hora dele é a das 11:00. */
const START = new Date(T0 - SLOT);
const HOUR = new Date(T0 - 60 * 60_000);

/** Países fictícios pelo primeiro octeto; o IPv6 é sempre DE. */
const COUNTRIES: CountryLookup = {
  size: 5,
  countryOfV4: (word) => ({ 192: 1, 198: 2, 203: 3 })[word >>> 24] ?? 0,
  countryOfWords: () => 4,
  code: (index) => [null, 'BR', 'US', 'FR', 'DE'][index] ?? null,
};

function originsOf(lines: readonly LineSpec[], options: ConstructorParameters<typeof Harness>[0] = {}) {
  const harness = new Harness({ countries: COUNTRIES, ...options });
  const traffic = new ObjectTraffic(COUNTRIES);
  const opened = harness.engine.openObject(objectKey(T0), T0 + 60_000, traffic);
  if (!opened.ok) throw new Error(opened.reason);
  for (const spec of lines) harness.engine.ingest(opened, albLine({ time: T0 - 60_000, ...spec }));
  return traffic.originRows(SOURCE, START);
}

const login = { method: 'POST', path: '/login', status: 401 } as const;

describe('origens suspeitas de um objeto', () => {
  it('quem sondou, usou ferramenta ou falhou no login, com o motivo, o WAF e as rotas mascaradas', () => {
    const rows = originsOf([
      { client: '198.51.100.7', path: '/.env', status: 404, actions: 'waf' },
      { client: '198.51.100.7', path: '/.git/config', status: 404 },
      {
        client: '198.51.100.7',
        path: '/clientes/123456/pedidos',
        userAgent: 'sqlmap/1.8',
        time: T0 - 90_000,
      },
      { client: '198.51.100.7', ...login, time: T0 - 30_000 },
      // Comum: não entra.
      { client: '198.51.100.7', path: '/produtos' },
      { client: '192.0.2.9', path: '/produtos' },
    ]);
    expect(rows).toEqual([
      {
        tenantId: 't',
        sourceId: 's',
        hourStart: HOUR,
        country: 'US',
        origin: '198.51.100.7',
        lines: 4,
        attacks: 3,
        probes: 2,
        tools: 1,
        loginFailures: 1,
        blocked: 1,
        firstSeenAt: new Date(T0 - 90_000),
        lastSeenAt: new Date(T0 - 30_000),
        routes: [
          { p: '/.env', n: 1 },
          { p: '/.git/config', n: 1 },
          { p: '/clientes/{num}/pedidos', n: 1 },
          { p: '/login', n: 1 },
        ],
        toolNames: ['sqlmap'],
      },
    ]);
  });

  it('a sonda que é também ferramenta conta uma linha e um ataque', () => {
    const [row] = originsOf([{ client: '198.51.100.7', path: '/.env', status: 404, userAgent: 'nikto' }]);
    expect(row).toMatchObject({ lines: 1, attacks: 1, probes: 1, tools: 1, toolNames: ['nikto'] });
  });

  it('só o cliente direto: a CDN, a rede interna e a linha sem motivo ficam de fora; o IPv6 é o /64', () => {
    // 203.0.113.0/24 é CDN nas faixas do teste (`TEST_RANGES`).
    const rows = originsOf([
      { client: '203.0.113.5', path: '/.env', status: 404 },
      { client: '10.0.0.1', path: '/.env', status: 404 },
      { client: '2001:db8:0:7::1', path: '/.env', status: 404 },
      { client: '2001:db8:0:7::2', ...login },
    ]);
    expect(rows.map(({ country, origin, lines }) => [country, origin, lines])).toEqual([
      ['DE', '2001:db8:0:7::/64', 2],
    ]);
  });

  it('as rotas guardadas são as maiores, até 5, e o caminho longo é cortado', () => {
    const rows = originsOf([
      ...times(8, (i) => ({ client: '198.51.100.7', path: `/a${i}/.env`, status: 404 })),
      ...times(3, () => ({ client: '198.51.100.7', path: '/.env', status: 404 })),
      ...times(2, () => ({ client: '198.51.100.7', path: '/.git/config', status: 404 })),
    ]);
    const routes = rows[0]?.routes ?? [];
    expect(routes).toHaveLength(ORIGIN_ROUTES);
    expect(routes.slice(0, 2)).toEqual([
      { p: '/.env', n: 3 },
      { p: '/.git/config', n: 2 },
    ]);
  });

  it('por país, só as maiores vão para o banco', () => {
    const rows = originsOf([
      ...times(OBJECT_ORIGINS_PER_COUNTRY + 10, (i) => ({
        client: `198.51.100.${i + 1}`,
        path: '/.env',
        status: 404,
      })),
      ...times(5, () => ({ client: '198.51.100.200', path: '/.env', status: 404 })),
    ]);
    expect(rows).toHaveLength(OBJECT_ORIGINS_PER_COUNTRY);
    expect(rows[0]).toMatchObject({ origin: '198.51.100.200', lines: 6 });
  });

  it('o teto de memória tira a metade com menos linhas, e quem tem muitas fica', () => {
    const origins = new SuspectOrigins();
    const line = (key: string, timeMs: number) => ({
      key,
      country: 1,
      probe: true,
      tool: null,
      loginFailure: false,
      blocked: false,
      timeMs,
      route: '/.env',
    });
    for (let i = 0; i < 50; i += 1) origins.see(line('203.0.113.250', i));
    for (let i = 0; i < MAX_OBJECT_ORIGINS * 2; i += 1) origins.see(line(`k${i}`, 1_000 + i));
    expect(origins.truncated).toBe(true);
    expect(origins.size).toBeLessThanOrEqual(MAX_OBJECT_ORIGINS);
    const rows = origins.rows(SOURCE, START, () => 'BR');
    expect(rows[0]).toMatchObject({ origin: '203.0.113.250', lines: 50 });
  });

  it('sem a tabela de países, tudo é ZZ', () => {
    const harness = new Harness({ countries: null });
    const traffic = new ObjectTraffic(null);
    const opened = harness.engine.openObject(objectKey(T0), T0 + 60_000, traffic);
    if (!opened.ok) throw new Error(opened.reason);
    harness.engine.ingest(opened, albLine({ client: '198.51.100.7', path: '/.env', status: 404 }));
    expect(traffic.originRows(SOURCE, START).map((row) => row.country)).toEqual(['ZZ']);
  });
});
