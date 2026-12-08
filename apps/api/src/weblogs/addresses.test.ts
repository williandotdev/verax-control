import { describe, expect, it } from 'vitest';
import {
  ADDRESS_ROUTES,
  type AddressLine,
  AddressTally,
  bitsText,
  estimateDistinct,
  fnv1a,
  MAX_OBJECT_ADDRESSES,
  OBJECT_ADDRESSES,
  PROXY_ADDRESS,
  ROUTE_SKETCH_BITS,
} from './addresses.js';

const HOUR = Date.UTC(2026, 11, 7, 10);
const SOURCE = { tenantId: 't', sourceId: 's' };
const codeOf = (country: number): string => (country === 1 ? 'BR' : 'ZZ');

function line(overrides: Partial<AddressLine> = {}): AddressLine {
  return {
    key: '203.0.113.7',
    cls: 'direct',
    country: 1,
    status: 200,
    blocked: false,
    ambiguous: false,
    loginFailure: false,
    probe: false,
    tool: null,
    family: 'chrome',
    userAgent: 'Mozilla/5.0 Chrome/131',
    method: 'GET',
    route: '/',
    timeMs: HOUR + 60_000,
    ...overrides,
  };
}

const ones = (text: string): number => [...text].filter((char) => char === '1').length;

describe('AddressTally', () => {
  it('conta por endereço: status, 404, barradas, login, sonda, ferramenta, sem user agent e o intervalo de 5 minutos', () => {
    const tally = new AddressTally();
    tally.see(line());
    tally.see(line({ status: 404, route: '/a', timeMs: HOUR + 7 * 60_000 }));
    tally.see(line({ status: 403, blocked: true, route: '/b' }));
    tally.see(line({ status: 502, method: 'POST', route: '/a' }));
    tally.see(line({ status: 401, loginFailure: true, route: '/login' }));
    tally.see(
      line({
        status: 404,
        probe: true,
        tool: 'sqlmap',
        family: 'sqlmap',
        userAgent: 'sqlmap/1.8',
        route: '/.env',
      }),
    );
    tally.see(line({ family: 'empty', userAgent: '' }));
    const [row] = tally.rows(SOURCE, new Date(HOUR + 5 * 60_000), codeOf);
    expect(row).toMatchObject({
      address: '203.0.113.7',
      clientClass: 'direct',
      country: 'BR',
      hourStart: new Date(HOUR),
      requests: 7,
      s2xx: 2,
      s4xx: 4,
      s404: 2,
      s5xx: 1,
      blocked: 1,
      loginFailures: 1,
      probes: 1,
      tools: 1,
      noAgent: 1,
      toolNames: ['sqlmap'],
    });
    expect(row?.slots).toEqual([6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(row?.methods).toEqual([
      { m: 'GET', n: 6 },
      { m: 'POST', n: 1 },
    ]);
    expect(row?.routes[0]).toEqual({ p: '/', n: 2, c: 0, e: 0, b: 0 });
    expect(row?.routes.find((route) => route.p === '/a')).toEqual({ p: '/a', n: 2, c: 1, e: 1, b: 0 });
    expect(row?.routes).toHaveLength(ADDRESS_ROUTES);
    expect(row?.routeSketch).toHaveLength(ROUTE_SKETCH_BITS);
    // Seis rotas distintas; o user agent vazio não acende bit.
    expect(ones(row?.routeSketch ?? '')).toBeLessThanOrEqual(6);
    expect(ones(row?.agentSketch ?? '')).toBe(2);
  });

  it('a CDN e o proxy ficam numa linha só, sem país', () => {
    const tally = new AddressTally();
    tally.see(line({ key: '198.51.100.1', cls: 'proxy' }));
    tally.see(line({ key: '198.51.100.2', cls: 'proxy' }));
    tally.see(line({ key: '2001:db8:0:1::/64', cls: 'direct' }));
    const rows = tally.rows(SOURCE, new Date(HOUR), codeOf);
    expect(rows.map((row) => [row.address, row.clientClass, row.country, row.requests])).toEqual([
      [PROXY_ADDRESS, 'proxy', 'ZZ', 2],
      ['2001:db8:0:1::/64', 'direct', 'BR', 1],
    ]);
  });

  it('por objeto, vão para o banco os maiores por requisições e os maiores por suspeita', () => {
    const tally = new AddressTally();
    for (let index = 0; index < OBJECT_ADDRESSES + 50; index += 1) {
      const key = `198.51.${Math.floor(index / 250)}.${index % 250}`;
      tally.see(line({ key }));
      tally.see(line({ key }));
    }
    // Uma requisição só, mas com sonda: fica pela ordem da suspeita.
    tally.see(line({ key: '203.0.113.99', probe: true, status: 404 }));
    const rows = tally.rows(SOURCE, new Date(HOUR), codeOf);
    expect(rows.some((row) => row.address === '203.0.113.99')).toBe(true);
    expect(rows.length).toBe(OBJECT_ADDRESSES + 1);
  });

  it('no teto da memória, sai a metade de baixo e as contagens viram piso', () => {
    const tally = new AddressTally();
    for (let index = 0; index <= MAX_OBJECT_ADDRESSES; index += 1) {
      tally.see(line({ key: `10.0.${Math.floor(index / 250)}.${index % 250}`, cls: 'private' }));
    }
    expect(tally.truncated).toBe(true);
    expect(tally.size).toBeLessThanOrEqual(MAX_OBJECT_ADDRESSES / 2 + 1);
  });
});

describe('estimativa de distintos', () => {
  it('a contagem linear chega perto do real', () => {
    const bits = new Uint8Array(ROUTE_SKETCH_BITS / 8);
    for (let index = 0; index < 340; index += 1) {
      const bit = fnv1a(`/rota/${index}`) % ROUTE_SKETCH_BITS;
      bits[bit >> 3] = (bits[bit >> 3] ?? 0) | (1 << (bit & 7));
    }
    const estimate = estimateDistinct(ROUTE_SKETCH_BITS, ones(bitsText(bits)));
    expect(estimate).toBeGreaterThan(300);
    expect(estimate).toBeLessThan(380);
    expect(estimateDistinct(ROUTE_SKETCH_BITS, 0)).toBe(0);
    expect(estimateDistinct(256, 256)).toBe(Math.round(256 * Math.log(256)));
  });

  it('o resumo é estável', () => {
    expect(fnv1a('/api/clientes/{num}')).toBe(fnv1a('/api/clientes/{num}'));
    expect(fnv1a('a')).not.toBe(fnv1a('b'));
  });
});
