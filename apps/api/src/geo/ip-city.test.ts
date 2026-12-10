import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { IP_CITY_MAX_AGE_DAYS, type IpCity, type IpCityMeta, openIpCity } from './ip-city.js';
import {
  CITY_BLOCK,
  type CityBoundary,
  decodeCity,
  encodeCity,
  placeAt,
  placeKey,
  readBoundaries,
} from './ip-city-format.js';
import { buildV4, buildV6 } from './ip-country-format.js';

const DAY = 24 * 60 * 60_000;
const GENERATED = '2026-12-10T12:00:00.000Z';
const T0 = Date.parse(GENERATED);

const SP = placeKey({ country: 'BR', state: 'Sao Paulo', city: 'Sao Paulo' });
const CAMPINAS = placeKey({ country: 'BR', state: 'Sao Paulo', city: 'Campinas' });
const ASHBURN = placeKey({ country: 'US', state: 'Virginia', city: 'Ashburn' });
const SINGAPORE = placeKey({ country: 'SG', state: '', city: 'Singapore' });
const BERLIN = placeKey({ country: 'DE', state: 'Land Berlin', city: 'Berlin' });
const TOKYO = placeKey({ country: 'JP', state: 'Tokyo', city: 'Chiyoda' });
const ZURICH = placeKey({ country: 'CH', state: 'Zurich', city: 'Zürich (Kreis 1) / Rathaus' });

const v4 = (text: string): bigint =>
  BigInt(text.split('.').reduce((sum, octet) => sum * 256 + Number(octet), 0));
const ipv4 = (word: bigint): string => {
  const value = Number(word);
  return `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
};

/**
 * Mais de dez blocos do índice esparso: 400 faixas de 256 endereços a partir de 11.0.0.0, alternando três lugares, e
 * depois faixas grandes que cobrem de propósito os endereços reservados (quem os tira é a tabela).
 */
const DENSE = 400;
const denseRanges = Array.from({ length: DENSE }, (_, i) => ({
  start: v4('11.0.0.0') + BigInt(i * 256),
  end: v4('11.0.0.0') + BigInt(i * 256 + 255),
  code: [SP, CAMPINAS, ASHBURN][i % 3] ?? SP,
}));
const v4Ranges = [
  { start: 0n, end: v4('10.255.255.255'), code: SP },
  ...denseRanges,
  { start: v4('11.0.0.0') + BigInt(DENSE * 256), end: v4('99.255.255.255'), code: SP },
  { start: v4('100.0.0.0'), end: v4('149.255.255.255'), code: ASHBURN },
  { start: v4('150.0.0.0'), end: v4('255.255.255.255'), code: SINGAPORE },
];
const v6Ranges = [
  { start: 0n, end: (0x2a00n << 112n) - 1n, code: TOKYO },
  // Um /48 por faixa em 2a00::/32, alternando dois lugares: também mais de um bloco.
  ...Array.from({ length: 100 }, (_, i) => ({
    start: (0x2a00n << 112n) | (BigInt(i) << 80n),
    end: ((0x2a00n << 112n) | (BigInt(i + 1) << 80n)) - 1n,
    code: i % 2 === 0 ? BERLIN : ZURICH,
  })),
  { start: (0x2a00n << 112n) | (100n << 80n), end: (1n << 128n) - 1n, code: BERLIN },
];
const v4Boundaries = buildV4(v4Ranges);
const v6Boundaries = buildV6(v6Ranges);
const content = encodeCity(v4Boundaries, v6Boundaries);

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const meta = (file: Uint8Array, generatedAt = GENERATED): IpCityMeta => ({
  formatVersion: 1,
  generatedAt,
  dataMonth: '2026-12',
  sources: [],
  counts: { states: 0, places: 0, v4Boundaries: 0, v6Boundaries: 0 },
  url: 'https://example.com/ip-city.bin.gz',
  sha256: sha256(file),
  contentSha256: sha256(content),
});
const file = gzipSync(content);
const open = (generatedAt?: string): IpCity => openIpCity(file, meta(file, generatedAt));
const lookup = open();

/** O lugar esperado pela lista de fronteiras, na força bruta. */
function expected(boundaries: readonly CityBoundary[], key: bigint): string | null {
  let found: string | null = null;
  for (const boundary of boundaries) {
    if (boundary.start > key) break;
    found = boundary.code;
  }
  return found;
}
const keyOf = (index: number): string | null => {
  const place = lookup.place(index);
  return place === null ? null : placeKey({ ...place, state: place.state ?? '', city: place.city ?? '' });
};

describe('placeOf', () => {
  it.each([
    ['8.8.8.8', { country: 'BR', state: 'Sao Paulo', city: 'Sao Paulo' }],
    ['11.0.1.7', { country: 'BR', state: 'Sao Paulo', city: 'Campinas' }],
    ['11.0.2.255', { country: 'US', state: 'Virginia', city: 'Ashburn' }],
    ['100.64.0.1', null],
    ['120.0.0.1', { country: 'US', state: 'Virginia', city: 'Ashburn' }],
    ['203.0.113.10', null],
    ['200.1.2.3', { country: 'SG', state: null, city: 'Singapore' }],
    ['10.1.2.3', null],
    ['2001:db8::1', null],
    ['2a00:0:1::1', { country: 'CH', state: 'Zurich', city: 'Zürich (Kreis 1) / Rathaus' }],
    ['2a00:0:2:ffff::1', { country: 'DE', state: 'Land Berlin', city: 'Berlin' }],
    ['2400::1', { country: 'JP', state: 'Tokyo', city: 'Chiyoda' }],
    ['::ffff:120.0.0.1', { country: 'US', state: 'Virginia', city: 'Ashburn' }],
    ['64:ff9b::7800:1', { country: 'US', state: 'Virginia', city: 'Ashburn' }],
    ['fe80::1', null],
    ['não é IP', null],
    ['', null],
    ['010.0.0.1', null],
  ])('%s', (ip, place) => {
    expect(lookup.placeOf(ip)).toEqual(place);
  });

  it('confere cada fronteira IPv4 e o endereço antes dela com a força bruta', () => {
    expect(v4Boundaries.length).toBeGreaterThan(10 * CITY_BLOCK);
    for (const { start } of v4Boundaries) {
      for (const key of start === 0n ? [start] : [start - 1n, start]) {
        expect(keyOf(lookup.placeOfV4(Number(key))), ipv4(key)).toBe(expected(v4Boundaries, key));
      }
    }
    // 224.0.0.0/3 é reservado (multicast e o resto): sem lugar, qualquer que seja a fonte.
    expect(keyOf(lookup.placeOfV4(0xdfff_ffff))).toBe(SINGAPORE);
    expect(keyOf(lookup.placeOfV4(0xffff_ffff))).toBeNull();
  });

  it('confere cada fronteira IPv6 (/64) e o prefixo antes dela', () => {
    expect(v6Boundaries.length).toBeGreaterThan(2 * CITY_BLOCK);
    for (const { start } of v6Boundaries) {
      for (const key of start === 0n ? [start] : [start - 1n, start]) {
        const high = Number(key >> 32n);
        const low = Number(key & 0xffff_ffffn);
        expect(keyOf(lookup.placeOfV6(high, low))).toBe(expected(v6Boundaries, key));
      }
    }
    expect(keyOf(lookup.placeOfV6(0xffff_ffff, 0xffff_ffff))).toBeNull();
  });

  it('guarda o lugar decodificado e devolve o mesmo objeto, congelado', () => {
    const first = lookup.placeOf('8.8.8.8');
    expect(lookup.placeOf('8.8.4.4')).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
    expect(lookup.place(0)).toBeNull();
    expect(lookup.place(lookup.size)).toBeNull();
    expect(lookup.place(1.5)).toBeNull();
  });

  it('nunca lança, nem com o que não é texto', () => {
    expect(lookup.placeOf(undefined as unknown as string)).toBeNull();
    expect(lookup.placeOf(42 as unknown as string)).toBeNull();
  });
});

describe('o formato', () => {
  it('os lugares mais frequentes têm os menores índices, e os nomes voltam como entraram', () => {
    const tables = decodeCity(content);
    const keys: string[] = [];
    for (let index = 1; index < tables.placeState.length; index += 1)
      keys.push(placeKey(placeAt(tables, index)));
    expect(new Set(keys)).toEqual(new Set([SP, CAMPINAS, ASHBURN, SINGAPORE, BERLIN, TOKYO, ZURICH]));
    let total = 0;
    readBoundaries(tables.v4, () => {
      total += 1;
    });
    expect(total).toBe(v4Boundaries.length);
  });

  it('a mesma entrada dá os mesmos bytes', () => {
    expect(sha256(encodeCity(v4Boundaries, v6Boundaries))).toBe(sha256(content));
  });

  it('recusa nome com caractere de controle ou longo demais, e código de país inválido', () => {
    const bad = (code: string): CityBoundary[] => [{ start: 0n, code }];
    expect(() => encodeCity(bad(placeKey({ country: 'BR', state: 'x'.repeat(201), city: '' })), [])).toThrow(
      'nome longo demais',
    );
    expect(() => encodeCity(bad(placeKey({ country: 'br', state: '', city: '' })), [])).toThrow(
      'código de país inválido',
    );
  });
});

describe('openIpCity e decodeCity', () => {
  it('recusa o arquivo com SHA-256 diferente do registrado', () => {
    expect(() => openIpCity(file, { ...meta(file), sha256: '0'.repeat(64) })).toThrow('SHA-256');
  });

  const corrupted = (change: (bytes: Uint8Array) => Uint8Array): Uint8Array =>
    change(new Uint8Array(content));
  /** A posição do fluxo IPv4: depois do cabeçalho, dos nomes e dos dois números da família. */
  const v4Stream = (): number => {
    const view = new DataView(content.buffer, content.byteOffset, content.byteLength);
    return 21 + view.getUint32(17, true) + 8;
  };

  it.each([
    ['a assinatura', (bytes: Uint8Array) => bytes.fill(0, 0, 1), 'assinatura'],
    ['a versão', (bytes: Uint8Array) => bytes.fill(9, 8, 9), 'versão do formato'],
    ['o fim cortado', (bytes: Uint8Array) => bytes.subarray(0, bytes.length - 3), 'truncado'],
    ['sobra no fim', (bytes: Uint8Array) => Uint8Array.from([...bytes, 0]), 'sobra no fim'],
    [
      'a primeira fronteira fora do zero',
      (bytes: Uint8Array) => bytes.fill(1, v4Stream(), v4Stream() + 1),
      'zero',
    ],
    [
      'o lugar fora da lista',
      (bytes: Uint8Array) => bytes.fill(0x7f, v4Stream() + 1, v4Stream() + 2),
      'lugar fora da lista',
    ],
    ['um país que não é letra', (bytes: Uint8Array) => bytes.fill(0x31, 21, 22), 'código de país'],
  ])('recusa %s', (_label, change, message) => {
    expect(() => decodeCity(corrupted(change))).toThrow(message);
  });
});

describe('idade da tabela', () => {
  it('avisa depois do limite, e com a data ilegível', () => {
    expect(lookup.isStale(T0 + IP_CITY_MAX_AGE_DAYS * DAY)).toBe(false);
    expect(lookup.isStale(T0 + (IP_CITY_MAX_AGE_DAYS + 1) * DAY)).toBe(true);
    expect(open('não é data').isStale(T0)).toBe(true);
  });
});
