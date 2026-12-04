import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { buildV4, buildV6, type SourceRange } from '../geo/ip-country-format.js';
import {
  IP_REPUTATION_MAX_AGE_DAYS,
  IpReputationTable,
  type IpReputationMeta,
  openIpReputation,
} from './ip-reputation.js';
import {
  decodeReputation,
  encodeReputation,
  type ReputationInput,
  REPUTATION_FORMAT_VERSION,
} from './ip-reputation-format.js';

/** Uma tabela pequena, montada pelo mesmo caminho do gerador (`buildV4`/`buildV6` da tabela de países). */
const v4 = (text: string): bigint =>
  BigInt(text.split('.').reduce((sum, part) => sum * 256 + Number(part), 0));
const v6 = (hex: string): bigint => BigInt(`0x${hex}`);
const range = (start: bigint, end: bigint, code: string): SourceRange => ({ start, end, code });

const INPUT: ReputationInput = {
  lists: ['spamhaus_drop', 'tor_exit'],
  asns: [
    { asn: 13335, org: 'Cloudflare, Inc.' },
    { asn: 26615, org: 'AS26615 - TIM S/A' },
    { asn: 28573, org: 'Claro NXT Telecomunicações Ltda' },
    { asn: 64512, org: null },
    { asn: 4_200_000_000, org: 'Provedor Exemplo Fibra' },
  ],
  asnV4: buildV4([
    range(v4('1.1.1.0'), v4('1.1.1.255'), '13335'),
    range(v4('10.0.0.0'), v4('10.0.0.255'), '64512'), // reservado: some da tabela
    range(v4('177.0.0.0'), v4('177.0.255.255'), '28573'),
    range(v4('189.40.0.0'), v4('189.40.255.255'), '26615'),
    range(v4('200.0.0.0'), v4('200.0.0.255'), '4200000000'),
    range(v4('201.0.0.0'), v4('201.0.0.255'), '64512'),
  ]),
  asnV6: buildV6([
    range(v6('26064700000000000000000000000000'), v6('2606470000000000ffffffffffffffff'), '13335'),
    range(v6('28040000000000000000000000000000'), v6('2804ffffffffffffffffffffffffffff'), '28573'),
  ]),
  listV4: buildV4([
    range(v4('5.5.0.0'), v4('5.5.255.255'), '1'), // DROP, sem ASN
    range(v4('177.0.0.7'), v4('177.0.0.7'), '2'), // Tor numa operadora
    range(v4('189.40.1.0'), v4('189.40.1.255'), '3'), // as duas
  ]),
  listV6: buildV6([
    range(v6('2a0b00000000000000000000000000ff'), v6('2a0b00000000000000000000000000ff'), '2'),
  ]),
};
const content = encodeReputation(INPUT);
const GENERATED_AT = '2026-12-03T12:00:00.000Z';
const table = new IpReputationTable(decodeReputation(content), GENERATED_AT);
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

describe('formato', () => {
  it('a mesma entrada dá os mesmos bytes, e a leitura devolve o que foi gravado', () => {
    expect(sha256(encodeReputation(INPUT))).toBe(sha256(content));
    const tables = decodeReputation(content);
    expect(tables.lists).toEqual(['spamhaus_drop', 'tor_exit']);
    expect([...tables.asns]).toEqual([0, 13335, 26615, 28573, 64512, 4_200_000_000]);
    expect(tables.asnV4Starts[0]).toBe(0);
    expect(tables.listV4Flags[0]).toBe(0);
  });

  /** O conteúdo com o byte `at` trocado por `value`. */
  const patched = (at: number, value: number): Uint8Array => {
    const copy = new Uint8Array(content);
    copy[at] = value;
    return copy;
  };

  it.each<[string, Uint8Array, RegExp]>([
    ['assinatura', patched(0, 0), /assinatura/],
    ['versão', patched(8, REPUTATION_FORMAT_VERSION + 1), /versão do formato/],
    ['truncado', content.subarray(0, content.length - 1), /truncado|quantidade/],
    ['sobra no fim', Uint8Array.from([...content, 0]), /sobra no fim/],
    ['vazio', new Uint8Array(0), /truncado/],
  ])('recusa o conteúdo corrompido: %s', (_name, bytes, message) => {
    expect(() => decodeReputation(bytes)).toThrow(message);
  });

  it('recusa na gravação o que a leitura recusaria', () => {
    expect(() => encodeReputation({ ...INPUT, asns: [...INPUT.asns].reverse() })).toThrow(/fora de ordem/);
    expect(() => encodeReputation({ ...INPUT, lists: ['Spamhaus DROP'] })).toThrow(/nome de lista/);
    expect(() => encodeReputation({ ...INPUT, asns: INPUT.asns.slice(1) })).toThrow(/ASN fora da lista/);
    expect(() => encodeReputation({ ...INPUT, lists: ['spamhaus_drop'] })).toThrow(/bits de lista/);
    expect(() => encodeReputation({ ...INPUT, asns: [{ asn: 1, org: 'x'.repeat(129) }] })).toThrow(
      /longo demais/,
    );
  });

  it('recusa nome de operadora com caractere de controle ou fora do UTF-8', () => {
    const named = (org: string): Uint8Array =>
      encodeReputation({
        ...INPUT,
        asns: INPUT.asns.map((entry) => ({ ...entry, org: entry.asn === 13335 ? org : entry.org })),
      });
    // Mesmo tamanho em bytes que "Cloudflare, Inc.", para trocar só os bytes do nome.
    const good = named('Cloudflare, Inc.');
    const at = Buffer.from(good).indexOf('Cloudflare');
    const control = new Uint8Array(good);
    control[at] = 0x0a;
    expect(() => decodeReputation(control)).toThrow(/nome de operadora/);
    const broken = new Uint8Array(good);
    broken[at] = 0xc3;
    expect(() => decodeReputation(broken)).toThrow(/UTF-8/);
  });
});

describe('consulta', () => {
  it('IPv4: ASN, operadora, tipo de rede e listas', () => {
    expect(table.reputationOf('1.1.1.1')).toEqual({
      lists: [],
      asn: 13335,
      org: 'Cloudflare, Inc.',
      network: 'hosting',
      sharedIpPossible: false,
      asOf: GENERATED_AT,
    });
    expect(table.reputationOf('177.0.0.7')).toMatchObject({
      lists: ['tor_exit'],
      asn: 28573,
      network: 'residential',
      sharedIpPossible: true,
    });
    expect(table.reputationOf('177.0.0.8')?.lists).toEqual([]);
    expect(table.reputationOf('189.40.1.10')).toMatchObject({
      lists: ['spamhaus_drop', 'tor_exit'],
      asn: 26615,
      org: 'AS26615 - TIM S/A',
      network: 'mobile',
    });
    // Na DROP e fora de qualquer ASN.
    expect(table.reputationOf('5.5.5.5')).toMatchObject({
      lists: ['spamhaus_drop'],
      asn: null,
      org: null,
      network: 'unknown',
    });
    // ASN sem nome e ASN de 32 bits, classificado pelo nome.
    expect(table.reputationOf('201.0.0.1')).toMatchObject({ asn: 64512, org: null, network: 'unknown' });
    expect(table.reputationOf('200.0.0.1')).toMatchObject({ asn: 4_200_000_000, network: 'residential' });
  });

  it('IPv6 pelo /64, o IPv4 mapeado e o NAT64 pelo IPv4', () => {
    expect(table.reputationOf('2606:4700::1111')?.asn).toBe(13335);
    expect(table.reputationOf('2804:14c:1:2::abcd')).toMatchObject({ asn: 28573, sharedIpPossible: true });
    // A saída do Tor de um endereço só marca o /64 dela.
    expect(table.reputationOf('2a0b::1')?.lists).toEqual(['tor_exit']);
    expect(table.reputationOf('2a0b:0:0:1::1')).toBeNull();
    expect(table.reputationOf('::ffff:1.1.1.1')?.asn).toBe(13335);
    expect(table.reputationOf('64:ff9b::101:101')?.asn).toBe(13335);
    expect(table.reputationOf('fe80::1%eth0')).toBeNull();
  });

  it('sem nada a dizer: reservado, fora da base ou texto que não é endereço', () => {
    for (const text of [
      '10.0.0.1',
      '100.64.0.1',
      '192.168.1.1',
      '127.0.0.1',
      '203.0.113.5',
      '2001:db8::1',
      '::1',
    ]) {
      expect(table.reputationOf(text)).toBeNull();
    }
    expect(table.reputationOf('9.9.9.9')).toBeNull();
    for (const text of [
      '',
      'x',
      '1.1.1',
      '01.1.1.1',
      '1.1.1.1 ',
      '1.1.1.256',
      '::g',
      null as unknown as string,
    ]) {
      expect(table.reputationOf(text)).toBeNull();
    }
  });

  it('a rede do endereço, para o histórico do cliente', () => {
    expect(table.networkOf('189.40.0.1')).toEqual({
      asn: 26615,
      org: 'AS26615 - TIM S/A',
      network: 'mobile',
    });
    expect(table.networkOf('5.5.5.5')).toBeNull();
    expect(table.networkOf('10.1.1.1')).toBeNull();
  });

  it('a idade da tabela: velha passa de 90 dias, e a data ilegível também', () => {
    const generated = Date.parse(GENERATED_AT);
    const day = 24 * 60 * 60_000;
    expect(table.isStale(generated + IP_REPUTATION_MAX_AGE_DAYS * day)).toBe(false);
    expect(table.isStale(generated + (IP_REPUTATION_MAX_AGE_DAYS + 1) * day)).toBe(true);
    expect(table.isStale(generated - day)).toBe(false);
    expect(new IpReputationTable(decodeReputation(content), 'sem data').isStale(generated)).toBe(true);
  });
});

describe('abertura', () => {
  const file = gzipSync(content);
  const meta = (overrides: Partial<IpReputationMeta> = {}): IpReputationMeta => ({
    formatVersion: REPUTATION_FORMAT_VERSION,
    generatedAt: GENERATED_AT,
    sources: [],
    lists: [],
    counts: { asns: 5, asnV4Boundaries: 0, asnV6Boundaries: 0, listV4Boundaries: 0, listV6Boundaries: 0 },
    sha256: sha256(file),
    contentSha256: sha256(content),
    ...overrides,
  });

  it('confere o SHA-256 do arquivo antes de abrir', () => {
    expect(openIpReputation(file, meta()).reputationOf('1.1.1.1')?.asn).toBe(13335);
    expect(() => openIpReputation(file, meta({ sha256: '0'.repeat(64) }))).toThrow(/SHA-256/);
    const tampered = new Uint8Array(file);
    const at = tampered.length - 9;
    tampered[at] = (tampered[at] ?? 0) ^ 1;
    expect(() => openIpReputation(tampered, meta())).toThrow(/SHA-256/);
  });
});
