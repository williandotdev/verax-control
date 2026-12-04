import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { IP_REPUTATION_META } from './data/ip-reputation-meta.js';
import {
  ipReputation,
  isLikelySharedIp,
  loadIpReputation,
  lookupIpNetwork,
  sharedIpReputation,
} from './ip-reputation.js';
import { decodeReputation } from './ip-reputation-format.js';

/** O arquivo que vai na imagem. Depois de atualizar os dados, é este teste que diz se a tabela nova presta. */
const file = readFileSync(new URL('./data/ip-reputation.bin.gz', import.meta.url));
const content = gunzipSync(file);
const tables = decodeReputation(content);
const table = loadIpReputation();
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

const ipv4 = (word: number): string =>
  `${word >>> 24}.${(word >>> 16) & 255}.${(word >>> 8) & 255}.${word & 255}`;

/** Um endereço de cada faixa com o bit `bit` das listas (IPv4). */
function listed(bit: number): string[] {
  const out: string[] = [];
  tables.listV4Flags.forEach((flags, i) => {
    if ((flags & bit) !== 0) out.push(ipv4(tables.listV4Starts[i] ?? 0));
  });
  return out;
}

describe('arquivo e metadados', () => {
  it('são do mesmo gerador, e o arquivo não leva data nem sistema', () => {
    expect(sha256(file)).toBe(IP_REPUTATION_META.sha256);
    expect(sha256(content)).toBe(IP_REPUTATION_META.contentSha256);
    expect([...file.subarray(0, 10)]).toEqual([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255]);
    expect(IP_REPUTATION_META.formatVersion).toBe(1);
    expect(IP_REPUTATION_META.counts).toEqual({
      asns: tables.asns.length - 1,
      asnV4Boundaries: tables.asnV4Starts.length,
      asnV6Boundaries: tables.asnV6Low.length,
      listV4Boundaries: tables.listV4Starts.length,
      listV6Boundaries: tables.listV6Low.length,
    });
    expect(IP_REPUTATION_META.sources.map(({ name }) => name)).toEqual([
      'origin-asn-ipv4.csv',
      'origin-asn-ipv6.csv',
      'drop_v4.json',
      'drop_v6.json',
      'torbulkexitlist',
    ]);
    for (const source of IP_REPUTATION_META.sources) expect(source.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(tables.lists).toEqual(['spamhaus_drop', 'tor_exit']);
  });

  it('leva a data e o aviso de direitos autorais da DROP, como a Spamhaus pede', () => {
    const drop = IP_REPUTATION_META.lists.find(({ id }) => id === 'spamhaus_drop');
    expect(drop?.copyright).toMatch(/^\(c\) \d{4} The Spamhaus Project/);
    expect(new Date(drop?.publishedAt ?? '').toISOString()).toBe(drop?.publishedAt);
  });

  it('a data de geração é legível e não está no futuro', () => {
    expect(new Date(IP_REPUTATION_META.generatedAt).toISOString()).toBe(IP_REPUTATION_META.generatedAt);
    expect(Date.parse(IP_REPUTATION_META.generatedAt)).toBeLessThanOrEqual(Date.now());
    expect(table.generatedAt).toBe(IP_REPUTATION_META.generatedAt);
  });

  it('cabe no orçamento: menos de 4 MB no repositório e de 16 MB em memória', () => {
    expect(file.length).toBeLessThan(4 * 1024 * 1024);
    const bytes = Object.values(tables)
      .filter((value): value is Uint8Array | Uint32Array => ArrayBuffer.isView(value))
      .reduce((sum, array) => sum + array.byteLength, 0);
    expect(bytes).toBeLessThan(16 * 1024 * 1024);
  });

  it('o tamanho de cada fonte não caiu (download incompleto)', () => {
    const entries = Object.fromEntries(IP_REPUTATION_META.sources.map(({ name, entries: n }) => [name, n]));
    expect(entries['origin-asn-ipv4.csv']).toBeGreaterThan(200_000);
    expect(entries['origin-asn-ipv6.csv']).toBeGreaterThan(50_000);
    expect(entries['drop_v4.json']).toBeGreaterThan(500);
    expect(entries['torbulkexitlist']).toBeGreaterThan(300);
    expect(tables.asns.length).toBeGreaterThan(50_000);
  });
});

describe('dados', () => {
  it('endereços conhecidos: nuvens e operadoras', () => {
    expect(table.reputationOf('8.8.8.8')).toMatchObject({
      asn: 15169,
      network: 'hosting',
      sharedIpPossible: false,
    });
    expect(table.reputationOf('2001:4860:4860::8888')).toMatchObject({ asn: 15169, network: 'hosting' });
    expect(table.reputationOf('1.1.1.1')).toMatchObject({ asn: 13335, network: 'hosting' });
  });

  it('os reservados não têm reputação, qualquer que seja a fonte', () => {
    for (const text of ['10.1.2.3', '100.64.0.1', '172.16.0.1', '192.168.0.1', '127.0.0.1', '169.254.1.1']) {
      expect(table.reputationOf(text)).toBeNull();
    }
    for (const text of ['198.51.100.10', '203.0.113.7', '192.0.2.1', '2001:db8::1', 'fe80::1', 'ff02::1']) {
      expect(table.reputationOf(text)).toBeNull();
    }
  });

  it('cada rede da DROP e cada saída do Tor é achada pela consulta', () => {
    const drop = listed(1);
    const tor = listed(2);
    expect(drop.length).toBeGreaterThan(500);
    expect(tor.length).toBeGreaterThan(300);
    for (const ip of drop) expect(table.reputationOf(ip)?.lists).toContain('spamhaus_drop');
    for (const ip of tor) expect(table.reputationOf(ip)?.lists).toContain('tor_exit');
  });

  it('as funções de quem usa de fora nunca lançam e respondem pela tabela embutida', () => {
    expect(sharedIpReputation()).toBe(table);
    expect(ipReputation('8.8.8.8')?.asn).toBe(15169);
    expect(isLikelySharedIp('8.8.8.8')).toBe(false);
    expect(isLikelySharedIp('10.0.0.1')).toBe(false);
    expect(isLikelySharedIp('não é ip')).toBe(false);
    expect(lookupIpNetwork('8.8.8.8')).toEqual({ asn: 15169, org: 'Google LLC', network: 'hosting' });
    expect(lookupIpNetwork('192.168.0.1')).toBeNull();
    const mobile = tables.asns.indexOf(26615);
    expect(mobile).toBeGreaterThan(0);
    // Um endereço da TIM (móvel), achado na própria tabela.
    const at = tables.asnV4Index.indexOf(mobile);
    expect(at).toBeGreaterThan(0);
    const tim = ipv4(tables.asnV4Starts[at] ?? 0);
    expect(isLikelySharedIp(tim)).toBe(true);
    expect(lookupIpNetwork(tim)).toMatchObject({ asn: 26615, network: 'mobile' });
  });
});
