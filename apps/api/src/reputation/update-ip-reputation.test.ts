import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import { IpReputationTable } from './ip-reputation.js';
import { decodeReputation } from './ip-reputation-format.js';

/** O gerador (`scripts/update-ip-reputation.mjs`) de ponta a ponta, com arquivos sintéticos. */
const script = fileURLToPath(new URL('../../../../scripts/update-ip-reputation.mjs', import.meta.url));
const work = mkdtempSync(join(tmpdir(), 'ip-reputation-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));

const ipv4 = (word: number): string =>
  `${word >>> 24}.${(word >>> 16) & 255}.${(word >>> 8) & 255}.${word & 255}`;
const text = (lines: readonly string[]): string => `${lines.join('\n')}\n`;

const NAMES = [
  '13335,"Cloudflare, Inc."',
  '26615,AS26615 - TIM S/A',
  '64512,',
  '64513,"Exemplo ""Fibra"" Ltda"',
];
/** Faixas de 256 endereços, uma sim, uma não, a partir de 11.0.0.0 (antes, 10.255.255.0, reservada). */
const asnV4 = Array.from({ length: 200_000 }, (_, i) => {
  const start = (i === 0 ? 0x0aff_ff00 : 0x0b00_0000 + (i - 1) * 512) >>> 0;
  return `${ipv4(start)},${ipv4(start + 255)},${NAMES[i % NAMES.length] ?? ''}`;
});
/** Um /48 por faixa, a partir de 2a00::. */
const asnV6 = Array.from({ length: 50_000 }, (_, i) => {
  const net = `${(0x2a00 + (i >> 16)).toString(16)}:${(i & 0xffff).toString(16)}:0`;
  return `${net}::,${net}:ffff:ffff:ffff:ffff:ffff,${NAMES[i % NAMES.length] ?? ''}`;
});
const DROP_META = (records: number) =>
  `{"type":"metadata","timestamp":1796302604,"size":1,"records":${records},"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}`;
/** 600 redes /24, de 60.0.0.0 em diante, uma sim, uma não. */
const dropV4Lines = Array.from(
  { length: 600 },
  (_, i) => `{"cidr":"${ipv4(0x3c00_0000 + i * 512)}/24","sblid":"SBL${i}","rir":"ripencc"}`,
);
const dropV6Lines = Array.from(
  { length: 12 },
  (_, i) => `{"cidr":"2a10:${(i + 1).toString(16)}::/32","sblid":"SBL${i}","rir":"ripencc"}`,
);
const DROP_V4 = text([...dropV4Lines, DROP_META(600)]);
const DROP_V6 = text([...dropV6Lines, DROP_META(12)]);
/** 400 saídas a partir de 70.0.0.1; a primeira, também numa rede da DROP; e uma IPv6. */
const torLines = ['60.0.0.9', ...Array.from({ length: 400 }, (_, i) => ipv4(0x4600_0001 + i)), '2a0b::1'];
const TOR = text(torLines);
const V4 = text(asnV4);
const V6 = text(asnV6);

let runs = 0;
interface Run {
  status: number | null;
  stderr: string;
  files: string[];
  dir: string;
}
function run(inputs: { v4?: string; v6?: string; dropV4?: string; dropV6?: string; tor?: string } = {}): Run {
  runs += 1;
  const dir = mkdtempSync(join(work, `${runs}-`));
  const input = mkdtempSync(join(work, `in-${runs}-`));
  const files = {
    'origin-asn-ipv4.csv': inputs.v4 ?? V4,
    'origin-asn-ipv6.csv': inputs.v6 ?? V6,
    'drop_v4.json': inputs.dropV4 ?? DROP_V4,
    'drop_v6.json': inputs.dropV6 ?? DROP_V6,
    torbulkexitlist: inputs.tor ?? TOR,
  };
  const names = Object.entries(files).map(([name, content]) => {
    const path = join(input, name);
    writeFileSync(path, content, 'utf8');
    return path;
  });
  const { status, stderr } = spawnSync(process.execPath, [script, ...names, dir], { encoding: 'utf8' });
  return { status, stderr, files: readdirSync(dir).sort(), dir };
}
const sha256 = (bytes: Uint8Array | string): string => createHash('sha256').update(bytes).digest('hex');
const patched = (lines: readonly string[], index: number, line: string): string =>
  text([...lines.slice(0, index), line, ...lines.slice(index + 1)]);

describe('update-ip-reputation', { timeout: 180_000 }, () => {
  it('gera a tabela e os metadados; a mesma entrada dá os mesmos bytes', () => {
    const first = run();
    expect([first.status, first.stderr]).toEqual([0, expect.stringContaining('200000 faixas') as string]);
    expect(first.files).toEqual(['ip-reputation-meta.ts', 'ip-reputation.bin.gz']);
    const file = readFileSync(join(first.dir, 'ip-reputation.bin.gz'));
    const meta = readFileSync(join(first.dir, 'ip-reputation-meta.ts'), 'utf8');
    const content = gunzipSync(file);
    expect([...file.subarray(0, 10)]).toEqual([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255]);
    for (const hash of [sha256(file), sha256(content), sha256(V4), sha256(DROP_V4), sha256(TOR)]) {
      expect(meta).toContain(hash);
    }
    expect(meta).toContain("copyright: '(c) 2026 The Spamhaus Project SLU'");
    expect(meta).toContain("publishedAt: '2026-12-03T12:56:44.000Z'");
    expect(meta).not.toContain(work);

    const table = new IpReputationTable(decodeReputation(content), '2026-12-03T00:00:00.000Z');
    expect(table.reputationOf('10.255.255.1')).toBeNull(); // reservada
    expect(table.reputationOf('11.0.0.1')).toMatchObject({
      asn: 26615,
      org: 'AS26615 - TIM S/A',
      network: 'mobile',
    });
    expect(table.reputationOf('11.0.2.1')).toMatchObject({ asn: 64512, org: null });
    expect(table.reputationOf('11.0.4.1')).toMatchObject({ asn: 64513, org: 'Exemplo "Fibra" Ltda' });
    expect(table.reputationOf('11.0.6.1')).toMatchObject({ asn: 13335, org: 'Cloudflare, Inc.' });
    expect(table.reputationOf('11.0.1.1')).toBeNull();
    expect(table.reputationOf('2a00:1::1')).toMatchObject({ asn: 26615 });
    expect(table.reputationOf('60.0.0.1')?.lists).toEqual(['spamhaus_drop']);
    expect(table.reputationOf('60.0.0.9')?.lists).toEqual(['spamhaus_drop', 'tor_exit']);
    expect(table.reputationOf('60.0.1.1')).toBeNull();
    expect(table.reputationOf('70.0.0.1')?.lists).toEqual(['tor_exit']);
    expect(table.reputationOf('70.0.1.144')?.lists).toEqual(['tor_exit']);
    expect(table.reputationOf('70.0.1.145')).toBeNull();
    expect(table.reputationOf('2a10:c:1::1')?.lists).toEqual(['spamhaus_drop']);
    expect(table.reputationOf('2a0b::ffff')?.lists).toEqual(['tor_exit']);

    const again = run();
    expect(sha256(readFileSync(join(again.dir, 'ip-reputation.bin.gz')))).toBe(sha256(file));
  });

  it.each<[string, Parameters<typeof run>[0], RegExp]>([
    ['poucas linhas de ASN', { v4: text(asnV4.slice(1)) }, /download incompleto/],
    ['fim de linha do Windows', { v4: V4.replaceAll('\n', '\r\n') }, /fim de linha do Windows/],
    ['última linha cortada', { tor: TOR.slice(0, -1) }, /cortada/],
    ['ASN inválido', { v4: patched(asnV4, 3, '11.0.4.0,11.0.4.255,AS1,x') }, /linha 4: ASN inválido/],
    ['ASN zero', { v4: patched(asnV4, 3, '11.0.4.0,11.0.4.255,0,x') }, /linha 4: ASN inválido/],
    [
      'aspas soltas',
      { v4: patched(asnV4, 3, '11.0.4.0,11.0.4.255,1,"a"b"') },
      /linha 4: nome fora do formato/,
    ],
    ['campo a menos', { v4: patched(asnV4, 3, '11.0.4.0,11.0.4.255') }, /linha 4: não são quatro campos/],
    ['ASN sobreposta', { v4: patched(asnV4, 3, '11.0.2.255,11.0.4.255,1,x') }, /linha 4: fora de ordem/],
    ['famílias trocadas', { v6: V4 }, /ipv6\.csv, linha 1: endereço inválido/],
    ['DROP sem os metadados', { dropV4: text(dropV4Lines) }, /sem os metadados/],
    ['DROP com contagem errada', { dropV4: text([...dropV4Lines, DROP_META(5)]) }, /não bate/],
    [
      'DROP com rede desalinhada',
      { dropV4: patched([...dropV4Lines, DROP_META(600)], 0, '{"cidr":"60.0.0.1/24"}') },
      /linha 1: rede inválida/,
    ],
    [
      'DROP com rede larga demais',
      { dropV4: patched([...dropV4Lines, DROP_META(600)], 0, '{"cidr":"0.0.0.0/0"}') },
      /linha 1: rede inválida/,
    ],
    [
      'DROP que não é JSON',
      { dropV4: patched([...dropV4Lines, DROP_META(600)], 2, 'x') },
      /linha 3: não é JSON/,
    ],
    ['DROP IPv6 no lugar da IPv4', { dropV4: DROP_V6 }, /rede inválida/],
    [
      'Tor com linha que não é endereço',
      { tor: patched(torLines, 5, '70.0.0.300') },
      /linha 6: endereço inválido/,
    ],
    ['Tor com poucas saídas', { tor: text(torLines.slice(0, 100)) }, /download incompleto/],
  ])('recusa e não escreve nada: %s', (_name, inputs, message) => {
    const { status, stderr, files } = run(inputs);
    expect(stderr).toMatch(message);
    expect(status).not.toBe(0);
    expect(files).toEqual([]);
  });

  it('sem os seis argumentos, explica o uso', () => {
    const { status, stderr } = spawnSync(process.execPath, [script, 'a', 'b'], { encoding: 'utf8' });
    expect([status, stderr]).toEqual([2, expect.stringContaining('uso:') as string]);
  });
});
