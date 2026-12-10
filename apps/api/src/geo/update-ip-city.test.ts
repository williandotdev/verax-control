import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import { IpCity } from './ip-city.js';
import { decodeCity } from './ip-city-format.js';

/** O gerador (`scripts/update-ip-city.mjs`) de ponta a ponta, com CSV sintéticos no formato da `dbip-city`. */
const script = fileURLToPath(new URL('../../../../scripts/update-ip-city.mjs', import.meta.url));
const work = mkdtempSync(join(tmpdir(), 'ip-city-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));

const LINES = 150_000;
const PLACES = [
  ['BR', 'Sao Paulo', 'Sao Paulo'],
  ['BR', 'Sao Paulo', 'Campinas'],
  ['US', 'Virginia', 'Ashburn'],
  ['JP', 'Saitama', '"Misato, Saitama"'],
  ['SG', '', 'Singapore'],
  ['AN', 'Curacao', 'Willemstad'],
] as const;
const ipv4 = (word: number): string =>
  `${word >>> 24}.${(word >>> 16) & 255}.${(word >>> 8) & 255}.${word & 255}`;
const line = (from: string, to: string, i: number): string => {
  const [country, state, city] = PLACES[i % PLACES.length] ?? PLACES[0];
  return `${from},${to},${country},${state},,${city},,-23.5,-46.6,`;
};
/** Faixas de 256 endereços, uma sim, uma não, a partir de 11.0.0.0 (antes, 10.255.255.0, reservada). */
const v4Lines = Array.from({ length: LINES }, (_, i) => {
  const start = (i === 0 ? 0x0aff_ff00 : 0x0b00_0000 + (i - 1) * 512) >>> 0;
  return line(ipv4(start), ipv4(start + 255), i);
});
/** Um /48 por faixa, a partir de 2a00::. */
const v6Lines = Array.from({ length: LINES }, (_, i) => {
  const net = `${(0x2a00 + (i >> 16)).toString(16)}:${(i & 0xffff).toString(16)}:0`;
  return line(`${net}::`, `${net}:ffff:ffff:ffff:ffff:ffff`, i);
});

let runs = 0;
interface Run {
  status: number | null;
  stderr: string;
  files: string[];
  dir: string;
}
function run(v4: string, v6: string, month = '2026-12'): Run {
  runs += 1;
  const dir = mkdtempSync(join(work, `${runs}-`));
  const input = mkdtempSync(join(work, `in-${runs}-`));
  const names = [join(input, 'dbip-city-ipv4.csv.gz'), join(input, 'dbip-city-ipv6.csv')] as const;
  writeFileSync(names[0], gzipSync(v4));
  writeFileSync(names[1], v6, 'utf8');
  const { status, stderr } = spawnSync(process.execPath, [script, ...names, month, dir], {
    encoding: 'utf8',
  });
  return { status, stderr, files: readdirSync(dir).sort(), dir };
}
const text = (lines: readonly string[]): string => `${lines.join('\n')}\n`;
const V4 = text(v4Lines);
const V6 = text(v6Lines);
const sha256 = (bytes: Uint8Array | string): string => createHash('sha256').update(bytes).digest('hex');

describe('update-ip-city', { timeout: 180_000 }, () => {
  it('gera a tabela e os metadados; a mesma entrada dá os mesmos bytes', () => {
    const first = run(V4, V6);
    expect([first.status, first.stderr]).toEqual([0, expect.stringContaining('150000 faixas') as string]);
    expect(first.files).toEqual(['ip-city-meta.ts', 'ip-city.bin.gz']);
    const file = readFileSync(join(first.dir, 'ip-city.bin.gz'));
    const meta = readFileSync(join(first.dir, 'ip-city-meta.ts'), 'utf8');
    const content = gunzipSync(file);
    expect([...file.subarray(0, 10)]).toEqual([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255]);
    for (const hash of [sha256(file), sha256(content), sha256(V6)]) expect(meta).toContain(hash);
    expect(meta).toContain("name: 'dbip-city-ipv4.csv.gz'");
    expect(meta).toContain("dataMonth: '2026-12'");
    expect(meta).toContain(
      'https://github.com/williandotdev/verax-control/releases/download/dados-ip-city-2026-12/ip-city.bin.gz',
    );
    expect(meta).not.toContain(work);
    expect(first.stderr).toContain(`ADD --checksum=sha256:${sha256(file)} --chmod=0444`);

    const lookup = new IpCity(decodeCity(content), '2026-12-10T00:00:00.000Z');
    expect(lookup.placeOf('10.255.255.1')).toBeNull(); // reservada
    expect(lookup.placeOf(ipv4(0x0b00_0000))).toEqual({
      country: 'BR',
      state: 'Sao Paulo',
      city: 'Campinas',
    });
    expect(lookup.placeOf(ipv4(0x0b00_0000 + 255))).toEqual({
      country: 'BR',
      state: 'Sao Paulo',
      city: 'Campinas',
    });
    expect(lookup.placeOf(ipv4(0x0b00_0000 + 256))).toBeNull();
    expect(lookup.placeOf(ipv4(0x0b00_0000 + 2 * 512))).toEqual({
      country: 'JP',
      state: 'Saitama',
      city: 'Misato, Saitama',
    });
    expect(lookup.placeOf(ipv4(0x0b00_0000 + 3 * 512))).toEqual({
      country: 'SG',
      state: null,
      city: 'Singapore',
    });
    // AN (Antilhas Holandesas, retirado): sem país, sem lugar.
    expect(lookup.placeOf(ipv4(0x0b00_0000 + 4 * 512))).toBeNull();
    expect(lookup.placeOf('2a00::1')).toEqual({ country: 'BR', state: 'Sao Paulo', city: 'Sao Paulo' });
    expect(lookup.placeOf('2a00:2:0:ffff::1')).toEqual({ country: 'US', state: 'Virginia', city: 'Ashburn' });

    const again = run(V4, V6);
    expect(sha256(readFileSync(join(again.dir, 'ip-city.bin.gz')))).toBe(sha256(file));
  });

  /** O CSV com a linha `index` trocada. */
  const patched = (lines: readonly string[], index: number, value: string): string =>
    text([...lines.slice(0, index), value, ...lines.slice(index + 1)]);

  it.each<[string, string, string, RegExp]>([
    ['poucas linhas', text(v4Lines.slice(1)), V6, /download incompleto/],
    ['última linha cortada', V4.slice(0, -1), V6, /cortada/],
    ['famílias trocadas', V6, V4, /linha 1: endereço inválido/],
    ['campo a mais', patched(v4Lines, 3, `${v4Lines[3] ?? ''},x`), V6, /linha 4: não são 10 campos/],
    [
      'aspas sem fechar',
      patched(v4Lines, 3, '11.0.4.0,11.0.4.255,BR,"SP,,X,,0,0,'),
      V6,
      /linha 4: não são 10/,
    ],
    ['invertida', patched(v4Lines, 3, line('11.0.4.255', '11.0.4.0', 0)), V6, /linha 4: faixa invertida/],
    ['sobreposta', patched(v4Lines, 3, line('11.0.2.255', '11.0.4.255', 0)), V6, /linha 4: fora de ordem/],
    [
      'código minúsculo',
      patched(v4Lines, 3, '11.0.4.0,11.0.4.255,br,SP,,X,,0,0,'),
      V6,
      /linha 4: código inválido/,
    ],
    [
      'código desconhecido',
      patched(v4Lines, 3, '11.0.4.0,11.0.4.255,ZZ,SP,,X,,0,0,'),
      V6,
      /linha 4: código fora/,
    ],
    [
      'nome com tab',
      patched(v4Lines, 3, '11.0.4.0,11.0.4.255,BR,S\tP,,X,,0,0,'),
      V6,
      /linha 4: nome com caractere de controle/,
    ],
    [
      'nome longo demais',
      patched(v4Lines, 3, `11.0.4.0,11.0.4.255,BR,SP,,${'x'.repeat(201)},,0,0,`),
      V6,
      /linha 4: nome com caractere de controle ou longo demais/,
    ],
    [
      'IPv6 com zona',
      V4,
      patched(v6Lines, 0, line('2a00::%a', '2a00::1', 0)),
      /ipv6\.csv, linha 1: endereço/,
    ],
  ])('recusa e não escreve nada: %s', (_name, v4, v6, message) => {
    const { status, stderr, files } = run(v4, v6);
    expect(stderr).toMatch(message);
    expect(status).not.toBe(0);
    expect(files).toEqual([]);
  });

  it('sem os argumentos, ou com o mês fora do formato, explica o uso', () => {
    const missing = spawnSync(process.execPath, [script, 'a', 'b', '2026-12'], { encoding: 'utf8' });
    expect([missing.status, missing.stderr]).toEqual([2, expect.stringContaining('uso:') as string]);
    const month = spawnSync(process.execPath, [script, 'a', 'b', '2026-13', work], { encoding: 'utf8' });
    expect([month.status, month.stderr]).toEqual([2, expect.stringContaining('AAAA-MM') as string]);
  });
});
