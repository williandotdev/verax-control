import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { IP_CITY_META } from './data/ip-city-meta.js';
import { IP_CITY_FILE, openIpCity } from './ip-city.js';
import { decodeCity, readBoundaries } from './ip-city-format.js';

/**
 * A tabela de cidade não vai no git (uns 14 MB a cada mês): a imagem a baixa na montagem, do release de dados, com o
 * SHA-256 fixado. Aqui, sempre: o Dockerfile baixa o arquivo descrito pelos metadados. Com o arquivo gerado na máquina
 * (`scripts/update-ip-city.mjs`, ao atualizar a base), o resto confere a tabela nova; sem ele (o CI), só a primeira parte
 * roda. Na imagem, quem confere a carga é `scripts/test-api-image.sh`.
 */
const dockerfile = readFileSync(new URL('../../Dockerfile', import.meta.url), 'utf8');
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

describe('metadados e Dockerfile', () => {
  it('o Dockerfile baixa o arquivo dos metadados, com o SHA-256 deles, para onde a API o procura', () => {
    expect(IP_CITY_META.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(IP_CITY_META.url).toBe(
      `https://github.com/williandotdev/verax-control/releases/download/dados-ip-city-${IP_CITY_META.dataMonth}/ip-city.bin.gz`,
    );
    const lines = dockerfile.split('\n');
    const at = lines.findIndex(
      (line) => line.startsWith('ADD --checksum=sha256:') && line.includes('--chmod'),
    );
    expect(at).toBeGreaterThan(-1);
    expect(lines[at]).toBe(`ADD --checksum=sha256:${IP_CITY_META.sha256} --chmod=0444 \\`);
    expect(lines[at + 1]?.trim()).toBe(`${IP_CITY_META.url} /app/dist/geo/data/ip-city.bin.gz`);
    // Só no alvo da API: a imagem das migrations não consulta endereço.
    const api = lines.findIndex((line) => line.startsWith('FROM runtime AS api'));
    expect(api).toBeGreaterThan(-1);
    expect(at).toBeGreaterThan(api);
  });

  it('a data de geração e o mês da base são legíveis, e as fontes são as duas da dbip-city', () => {
    expect(new Date(IP_CITY_META.generatedAt).toISOString()).toBe(IP_CITY_META.generatedAt);
    expect(IP_CITY_META.dataMonth).toMatch(/^\d{4}-(0[1-9]|1[0-2])$/);
    expect(IP_CITY_META.sources.map(({ name }) => name)).toEqual([
      'dbip-city-ipv4.csv.gz',
      'dbip-city-ipv6.csv.gz',
    ]);
    for (const source of IP_CITY_META.sources) {
      expect(source.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(source.ranges).toBeGreaterThan(1_000_000);
    }
  });
});

describe.skipIf(!existsSync(IP_CITY_FILE))('o arquivo gerado na máquina', () => {
  const file = existsSync(IP_CITY_FILE) ? readFileSync(IP_CITY_FILE) : new Uint8Array();
  const content =
    file.length === 0 ? new Uint8Array() : gunzipSync(file, { maxOutputLength: 128 * 1024 * 1024 });

  it('é o dos metadados, sem data nem sistema no gzip', () => {
    expect(sha256(file)).toBe(IP_CITY_META.sha256);
    expect(sha256(content)).toBe(IP_CITY_META.contentSha256);
    expect([...file.subarray(0, 10)]).toEqual([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255]);
  });

  it('cabe no orçamento: menos de 16 MB baixados e de 40 MB em memória', () => {
    const tables = decodeCity(content);
    expect(IP_CITY_META.counts).toEqual({
      states: tables.stateCountry.length,
      places: tables.placeState.length - 1,
      v4Boundaries: tables.v4.count,
      v6Boundaries: tables.v6.count,
    });
    expect(file.length).toBeLessThan(16 * 1024 * 1024);
    const arrays = [
      tables.names,
      tables.stateCountry,
      tables.stateStart,
      tables.stateLength,
      tables.placeState,
      tables.placeStart,
      tables.placeLength,
      ...[tables.v4, tables.v6].flatMap((family) => [
        family.stream,
        family.blockHigh,
        family.blockLow,
        family.blockAt,
      ]),
    ];
    expect(arrays.reduce((sum, array) => sum + array.byteLength, 0)).toBeLessThan(40 * 1024 * 1024);
    let ipv4 = 0;
    readBoundaries(tables.v4, () => {
      ipv4 += 1;
    });
    expect(ipv4).toBe(tables.v4.count);
  });

  it('diz o lugar de endereços conhecidos, e nada dos reservados', () => {
    const lookup = openIpCity(file, IP_CITY_META);
    // NIC.br (200.160.0.0/20), em São Paulo; o país e o estado, que não mudam de um mês para o outro.
    expect(lookup.placeOf('200.160.2.3')).toMatchObject({
      country: 'BR',
      state: expect.any(String) as string,
    });
    expect(lookup.placeOf('8.8.8.8')).toMatchObject({ country: 'US' });
    for (const reserved of [
      '10.0.0.1',
      '192.168.1.1',
      '100.64.0.1',
      '203.0.113.7',
      '2001:db8::1',
      'fe80::1',
    ]) {
      expect(lookup.placeOf(reserved)).toBeNull();
    }
  });
});
