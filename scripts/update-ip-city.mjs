// Gera a tabela de cidade e estado por endereço IP (apps/api/src/geo/) a partir dos dois CSV da base `dbip-city` (DB-IP
// Lite, CC BY 4.0) publicados pelo projeto sapics/ip-location-db (https://github.com/sapics/ip-location-db), já baixados.
// Não acessa a rede: quem roda baixa os arquivos e confere o SHA-256 publicado com eles (apps/api/src/geo/data/README.md).
//
//   node --max-old-space-size=6144 scripts/update-ip-city.mjs dbip-city-ipv4.csv.gz dbip-city-ipv6.csv.gz 2026-12 <pasta>
//
// Escreve, na pasta dada, `ip-city.bin.gz` (os mesmos CSV dão sempre os mesmos bytes; a data fica só no outro arquivo) e
// `ip-city-meta.ts`. O primeiro NÃO vai para o git (uns 14 MB a cada mês): sobe para o release de dados do repositório, e o
// Dockerfile da API o baixa com o SHA-256 fixado. O segundo vai para apps/api/src/geo/data/. Qualquer linha inválida, fora
// de ordem, sobreposta ou com código de país desconhecido para tudo, sem escrever nada. Roda o TypeScript do módulo direto
// (o Node remove os tipos). Aceita os CSV com ou sem gzip.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { basename, join } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { format, resolveConfig } from 'prettier';
import { resolveCountryCode } from '../apps/api/src/geo/country-codes.ts';
import {
  CITY_FORMAT_VERSION,
  decodeCity,
  encodeCity,
  MAX_CITY_NAME_BYTES,
  placeAt,
  placeKey,
  readBoundaries,
} from '../apps/api/src/geo/ip-city-format.ts';
import { buildV4, buildV6 } from '../apps/api/src/geo/ip-country-format.ts';

/** Hoje são 3,6 e 3,9 milhões de linhas: abaixo disto, o download está incompleto. */
const MIN_LINES = 150_000;
const MAX_FILE_BYTES = 1024 * 1024 * 1024;
/** Os campos da linha: início, fim, país, estado, estado 2, cidade, CEP, latitude, longitude e fuso. Só os 4 primeiros e a cidade são lidos. */
const FIELDS = 10;
const REPOSITORY = 'williandotdev/verax-control';

const [v4File, v6File, month, outDir, extra] = process.argv.slice(2);
if (outDir === undefined || extra !== undefined) {
  console.error(
    'uso: node scripts/update-ip-city.mjs <ipv4.csv[.gz]> <ipv6.csv[.gz]> <AAAA-MM> <pasta de saída>',
  );
  process.exit(2);
}
const monthMatch = /^(\d{4})-(\d{2})$/.exec(month);
if (monthMatch === null || Number(monthMatch[2]) < 1 || Number(monthMatch[2]) > 12) {
  console.error('o mês da base vai como AAAA-MM (o `dbip_ym` do package.json da base)');
  process.exit(2);
}

// eslint-disable-next-line security/detect-non-literal-fs-filename -- CSV baixado, passado na linha de comando
const read = (file) => readFileSync(file);
// eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta de saída, passada na linha de comando
const write = (name, data) => writeFileSync(join(outDir, name), data);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const ipv4ToBigInt = (text) => BigInt(text.split('.').reduce((sum, part) => sum * 256 + Number(part), 0));

/** O IPv6 com IPv4 embutido ou com zona passaria no `isIP`, e não é o que a fonte publica. */
const isAddress = (text, version) =>
  isIP(text) === version && (version === 4 || !(text.includes('.') || text.includes('%')));
const isCode = (text) => text.length === 2 && [...text].every((char) => char >= 'A' && char <= 'Z');

/** Só o que `isAddress` já aceitou. */
function ipv6ToBigInt(text) {
  const side = (part) => (part === '' ? [] : part.split(':'));
  const [head, tail] = text.split('::').map(side);
  const groups =
    tail === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  return BigInt(`0x${groups.map((group) => group.padStart(4, '0')).join('')}`);
}

/** Os campos de uma linha de CSV (RFC 4180: o campo entre aspas pode ter vírgula, e `""` é uma aspa), caractere a caractere. */
function fieldsOf(line) {
  const out = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (quoted) {
      if (char !== '"') current += char;
      else if (line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else quoted = false;
    } else if (char === '"' && current === '') quoted = true;
    else if (char === ',') {
      out.push(current);
      current = '';
    } else current += char;
  }
  if (quoted) return null;
  out.push(current);
  return out;
}

const encoder = new TextEncoder();
/** Um nome da fonte: sem caractere de controle (o tab separa a chave do lugar) e até o teto do formato. */
function isName(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 32 || code === 127) return false;
  }
  return encoder.encode(text).length <= MAX_CITY_NAME_BYTES;
}

/** As faixas de um CSV da `dbip-city`, conferidas linha a linha. As chaves dos lugares são uma só por texto. */
function parse(file, version, keys) {
  const raw = read(file);
  if (raw.length > MAX_FILE_BYTES) throw new Error(`${basename(file)}: arquivo grande demais`);
  const bytes = file.endsWith('.gz') ? gunzipSync(raw, { maxOutputLength: MAX_FILE_BYTES }) : raw;
  const lines = new TextDecoder('utf-8', { fatal: true }).decode(bytes).split('\n');
  if (lines.pop() !== '') throw new Error(`${basename(file)}: a última linha está cortada`);
  if (lines.length < MIN_LINES) {
    throw new Error(
      `${basename(file)}: ${lines.length} linhas, menos que ${MIN_LINES}: download incompleto?`,
    );
  }
  const toBigInt = version === 4 ? ipv4ToBigInt : ipv6ToBigInt;
  const ranges = [];
  let dropped = 0;
  let previous = -1n;
  lines.forEach((line, i) => {
    const fail = (reason) => {
      throw new Error(`${basename(file)}, linha ${i + 1}: ${reason}: ${JSON.stringify(line.slice(0, 120))}`);
    };
    const fields = fieldsOf(line);
    if (fields === null || fields.length !== FIELDS) fail(`não são ${FIELDS} campos`);
    const [from, to, source, state, , city] = fields;
    if (!isAddress(from, version) || !isAddress(to, version)) fail('endereço inválido');
    const start = toBigInt(from);
    const end = toBigInt(to);
    if (start > end) fail('faixa invertida');
    if (start <= previous) fail('fora de ordem ou sobreposta à anterior');
    previous = end;
    if (!isCode(source)) fail('código inválido');
    const code = resolveCountryCode(source);
    if (code === undefined) fail('código fora da ISO 3166-1 e de SPECIAL_CODES (country-codes.ts)');
    if (!isName(state) || !isName(city)) fail('nome com caractere de controle ou longo demais');
    if (code === null) {
      dropped += 1;
      return;
    }
    const key = placeKey({ country: code, state, city });
    let interned = keys.get(key);
    if (interned === undefined) {
      interned = key;
      keys.set(key, key);
    }
    ranges.push({ start, end, code: interned });
  });
  console.error(`${basename(file)}: ${lines.length} faixas (${dropped} de código sem país)`);
  return { ranges, source: { name: basename(file), sha256: sha256(raw), ranges: lines.length } };
}

/** O que se vai gravar, lido de volta, é a mesma tabela: cada fronteira, com o início e o lugar. */
function verify(tables, family, boundaries, wide) {
  let i = 0;
  let same = tables[family].count === boundaries.length;
  if (same) {
    readBoundaries(tables[family], (high, low, place) => {
      const expected = boundaries[i];
      i += 1;
      if (!same || expected === undefined) return;
      const start = wide ? (BigInt(high) << 32n) | BigInt(low) : BigInt(low);
      const key = place === 0 ? null : placeKey(placeAt(tables, place));
      if (start !== expected.start || key !== expected.code) same = false;
    });
  }
  if (!same) throw new Error(`a tabela ${family} lida de volta é diferente da montada`);
}

const keys = new Map();
const v4Input = parse(v4File, 4, keys);
const v4 = buildV4(v4Input.ranges);
v4Input.ranges.length = 0;
const v6Input = parse(v6File, 6, keys);
const v6 = buildV6(v6Input.ranges);
v6Input.ranges.length = 0;
keys.clear();
const content = encodeCity(v4, v6);
const tables = decodeCity(content);
verify(tables, 'v4', v4, false);
verify(tables, 'v6', v6, true);

const file = gzipSync(content, { level: 9 });
// Cabeçalho sem nome nem hora (o zlib já escreve assim) e sem o sistema de quem gerou (RFC 1952, byte 9: 255 é desconhecido).
file.fill(0, 4, 8);
file[9] = 255;

const release = `dados-ip-city-${month}`;
const meta = {
  formatVersion: CITY_FORMAT_VERSION,
  generatedAt: new Date().toISOString(),
  dataMonth: month,
  sources: [v4Input.source, v6Input.source],
  counts: {
    states: tables.stateCountry.length,
    places: tables.placeState.length - 1,
    v4Boundaries: v4.length,
    v6Boundaries: v6.length,
  },
  url: `https://github.com/${REPOSITORY}/releases/download/${release}/ip-city.bin.gz`,
  sha256: sha256(file),
  contentSha256: sha256(content),
};
const target = fileURLToPath(new URL('../apps/api/src/geo/data/ip-city-meta.ts', import.meta.url));
const source = `import type { IpCityMeta } from '../ip-city.js';

/**
 * GERADO por \`scripts/update-ip-city.mjs\` junto com \`ip-city.bin.gz\`; não editar à mão. Fonte, licença (CC BY 4.0, com o
 * crédito à DB-IP na tela) e como atualizar: README.md. O arquivo não vai no git: o Dockerfile da API o baixa de \`url\`, com
 * o mesmo SHA-256.
 */
export const IP_CITY_META: IpCityMeta = ${JSON.stringify(meta)};
`;
const metaText = await format(source, { ...(await resolveConfig(target)), parser: 'typescript' });

write('ip-city.bin.gz', file);
write('ip-city-meta.ts', metaText);
console.error(
  `${meta.counts.v4Boundaries} fronteiras IPv4, ${meta.counts.v6Boundaries} IPv6, ${meta.counts.places} lugares, ` +
    `${meta.counts.states} estados, ${file.length} bytes (${content.length} sem o gzip)`,
);
console.error(`release: ${release}; linha do Dockerfile:`);
console.error(
  `ADD --checksum=sha256:${meta.sha256} --chmod=0444 \\\n  ${meta.url} /app/dist/geo/data/ip-city.bin.gz`,
);
