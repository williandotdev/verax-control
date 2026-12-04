// Gera a tabela de reputação de endereço IP (apps/api/src/reputation/data/) a partir dos arquivos públicos já baixados:
// a base `origin-asn` do projeto sapics/ip-location-db (ASN e operadora, IPv4 e IPv6), a lista DROP da Spamhaus (IPv4 e
// IPv6, em JSON por linha) e a lista de saídas da rede Tor. Não acessa a rede: quem roda baixa os arquivos (e confere o
// SHA-256 publicado com os da sapics). Fontes, licenças e endereços: apps/api/src/reputation/data/README.md.
//
//   node scripts/update-ip-reputation.mjs origin-asn-ipv4.csv origin-asn-ipv6.csv drop_v4.json drop_v6.json \
//     torbulkexitlist apps/api/src/reputation/data
//
// Escreve `ip-reputation.bin.gz` (os mesmos arquivos dão sempre os mesmos bytes; a data fica só no outro arquivo) e
// `ip-reputation-meta.ts`. Qualquer linha inválida, fora de ordem ou sobreposta para tudo, sem escrever nada. Roda o
// TypeScript dos módulos direto (o Node remove os tipos).
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { basename, join } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { format, resolveConfig } from 'prettier';
import { buildV4, buildV6 } from '../apps/api/src/geo/ip-country-format.ts';
import {
  decodeReputation,
  encodeReputation,
  MAX_ORG_BYTES,
  REPUTATION_FORMAT_VERSION,
} from '../apps/api/src/reputation/ip-reputation-format.ts';

/** As listas, na ordem dos bits (a primeira é o bit 1). O mesmo nome do contrato (`IP_REPUTATION_LISTS`). */
const LISTS = ['spamhaus_drop', 'tor_exit'];
/** Abaixo disto, o download está incompleto (hoje: 447 mil e 128 mil faixas de ASN, 1.759 e 90 redes da DROP, 1.284 saídas do Tor). */
const MIN_ASN_V4 = 200_000;
const MIN_ASN_V6 = 50_000;
const MIN_DROP_V4 = 500;
const MIN_DROP_V6 = 10;
const MIN_TOR = 300;
const MAX_FILE_BYTES = 128 * 1024 * 1024;

const args = process.argv.slice(2);
if (args.length !== 6) {
  console.error(
    'uso: node scripts/update-ip-reputation.mjs <origin-asn-ipv4.csv> <origin-asn-ipv6.csv> <drop_v4.json> <drop_v6.json> <torbulkexitlist> <pasta de saída>',
  );
  process.exit(2);
}
const [asnV4File, asnV6File, dropV4File, dropV6File, torFile, outDir] = args;

const read = (file) => {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- arquivo baixado, passado na linha de comando
  const bytes = readFileSync(file);
  if (bytes.length > MAX_FILE_BYTES) throw new Error(`${basename(file)}: arquivo grande demais`);
  return bytes;
};
// eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta de saída, passada na linha de comando
const write = (name, data) => writeFileSync(join(outDir, name), data);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const ipv4ToBigInt = (text) => BigInt(text.split('.').reduce((sum, part) => sum * 256 + Number(part), 0));

/** O IPv6 com IPv4 embutido ou com zona passaria no `isIP`, e não é o que as fontes publicam. */
const isAddress = (text, version) =>
  isIP(text) === version && (version === 4 || !(text.includes('.') || text.includes('%')));

/** Só o que `isAddress` já aceitou. */
function ipv6ToBigInt(text) {
  const side = (part) => (part === '' ? [] : part.split(':'));
  const [head, tail] = text.split('::').map(side);
  const groups =
    tail === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  return BigInt(`0x${groups.map((group) => group.padStart(4, '0')).join('')}`);
}

const toBigInt = (text, version) => (version === 4 ? ipv4ToBigInt(text) : ipv6ToBigInt(text));
const WIDTH = { 4: 32, 6: 128 };

/** As linhas de um arquivo de texto, sem a última vazia; recusa a última cortada e o fim de linha do Windows. */
function lines(file, bytes) {
  const text = bytes.toString('utf8');
  if (text.includes('\r')) throw new Error(`${basename(file)}: fim de linha do Windows (\\r)`);
  if (text.includes('�')) throw new Error(`${basename(file)}: fora do UTF-8`);
  const all = text.split('\n');
  if (all.pop() !== '') throw new Error(`${basename(file)}: a última linha está cortada`);
  return all;
}

/** O nome da operadora: sem caractere de controle, espaços simples e até `MAX_ORG_BYTES` em UTF-8 (sem partir um caractere). */
function cleanOrg(text) {
  const isControl = (char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029;
  };
  let org = [...text.normalize('NFC')].map((char) => (isControl(char) ? ' ' : char)).join('');
  org = org.replace(/\s+/g, ' ').trim();
  const encoder = new TextEncoder();
  while (encoder.encode(org).length > MAX_ORG_BYTES) org = [...org].slice(0, -1).join('').trimEnd();
  return org === '' ? null : org;
}

/** O campo do nome: sem aspas, ou entre aspas com `""` por aspa; null se está fora do formato. */
function orgField(raw) {
  if (!raw.startsWith('"')) return raw.includes('"') ? null : raw;
  if (raw.length < 2 || !raw.endsWith('"')) return null;
  const inner = raw.slice(1, -1);
  if (inner.replaceAll('""', '').includes('"')) return null;
  return inner.replaceAll('""', '"');
}

/** As faixas de um CSV `início,fim,asn,operadora`, conferidas linha a linha; e o nome de cada ASN. */
function parseAsn(file, version, names, minimum) {
  const bytes = read(file);
  const all = lines(file, bytes);
  if (all.length < minimum) {
    throw new Error(`${basename(file)}: ${all.length} linhas, menos que ${minimum}: download incompleto?`);
  }
  const ranges = [];
  let previous = -1n;
  all.forEach((line, i) => {
    const fail = (reason) => {
      throw new Error(`${basename(file)}, linha ${i + 1}: ${reason}: ${JSON.stringify(line.slice(0, 120))}`);
    };
    const first = line.indexOf(',');
    const second = line.indexOf(',', first + 1);
    const third = line.indexOf(',', second + 1);
    if (first < 0 || second < 0 || third < 0) fail('não são quatro campos');
    const from = line.slice(0, first);
    const to = line.slice(first + 1, second);
    const asnText = line.slice(second + 1, third);
    const raw = orgField(line.slice(third + 1));
    if (!isAddress(from, version) || !isAddress(to, version)) fail('endereço inválido');
    if (!/^[1-9]\d{0,9}$/.test(asnText) || Number(asnText) > 0xffff_ffff) fail('ASN inválido');
    if (raw === null) fail('nome fora do formato do CSV');
    const start = toBigInt(from, version);
    const end = toBigInt(to, version);
    if (start > end) fail('faixa invertida');
    if (start <= previous) fail('fora de ordem ou sobreposta à anterior');
    previous = end;
    const asn = Number(asnText);
    const org = cleanOrg(raw);
    const known = names.get(asn);
    // A fonte dá um nome só por ASN; havendo dois, fica o primeiro que tem nome.
    if (known === undefined || (known === null && org !== null)) names.set(asn, org);
    ranges.push({ start, end, code: asnText });
  });
  console.error(`${basename(file)}: ${all.length} faixas`);
  return { ranges, source: { name: basename(file), sha256: sha256(bytes), entries: all.length } };
}

/** Uma rede em CIDR: a faixa, ou null. */
function cidrRange(text, version) {
  const slash = text.indexOf('/');
  if (slash < 0) return null;
  const address = text.slice(0, slash);
  const bits = text.slice(slash + 1);
  if (!isAddress(address, version) || !/^\d{1,3}$/.test(bits)) return null;
  const width = WIDTH[version];
  const prefix = Number(bits);
  if (prefix > width || prefix < 8) return null;
  const start = toBigInt(address, version);
  const size = 1n << BigInt(width - prefix);
  if (start % size !== 0n) return null;
  return { start, end: start + size - 1n };
}

/** A DROP da Spamhaus: uma rede por linha (`{"cidr":...}`) e, no fim, os metadados (data e direitos autorais). */
function parseDrop(file, version, minimum) {
  const bytes = read(file);
  const all = lines(file, bytes);
  const ranges = [];
  let meta = null;
  all.forEach((line, i) => {
    const fail = (reason) => {
      throw new Error(`${basename(file)}, linha ${i + 1}: ${reason}: ${JSON.stringify(line.slice(0, 120))}`);
    };
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      fail('não é JSON');
    }
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) fail('não é um objeto');
    if (entry.type === 'metadata') {
      if (meta !== null || i !== all.length - 1) fail('metadados repetidos ou fora do fim');
      if (!Number.isInteger(entry.timestamp) || typeof entry.copyright !== 'string')
        fail('metadados incompletos');
      if (entry.records !== all.length - 1) fail('a quantidade de redes não bate com a dos metadados');
      if (!/^\(c\) \d{4} The Spamhaus Project[\w .,-]{0,40}$/.test(entry.copyright))
        fail('direitos autorais');
      meta = { timestamp: entry.timestamp, copyright: entry.copyright };
      return;
    }
    const range = typeof entry.cidr === 'string' ? cidrRange(entry.cidr, version) : null;
    if (range === null) fail('rede inválida');
    ranges.push({ ...range, bit: 1 });
  });
  if (meta === null) throw new Error(`${basename(file)}: sem os metadados no fim (download incompleto?)`);
  if (ranges.length < minimum) {
    throw new Error(`${basename(file)}: ${ranges.length} redes, menos que ${minimum}: download incompleto?`);
  }
  console.error(`${basename(file)}: ${ranges.length} redes`);
  return { ranges, meta, source: { name: basename(file), sha256: sha256(bytes), entries: ranges.length } };
}

/** As saídas do Tor: um endereço por linha, IPv4 ou IPv6. */
function parseTor(file) {
  const bytes = read(file);
  const all = lines(file, bytes);
  const v4 = [];
  const v6 = [];
  all.forEach((line, i) => {
    const version = isAddress(line, 4) ? 4 : isAddress(line, 6) ? 6 : 0;
    if (version === 0) {
      throw new Error(
        `${basename(file)}, linha ${i + 1}: endereço inválido: ${JSON.stringify(line.slice(0, 120))}`,
      );
    }
    const start = toBigInt(line, version);
    (version === 4 ? v4 : v6).push({ start, end: start, bit: 2 });
  });
  if (all.length < MIN_TOR) {
    throw new Error(`${basename(file)}: ${all.length} endereços, menos que ${MIN_TOR}: download incompleto?`);
  }
  console.error(`${basename(file)}: ${v4.length} saídas IPv4 e ${v6.length} IPv6`);
  return { v4, v6, source: { name: basename(file), sha256: sha256(bytes), entries: all.length } };
}

/** Faixas que podem se sobrepor, cada uma com um bit, viram faixas sem sobreposição com os bits somados. */
function segments(intervals) {
  const events = new Map();
  const bump = (at, bit, delta) => {
    const counts = events.get(at) ?? new Map();
    counts.set(bit, (counts.get(bit) ?? 0) + delta);
    events.set(at, counts);
  };
  for (const { start, end, bit } of intervals) {
    bump(start, bit, 1);
    bump(end + 1n, bit, -1);
  }
  const points = [...events.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const active = new Map();
  const out = [];
  points.forEach((at, i) => {
    for (const [bit, delta] of events.get(at)) active.set(bit, (active.get(bit) ?? 0) + delta);
    let flags = 0;
    for (const [bit, count] of active) if (count > 0) flags |= bit;
    const next = points[i + 1];
    if (flags !== 0 && next !== undefined) out.push({ start: at, end: next - 1n, code: String(flags) });
  });
  return out;
}

const names = new Map();
const asnV4Input = parseAsn(asnV4File, 4, names, MIN_ASN_V4);
const asnV6Input = parseAsn(asnV6File, 6, names, MIN_ASN_V6);
const dropV4 = parseDrop(dropV4File, 4, MIN_DROP_V4);
const dropV6 = parseDrop(dropV6File, 6, MIN_DROP_V6);
const tor = parseTor(torFile);

const asns = [...names.entries()].sort(([a], [b]) => a - b).map(([asn, org]) => ({ asn, org }));
const input = {
  lists: LISTS,
  asns,
  asnV4: buildV4(asnV4Input.ranges),
  asnV6: buildV6(asnV6Input.ranges),
  listV4: buildV4(segments([...dropV4.ranges, ...tor.v4])),
  listV6: buildV6(segments([...dropV6.ranges, ...tor.v6])),
};
const content = encodeReputation(input);
const tables = decodeReputation(content);

/** O que se vai gravar, lido de volta, é a mesma tabela. */
function verify() {
  const decoder = new TextDecoder();
  const org = (i) =>
    tables.orgOffsets[i] === tables.orgOffsets[i + 1]
      ? null
      : decoder.decode(tables.orgBytes.subarray(tables.orgOffsets[i], tables.orgOffsets[i + 1]));
  const same =
    tables.asns.length === asns.length + 1 &&
    asns.every((entry, i) => tables.asns[i + 1] === entry.asn && org(i + 1) === entry.org) &&
    tables.asnV4Starts.length === input.asnV4.length &&
    input.asnV4.every(
      ({ start, code }, i) =>
        BigInt(tables.asnV4Starts[i]) === start &&
        (code === null ? 0 : Number(code)) === tables.asns[tables.asnV4Index[i]],
    ) &&
    tables.asnV6Low.length === input.asnV6.length &&
    input.asnV6.every(
      ({ start, code }, i) =>
        ((BigInt(tables.asnV6High[i]) << 32n) | BigInt(tables.asnV6Low[i])) === start &&
        (code === null ? 0 : Number(code)) === tables.asns[tables.asnV6Index[i]],
    ) &&
    input.listV4.every(
      ({ start, code }, i) =>
        BigInt(tables.listV4Starts[i]) === start && Number(code ?? 0) === tables.listV4Flags[i],
    ) &&
    input.listV6.every(
      ({ start, code }, i) =>
        ((BigInt(tables.listV6High[i]) << 32n) | BigInt(tables.listV6Low[i])) === start &&
        Number(code ?? 0) === tables.listV6Flags[i],
    );
  if (!same) throw new Error('a tabela lida de volta é diferente da montada');
}
verify();

const file = gzipSync(content, { level: 9 });
// Cabeçalho sem nome nem hora (o zlib já escreve assim) e sem o sistema de quem gerou (RFC 1952, byte 9: 255 é desconhecido).
file.fill(0, 4, 8);
file[9] = 255;

const generatedAt = new Date().toISOString();
const meta = {
  formatVersion: REPUTATION_FORMAT_VERSION,
  generatedAt,
  sources: [asnV4Input.source, asnV6Input.source, dropV4.source, dropV6.source, tor.source],
  lists: [
    {
      id: 'spamhaus_drop',
      publishedAt: new Date(Math.min(dropV4.meta.timestamp, dropV6.meta.timestamp) * 1000).toISOString(),
      // A Spamhaus pede que a data e o (c) fiquem com os dados (FAQ da DROP).
      copyright: dropV4.meta.copyright,
    },
    { id: 'tor_exit', publishedAt: generatedAt, copyright: null },
  ],
  counts: {
    asns: asns.length,
    asnV4Boundaries: input.asnV4.length,
    asnV6Boundaries: input.asnV6.length,
    listV4Boundaries: input.listV4.length,
    listV6Boundaries: input.listV6.length,
  },
  sha256: sha256(file),
  contentSha256: sha256(content),
};
const target = fileURLToPath(
  new URL('../apps/api/src/reputation/data/ip-reputation-meta.ts', import.meta.url),
);
const source = `import type { IpReputationMeta } from '../ip-reputation.js';

/** GERADO por \`scripts/update-ip-reputation.mjs\` junto com \`ip-reputation.bin.gz\`; não editar à mão. Fontes e licenças: README.md. */
export const IP_REPUTATION_META: IpReputationMeta = ${JSON.stringify(meta)};
`;
const metaText = await format(source, { ...(await resolveConfig(target)), parser: 'typescript' });

write('ip-reputation.bin.gz', file);
write('ip-reputation-meta.ts', metaText);
console.error(
  `${meta.counts.asns} ASNs, ${meta.counts.asnV4Boundaries} fronteiras IPv4 e ${meta.counts.asnV6Boundaries} IPv6 de ASN, ` +
    `${meta.counts.listV4Boundaries} e ${meta.counts.listV6Boundaries} de listas, ${content.length} bytes (${file.length} com gzip)`,
);
