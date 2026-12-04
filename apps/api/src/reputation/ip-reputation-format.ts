/**
 * O formato binário da tabela de reputação de endereço IP (`ip-reputation.ts`): o sistema autônomo (ASN) e a operadora de
 * cada faixa, e as listas públicas em que ela aparece.
 *
 * O gerador (`scripts/update-ip-reputation.mjs`) roda este arquivo direto no Node, que só remove os tipos: aqui não entra
 * import de outro arquivo do projeto. As faixas chegam já reduzidas pelo `buildV4`/`buildV6` de `geo/ip-country-format.ts`
 * (sem os reservados, IPv6 por /64, vizinhas iguais juntas). Em execução, só a leitura (`decodeReputation`) é usada.
 *
 * São quatro tabelas de fronteiras, como a de países: cada fronteira diz onde uma faixa começa e o valor dela, que vale até
 * a seguinte; a primeira é sempre o zero, e duas vizinhas nunca têm o mesmo valor.
 * - ASN (IPv4 e IPv6 por /64): o índice do sistema autônomo na lista de ASNs (0 é "sem ASN").
 * - Listas (IPv4 e IPv6 por /64): um bit por lista (0 é "em nenhuma").
 *
 * O conteúdo (antes do gzip), com os inteiros em little-endian e os varints em LEB128:
 *   8 bytes   assinatura `VXIPREPU`
 *   1 byte    versão do formato
 *   1 byte    quantidade de listas, L; para cada uma, 1 byte de tamanho e o nome em ASCII (a primeira é o bit 1)
 *   4 bytes   quantidade de ASNs, N; os números, em ordem crescente, pela distância até o anterior (varint); depois, o
 *             tamanho (varint) e os bytes UTF-8 do nome de cada um (tamanho 0 é "sem nome")
 *   ASN IPv4  4 bytes de quantidade; a distância de cada fronteira até a anterior (varint); o índice de cada uma (varint)
 *   ASN IPv6  o mesmo
 *   Listas    IPv4 e IPv6: 4 bytes de quantidade; as distâncias (varint); um byte de bits por fronteira
 */

export const REPUTATION_FORMAT_VERSION = 1;
const MAGIC = 'VXIPREPU';
/** Nenhuma tabela plausível passa disto (hoje, cerca de 480 mil fronteiras IPv4 e 160 mil IPv6 de ASN). */
const MAX_BOUNDARIES = 8_000_000;
/** Os ASNs vão até 2^32 - 1; hoje são cerca de 86 mil com faixa anunciada. */
const MAX_ASNS = 1_000_000;
/** Até 8 listas: os bits cabem num byte. */
const MAX_LISTS = 8;
/** O nome da operadora, em bytes UTF-8. O gerador corta antes. */
export const MAX_ORG_BYTES = 128;
/** Teto do conteúdo descomprimido (hoje, cerca de 7 MB). */
export const MAX_REPUTATION_CONTENT_BYTES = 64 * 1024 * 1024;

/** Onde uma faixa começa e o valor dela (null é "nada"): o ASN em texto ou os bits das listas em texto. */
export interface ReputationBoundary {
  start: bigint;
  code: string | null;
}

export interface AsnEntry {
  asn: number;
  /** O nome da organização dona do ASN, como o registro publica; null sem nome. */
  org: string | null;
}

export interface ReputationInput {
  /** Os nomes das listas: a primeira é o bit 1, a segunda o bit 2, e assim por diante. */
  lists: readonly string[];
  /** Em ordem crescente de número, sem repetição. */
  asns: readonly AsnEntry[];
  /** O código de cada fronteira é o número do ASN em texto. */
  asnV4: readonly ReputationBoundary[];
  asnV6: readonly ReputationBoundary[];
  /** O código de cada fronteira são os bits das listas em texto (de 1 a 2^L - 1). */
  listV4: readonly ReputationBoundary[];
  listV6: readonly ReputationBoundary[];
}

const LIST_NAME = /^[a-z][a-z0-9_]{0,31}$/;

/** O conteúdo do arquivo, sem o gzip. A mesma entrada dá sempre os mesmos bytes. */
export function encodeReputation(input: ReputationInput): Uint8Array {
  const { lists, asns } = input;
  if (lists.length > MAX_LISTS) throw new Error('ip-reputation: mais de 8 listas não cabem num byte');
  for (const name of lists)
    if (!LIST_NAME.test(name)) throw new Error('ip-reputation: nome de lista inválido');
  if (asns.length > MAX_ASNS) throw new Error('ip-reputation: ASNs demais');
  const indexOf = new Map<string, number>();
  let previousAsn = 0;
  asns.forEach(({ asn }, i) => {
    if (!Number.isInteger(asn) || asn <= previousAsn || asn > 0xffff_ffff) {
      throw new Error('ip-reputation: ASNs fora de ordem, repetidos ou inválidos');
    }
    previousAsn = asn;
    indexOf.set(String(asn), i + 1);
  });
  const maxFlags = (1 << lists.length) - 1;

  const out: number[] = [];
  const encoder = new TextEncoder();
  const uint32 = (value: number): void => {
    out.push(value & 255, (value >>> 8) & 255, (value >>> 16) & 255, value >>> 24);
  };
  const varint = (value: bigint | number): void => {
    let rest = BigInt(value);
    for (; rest > 0x7fn; rest >>= 7n) out.push(Number(rest & 0x7fn) | 0x80);
    out.push(Number(rest));
  };
  const starts = (table: readonly ReputationBoundary[]): void => {
    let previous = 0n;
    for (const { start } of table) {
      varint(start - previous);
      previous = start;
    }
  };

  for (let i = 0; i < MAGIC.length; i += 1) out.push(MAGIC.charCodeAt(i));
  out.push(REPUTATION_FORMAT_VERSION, lists.length);
  for (const name of lists) {
    out.push(name.length);
    for (let i = 0; i < name.length; i += 1) out.push(name.charCodeAt(i));
  }
  uint32(asns.length);
  previousAsn = 0;
  for (const { asn } of asns) {
    varint(asn - previousAsn);
    previousAsn = asn;
  }
  for (const { org } of asns) {
    const bytes = org === null ? new Uint8Array(0) : encoder.encode(org);
    if (bytes.length > MAX_ORG_BYTES) throw new Error('ip-reputation: nome de operadora longo demais');
    varint(bytes.length);
    for (const byte of bytes) out.push(byte);
  }
  for (const table of [input.asnV4, input.asnV6]) {
    uint32(table.length);
    starts(table);
    for (const { code } of table) {
      const index = code === null ? 0 : indexOf.get(code);
      if (index === undefined) throw new Error('ip-reputation: faixa com ASN fora da lista');
      varint(index);
    }
  }
  for (const table of [input.listV4, input.listV6]) {
    uint32(table.length);
    starts(table);
    for (const { code } of table) {
      const flags = code === null ? 0 : Number(code);
      if (!Number.isInteger(flags) || flags < 0 || flags > maxFlags) {
        throw new Error('ip-reputation: faixa com bits de lista inválidos');
      }
      out.push(flags);
    }
  }
  return Uint8Array.from(out);
}

/** A tabela em memória, em arrays tipados (fora do heap do V8). O nome de cada operadora só vira texto quando consultado. */
export interface ReputationTables {
  lists: readonly string[];
  /** O número de cada índice; o índice 0 ("sem ASN") é 0. */
  asns: Uint32Array;
  /** O nome do índice `i` são os bytes `orgBytes[orgOffsets[i], orgOffsets[i + 1])`. */
  orgOffsets: Uint32Array;
  orgBytes: Uint8Array;
  asnV4Starts: Uint32Array;
  asnV4Index: Uint32Array;
  /** O prefixo /64 em duas palavras de 32 bits. */
  asnV6High: Uint32Array;
  asnV6Low: Uint32Array;
  asnV6Index: Uint32Array;
  listV4Starts: Uint32Array;
  listV4Flags: Uint8Array;
  listV6High: Uint32Array;
  listV6Low: Uint32Array;
  listV6Flags: Uint8Array;
}

const corrupt = (detail: string): Error => new Error(`ip-reputation: dados corrompidos (${detail})`);

class Reader {
  at = 0;
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  get remaining(): number {
    return this.bytes.length - this.at;
  }

  byte(): number {
    const value = this.bytes[this.at];
    if (value === undefined) throw corrupt('conteúdo truncado');
    this.at += 1;
    return value;
  }

  uint32(): number {
    return (this.byte() | (this.byte() << 8) | (this.byte() << 16) | (this.byte() << 24)) >>> 0;
  }

  /** Um varint de até 32 bits, lido direto dos bytes e com operações de bit (é o laço da carga). */
  varint(): number {
    const { bytes } = this;
    let at = this.at;
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      if (at >= bytes.length) throw corrupt('conteúdo truncado');
      const byte = bytes[at] ?? 0;
      at += 1;
      if (shift === 28) {
        // O quinto byte leva só os 4 bits de cima, e é o último.
        if (byte > 0x0f) throw corrupt('número longo demais');
        value = (value >>> 0) + byte * 0x1000_0000;
        break;
      }
      value |= (byte & 0x7f) << shift;
      if (byte < 0x80) break;
    }
    this.at = at;
    return value >>> 0;
  }

  /** Uma cópia dos próximos bytes. */
  take(count: number): Uint8Array {
    if (this.remaining < count) throw corrupt('conteúdo truncado');
    this.at += count;
    return new Uint8Array(this.bytes.subarray(this.at - count, this.at));
  }
}

function readLists(reader: Reader): string[] {
  const count = reader.byte();
  if (count > MAX_LISTS) throw corrupt('quantidade de listas');
  const lists: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const size = reader.byte();
    const name = String.fromCharCode(...reader.take(size));
    if (!LIST_NAME.test(name) || lists.includes(name)) throw corrupt('nome de lista');
    lists.push(name);
  }
  return lists;
}

/**
 * Os números dos ASNs e os nomes, conferidos: crescentes, e o nome em UTF-8 válido, sem caractere de controle. Os nomes vão
 * para um buffer só, sem um objeto por nome (a carga não deixa 96 mil pedaços para o coletor de lixo).
 */
function readAsns(reader: Reader): Pick<ReputationTables, 'asns' | 'orgOffsets' | 'orgBytes'> {
  const count = reader.uint32();
  if (count > MAX_ASNS || reader.remaining < 2 * count) throw corrupt('quantidade de ASNs');
  const asns = new Uint32Array(count + 1);
  for (let i = 1; i <= count; i += 1) {
    const delta = reader.varint();
    const asn = (asns[i - 1] ?? 0) + delta;
    if (delta === 0 || asn > 0xffff_ffff) throw corrupt('ASNs fora de ordem');
    asns[i] = asn;
  }
  // Primeira passada: o tamanho de cada nome e o total; a segunda copia.
  const orgOffsets = new Uint32Array(count + 2);
  const namesAt = reader.at;
  let total = 0;
  for (let i = 1; i <= count; i += 1) {
    const size = reader.varint();
    if (size > MAX_ORG_BYTES) throw corrupt('nome de operadora longo demais');
    if (reader.remaining < size) throw corrupt('conteúdo truncado');
    orgOffsets[i] = total;
    total += size;
    orgOffsets[i + 1] = total;
    reader.at += size;
  }
  const orgBytes = new Uint8Array(total);
  const { bytes } = reader;
  reader.at = namesAt;
  for (let i = 1, out = 0; i <= count; i += 1) {
    const size = reader.varint();
    const end = reader.at + size;
    for (let k = reader.at; k < end; k += 1) {
      const byte = bytes[k] ?? 0;
      if (byte < 0x20 || byte === 0x7f) throw corrupt('nome de operadora');
      orgBytes[out] = byte;
      out += 1;
    }
    reader.at = end;
  }
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(orgBytes);
  } catch {
    throw corrupt('nome de operadora fora do UTF-8');
  }
  return { asns, orgOffsets, orgBytes };
}

function readCount(reader: Reader): number {
  const count = reader.uint32();
  if (count < 1 || count > MAX_BOUNDARIES || reader.remaining < 2 * count) {
    throw corrupt('quantidade de fronteiras');
  }
  return count;
}

/**
 * Os inícios, pela soma das distâncias, em 64 bits sem BigInt (o mesmo laço da tabela de países). Sem `high`, a família é
 * de 32 bits.
 */
function readStarts(reader: Reader, low: Uint32Array, high: Uint32Array | null): void {
  const { bytes } = reader;
  let { at } = reader;
  let currentLow = 0;
  let currentHigh = 0;
  for (let i = 0; i < low.length; i += 1) {
    let a = 0; // bits 0 a 27 da distância
    let b = 0; // bits 28 a 55
    let c = 0; // bits 56 em diante
    for (let group = 0, more = true; more; group += 1) {
      if (group === 10) throw corrupt('distância longa demais');
      if (at >= bytes.length) throw corrupt('conteúdo truncado');
      const byte = bytes[at] ?? 0;
      at += 1;
      const bits = byte & 0x7f;
      if (group < 4) a |= bits << (7 * group);
      else if (group < 8) b |= bits << (7 * (group - 4));
      else c |= bits << (7 * (group - 8));
      more = byte > 0x7f;
    }
    if (c > 0xff) throw corrupt('distância longa demais');
    const deltaLow = (a | (b << 28)) >>> 0;
    const deltaHigh = ((b >>> 4) | (c << 24)) >>> 0;
    const zero = deltaLow === 0 && deltaHigh === 0;
    if (i === 0 && !zero) throw corrupt('a primeira fronteira não é o zero');
    if (i > 0 && zero) throw corrupt('inícios fora de ordem');
    const sum = currentLow + deltaLow;
    currentLow = sum >>> 0;
    currentHigh += deltaHigh + (sum > 0xffff_ffff ? 1 : 0);
    if (currentHigh > (high === null ? 0 : 0xffff_ffff)) throw corrupt('início fora da família');
    low[i] = currentLow;
    if (high !== null) high[i] = currentHigh;
  }
  reader.at = at;
}

/** O índice de ASN de cada fronteira: existe na lista e é diferente do da vizinha. */
function readAsnIndexes(reader: Reader, count: number, asnCount: number): Uint32Array {
  const indexes = new Uint32Array(count);
  let previous = -1;
  for (let i = 0; i < count; i += 1) {
    const index = reader.varint();
    if (index > asnCount) throw corrupt('índice de ASN fora da lista');
    if (index === previous) throw corrupt('fronteiras vizinhas do mesmo ASN');
    indexes[i] = index;
    previous = index;
  }
  return indexes;
}

/** Os bits de lista de cada fronteira: só listas que existem, e diferentes dos da vizinha. */
function readFlags(reader: Reader, count: number, listCount: number): Uint8Array {
  const flags = reader.take(count);
  const max = (1 << listCount) - 1;
  let previous = -1;
  for (let i = 0; i < count; i += 1) {
    const value = flags[i] ?? 0;
    if (value > max) throw corrupt('lista fora das conhecidas');
    if (value === previous) throw corrupt('fronteiras vizinhas das mesmas listas');
    previous = value;
  }
  return flags;
}

function readV4<T extends Uint32Array | Uint8Array>(
  reader: Reader,
  values: (count: number) => T,
): { starts: Uint32Array; values: T } {
  const count = readCount(reader);
  const starts = new Uint32Array(count);
  readStarts(reader, starts, null);
  return { starts, values: values(count) };
}

function readV6<T extends Uint32Array | Uint8Array>(
  reader: Reader,
  values: (count: number) => T,
): { high: Uint32Array; low: Uint32Array; values: T } {
  const count = readCount(reader);
  const high = new Uint32Array(count);
  const low = new Uint32Array(count);
  readStarts(reader, low, high);
  return { high, low, values: values(count) };
}

/** Lê o conteúdo e confere a estrutura inteira; lança se algo não bate. */
export function decodeReputation(content: Uint8Array): ReputationTables {
  const reader = new Reader(content);
  for (let i = 0; i < MAGIC.length; i += 1) {
    if (reader.byte() !== MAGIC.charCodeAt(i)) throw corrupt('assinatura');
  }
  if (reader.byte() !== REPUTATION_FORMAT_VERSION) throw corrupt('versão do formato');
  const lists = readLists(reader);
  const { asns, orgOffsets, orgBytes } = readAsns(reader);
  const asnCount = asns.length - 1;
  const asnV4 = readV4(reader, (count) => readAsnIndexes(reader, count, asnCount));
  const asnV6 = readV6(reader, (count) => readAsnIndexes(reader, count, asnCount));
  const listV4 = readV4(reader, (count) => readFlags(reader, count, lists.length));
  const listV6 = readV6(reader, (count) => readFlags(reader, count, lists.length));
  if (reader.remaining !== 0) throw corrupt('sobra no fim do conteúdo');
  return {
    lists,
    asns,
    orgOffsets,
    orgBytes,
    asnV4Starts: asnV4.starts,
    asnV4Index: asnV4.values,
    asnV6High: asnV6.high,
    asnV6Low: asnV6.low,
    asnV6Index: asnV6.values,
    listV4Starts: listV4.starts,
    listV4Flags: listV4.values,
    listV6High: listV6.high,
    listV6Low: listV6.low,
    listV6Flags: listV6.values,
  };
}
