/**
 * O formato binário da tabela de cidade e estado por endereço IP (a base DB-IP Lite, `data/README.md`) e a montagem dela.
 *
 * O gerador (`scripts/update-ip-city.mjs`) roda este arquivo direto no Node, que só remove os tipos: aqui não entra import
 * de outro arquivo do projeto. As fronteiras chegam prontas da montagem da tabela de países (`ip-country-format.ts`,
 * `buildV4` e `buildV6`, com o lugar no lugar do código do país): a mesma lista de fronteiras, o IPv4 pelo endereço inteiro
 * e o IPv6 pelo prefixo /64, os reservados sem lugar.
 *
 * A diferença está na memória. São 3,4 milhões de fronteiras IPv4 e 3,6 milhões IPv6 (dez vezes a tabela de países): em
 * arrays tipados, uns 64 MB. Aqui a tabela fica em memória do jeito que está no arquivo, um fluxo de varints (a distância
 * até a fronteira anterior e o índice do lugar), com um índice esparso montado na carga (a posição de uma fronteira a cada
 * `BLOCK`). A consulta acha o bloco pela busca binária no índice e anda no máximo `BLOCK` fronteiras dentro dele, sem
 * alocar. Os lugares vão em ordem de frequência: os mais comuns têm o índice de um byte.
 *
 * O conteúdo (antes do gzip), com os inteiros de tamanho fixo em little-endian:
 *   8 bytes   assinatura `VXIPCITY`
 *   1 byte    versão do formato
 *   4 bytes   quantidade de estados, S
 *   4 bytes   quantidade de lugares, P
 *   4 bytes   tamanho dos nomes, em bytes
 *   nomes     cada estado (0 a S-1): o país (2 bytes ASCII), o tamanho do nome (varint) e o nome em UTF-8 (pode ser vazio);
 *             depois cada lugar (1 a P): o índice do estado (varint), o tamanho do nome da cidade (varint) e o nome
 *   IPv4      a quantidade de fronteiras e o tamanho do fluxo (4 bytes cada); o fluxo: para cada fronteira, a distância até
 *             a anterior (varint LEB128; a primeira é o zero) e o índice do lugar (varint; 0 é "sem lugar")
 *   IPv6      o mesmo, com o prefixo /64
 */

export const CITY_FORMAT_VERSION = 1;
const MAGIC = 'VXIPCITY';
/** Fronteiras por bloco do índice esparso: o que a consulta anda, no máximo, depois da busca binária. */
export const CITY_BLOCK = 32;
/** Nenhuma tabela plausível passa disto (hoje, 3,4 e 3,6 milhões de fronteiras, 196 mil lugares, 3,9 mil estados). */
const MAX_BOUNDARIES = 16_000_000;
const MAX_PLACES = 4_000_000;
const MAX_STATES = 65_535;
/** O nome mais longo aceito (estado ou cidade), em bytes. Hoje o maior tem uns 70. */
export const MAX_CITY_NAME_BYTES = 200;
/** Teto do conteúdo descomprimido (hoje, uns 34 MB). */
export const MAX_CITY_CONTENT_BYTES = 128 * 1024 * 1024;

/** O lugar de uma faixa: o país (ISO 3166-1 alpha-2), o estado e a cidade como a fonte os escreve (vazios se ela não diz). */
export interface CityPlace {
  country: string;
  state: string;
  city: string;
}

/** A chave do lugar nas fronteiras: `<país>\t<estado>\t<cidade>`. */
export function placeKey(place: CityPlace): string {
  return `${place.country}\t${place.state}\t${place.city}`;
}

function splitKey(key: string): CityPlace {
  const [country = '', state = '', city = ''] = key.split('\t');
  return { country, state, city };
}

/** Onde uma faixa começa e o lugar dela (a chave de `placeKey`; null é "sem lugar"). */
export interface CityBoundary {
  start: bigint;
  code: string | null;
}

const utf8 = new TextEncoder();
const isLetter = (code: number): boolean => code >= 65 && code <= 90;

/** O conteúdo do arquivo, sem o gzip. A mesma entrada dá sempre os mesmos bytes. */
export function encodeCity(v4: readonly CityBoundary[], v6: readonly CityBoundary[]): Uint8Array {
  const frequency = new Map<string, number>();
  for (const table of [v4, v6]) {
    for (const { code } of table) if (code !== null) frequency.set(code, (frequency.get(code) ?? 0) + 1);
  }
  // Os mais frequentes primeiro (índice de um byte); no empate, a ordem da chave.
  const places = [...frequency.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([key]) => key);
  if (places.length > MAX_PLACES) throw new Error('ip-city: lugares demais');
  const stateKeys = [...new Set(places.map((key) => key.slice(0, key.lastIndexOf('\t'))))].sort();
  if (stateKeys.length > MAX_STATES) throw new Error('ip-city: estados demais');
  const stateIndex = new Map(stateKeys.map((key, i) => [key, i]));
  const placeIndex = new Map(places.map((key, i) => [key, i + 1]));

  const out: number[] = [];
  const uint32 = (value: number): void => {
    out.push(value & 255, (value >>> 8) & 255, (value >>> 16) & 255, value >>> 24);
  };
  const varint = (value: bigint | number): void => {
    let rest = BigInt(value);
    for (; rest > 0x7fn; rest >>= 7n) out.push(Number(rest & 0x7fn) | 0x80);
    out.push(Number(rest));
  };
  const name = (text: string): void => {
    const bytes = utf8.encode(text);
    if (bytes.length > MAX_CITY_NAME_BYTES) throw new Error('ip-city: nome longo demais');
    varint(bytes.length);
    for (const byte of bytes) out.push(byte);
  };

  for (const char of MAGIC) out.push(char.charCodeAt(0));
  out.push(CITY_FORMAT_VERSION);
  uint32(stateKeys.length);
  uint32(places.length);
  const namesLengthAt = out.length;
  uint32(0);
  const namesStart = out.length;
  for (const key of stateKeys) {
    const [country = '', state = ''] = key.split('\t');
    if (!/^[A-Z]{2}$/.test(country)) throw new Error('ip-city: código de país inválido');
    out.push(country.charCodeAt(0), country.charCodeAt(1));
    name(state);
  }
  for (const key of places) {
    const place = splitKey(key);
    varint(stateIndex.get(`${place.country}\t${place.state}`) ?? 0);
    name(place.city);
  }
  const namesLength = out.length - namesStart;
  out[namesLengthAt] = namesLength & 255;
  out[namesLengthAt + 1] = (namesLength >>> 8) & 255;
  out[namesLengthAt + 2] = (namesLength >>> 16) & 255;
  out[namesLengthAt + 3] = namesLength >>> 24;

  for (const table of [v4, v6]) {
    if (table.length < 1 || table.length > MAX_BOUNDARIES)
      throw new Error('ip-city: quantidade de fronteiras');
    uint32(table.length);
    const lengthAt = out.length;
    uint32(0);
    const streamStart = out.length;
    let previous = 0n;
    table.forEach(({ start, code }, i) => {
      if (i === 0 ? start !== 0n : start <= previous) throw new Error('ip-city: fronteiras fora de ordem');
      varint(start - previous);
      previous = start;
      varint(code === null ? 0 : (placeIndex.get(code) ?? 0));
    });
    const length = out.length - streamStart;
    out[lengthAt] = length & 255;
    out[lengthAt + 1] = (length >>> 8) & 255;
    out[lengthAt + 2] = (length >>> 16) & 255;
    out[lengthAt + 3] = length >>> 24;
  }
  return Uint8Array.from(out);
}

/** Uma família (IPv4 ou IPv6) em memória: o fluxo e o índice esparso. */
export interface CityFamily {
  /** O fluxo de varints, como está no arquivo (uma vista do conteúdo descomprimido). */
  stream: Uint8Array;
  count: number;
  /** O início da primeira fronteira de cada bloco (no IPv6, as duas palavras do /64). */
  blockHigh: Uint32Array;
  blockLow: Uint32Array;
  /** A posição, no fluxo, da primeira fronteira de cada bloco. */
  blockAt: Uint32Array;
}

/** A tabela em memória. */
export interface CityTables {
  /** Os nomes (uma vista do conteúdo): os estados e as cidades, em UTF-8. */
  names: Uint8Array;
  /** O país de cada estado, nas duas letras em um número (`letra1 << 8 | letra2`). */
  stateCountry: Uint16Array;
  /** Onde o nome de cada estado começa em `names`, e o tamanho dele (até `MAX_CITY_NAME_BYTES`). */
  stateStart: Uint32Array;
  stateLength: Uint8Array;
  /** O estado de cada lugar (o índice 0 é "sem lugar"). */
  placeState: Uint16Array;
  /** Onde o nome da cidade de cada lugar começa em `names`, e o tamanho dele. */
  placeStart: Uint32Array;
  placeLength: Uint8Array;
  v4: CityFamily;
  v6: CityFamily;
}

const corrupt = (detail: string): Error => new Error(`ip-city: dados corrompidos (${detail})`);

class Reader {
  at = 0;
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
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

  /** Um varint de até 32 bits. */
  small(): number {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      if (shift > 28) throw corrupt('número longo demais');
      const byte = this.byte();
      value += (byte & 0x7f) * 2 ** shift;
      if (byte < 0x80) break;
    }
    if (value > 0xffff_ffff) throw corrupt('número longo demais');
    return value;
  }

  view(count: number): Uint8Array {
    if (this.bytes.length - this.at < count) throw corrupt('conteúdo truncado');
    this.at += count;
    return this.bytes.subarray(this.at - count, this.at);
  }
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true });

/** Um nome: até `MAX_CITY_NAME_BYTES`, UTF-8 válido, sem caractere de controle. */
function checkName(bytes: Uint8Array): void {
  if (bytes.length > MAX_CITY_NAME_BYTES) throw corrupt('nome longo demais');
  for (const byte of bytes) if (byte < 32 || byte === 127) throw corrupt('caractere de controle num nome');
  try {
    strictUtf8.decode(bytes);
  } catch {
    throw corrupt('nome fora do UTF-8');
  }
}

function readNames(content: Reader, states: number, places: number): Omit<CityTables, 'v4' | 'v6'> {
  const names = content.view(content.uint32());
  const reader = new Reader(names);
  const stateCountry = new Uint16Array(states);
  const stateStart = new Uint32Array(states);
  const stateLength = new Uint8Array(states);
  for (let i = 0; i < states; i += 1) {
    const first = reader.byte();
    const second = reader.byte();
    if (!isLetter(first) || !isLetter(second)) throw corrupt('código de país');
    stateCountry[i] = (first << 8) | second;
    const length = reader.small();
    stateStart[i] = reader.at;
    checkName(reader.view(length));
    stateLength[i] = length;
  }
  const placeState = new Uint16Array(places + 1);
  const placeStart = new Uint32Array(places + 1);
  const placeLength = new Uint8Array(places + 1);
  for (let i = 1; i <= places; i += 1) {
    const state = reader.small();
    if (state >= states) throw corrupt('estado fora da lista');
    placeState[i] = state;
    const length = reader.small();
    placeStart[i] = reader.at;
    checkName(reader.view(length));
    placeLength[i] = length;
  }
  if (reader.at !== names.length) throw corrupt('sobra nos nomes');
  return { names, stateCountry, stateStart, stateLength, placeState, placeStart, placeLength };
}

/**
 * Lê uma família e confere o fluxo inteiro: a primeira fronteira é o zero, os inícios só crescem e cabem na família (32 bits
 * no IPv4, 64 no IPv6), os lugares existem e duas vizinhas nunca têm o mesmo. Monta o índice esparso no caminho.
 */
function readFamily(content: Reader, places: number, wide: boolean): CityFamily {
  const count = content.uint32();
  if (count < 1 || count > MAX_BOUNDARIES) throw corrupt('quantidade de fronteiras');
  const stream = content.view(content.uint32());
  // Cada fronteira ocupa ao menos dois bytes: a quantidade declarada não aloca o que o fluxo não justifica.
  if (stream.length < 2 * count) throw corrupt('conteúdo truncado');
  const blocks = Math.ceil(count / CITY_BLOCK);
  const blockHigh = new Uint32Array(wide ? blocks : 0);
  const blockLow = new Uint32Array(blocks);
  const blockAt = new Uint32Array(blocks);
  let at = 0;
  let currentLow = 0;
  let currentHigh = 0;
  let previousPlace = -1;
  for (let i = 0; i < count; i += 1) {
    const startAt = at;
    let a = 0; // bits 0 a 27 da distância
    let b = 0; // bits 28 a 55
    let c = 0; // bits 56 em diante
    for (let group = 0, more = true; more; group += 1) {
      if (group === 10) throw corrupt('distância longa demais');
      if (at >= stream.length) throw corrupt('conteúdo truncado');
      const byte = stream[at] ?? 0;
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
    if (currentHigh > (wide ? 0xffff_ffff : 0)) throw corrupt('início fora da família');
    let place = 0;
    for (let shift = 0, more = true; more; shift += 7) {
      if (shift > 21) throw corrupt('lugar longo demais');
      if (at >= stream.length) throw corrupt('conteúdo truncado');
      const byte = stream[at] ?? 0;
      at += 1;
      place += (byte & 0x7f) * 2 ** shift;
      more = byte > 0x7f;
    }
    if (place > places) throw corrupt('lugar fora da lista');
    if (place === previousPlace) throw corrupt('fronteiras vizinhas do mesmo lugar');
    previousPlace = place;
    if (i % CITY_BLOCK === 0) {
      const block = i / CITY_BLOCK;
      blockLow[block] = currentLow;
      if (wide) blockHigh[block] = currentHigh;
      blockAt[block] = startAt;
    }
  }
  if (at !== stream.length) throw corrupt('sobra no fluxo');
  return { stream, count, blockHigh, blockLow, blockAt };
}

/** Lê o conteúdo e confere a estrutura inteira; lança se algo não bate. */
export function decodeCity(content: Uint8Array): CityTables {
  const reader = new Reader(content);
  for (let i = 0; i < MAGIC.length; i += 1) {
    if (reader.byte() !== MAGIC.charCodeAt(i)) throw corrupt('assinatura');
  }
  if (reader.byte() !== CITY_FORMAT_VERSION) throw corrupt('versão do formato');
  const states = reader.uint32();
  const places = reader.uint32();
  if (states > MAX_STATES || places > MAX_PLACES) throw corrupt('quantidade de lugares');
  const names = readNames(reader, states, places);
  const v4 = readFamily(reader, places, false);
  const v6 = readFamily(reader, places, true);
  if (reader.at !== content.length) throw corrupt('sobra no fim do conteúdo');
  return { ...names, v4, v6 };
}

/**
 * Cada fronteira de uma família, em ordem: o início (no IPv4, `high` é 0) e o índice do lugar. Para conferir a tabela
 * inteira (o gerador e os testes); a consulta não passa por aqui.
 */
export function readBoundaries(
  family: CityFamily,
  visit: (high: number, low: number, place: number) => void,
): void {
  const { stream, count } = family;
  let at = 0;
  let currentLow = 0;
  let currentHigh = 0;
  for (let i = 0; i < count; i += 1) {
    let a = 0;
    let b = 0;
    let c = 0;
    for (let group = 0, more = true; more; group += 1) {
      const byte = stream[at] ?? 0;
      at += 1;
      const bits = byte & 0x7f;
      if (group < 4) a |= bits << (7 * group);
      else if (group < 8) b |= bits << (7 * (group - 4));
      else c |= bits << (7 * (group - 8));
      more = byte > 0x7f;
    }
    const sum = currentLow + ((a | (b << 28)) >>> 0);
    currentLow = sum >>> 0;
    currentHigh += (((b >>> 4) | (c << 24)) >>> 0) + (sum > 0xffff_ffff ? 1 : 0);
    let place = 0;
    for (let shift = 0, more = true; more; shift += 7) {
      const byte = stream[at] ?? 0;
      at += 1;
      place += (byte & 0x7f) * 2 ** shift;
      more = byte > 0x7f;
    }
    visit(currentHigh, currentLow, place);
  }
}

const textDecoder = new TextDecoder();

/** O lugar de um índice (1 a P), com os nomes vazios como a fonte os deu. */
export function placeAt(tables: CityTables, index: number): CityPlace {
  const state = tables.placeState[index] ?? 0;
  const code = tables.stateCountry[state] ?? 0;
  const text = (start: number, length: number): string =>
    textDecoder.decode(tables.names.subarray(start, start + length));
  return {
    country: String.fromCharCode(code >>> 8, code & 255),
    state: text(tables.stateStart[state] ?? 0, tables.stateLength[state] ?? 0),
    city: text(tables.placeStart[index] ?? 0, tables.placeLength[index] ?? 0),
  };
}
