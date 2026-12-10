import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { errorKind } from '../common/logger/error-kind.js';
import { IP_CITY_META } from './data/ip-city-meta.js';
import { parseIp } from './ip-address.js';
import {
  CITY_BLOCK,
  type CityFamily,
  type CityTables,
  decodeCity,
  MAX_CITY_CONTENT_BYTES,
  placeAt,
} from './ip-city-format.js';

/**
 * Cidade e estado de um endereço IP, embutidos e offline (10/12/2026): nenhuma consulta sai para a rede, e nenhum endereço
 * sai do nó. Os dados são da base DB-IP Lite (city), sob CC BY 4.0: **toda tela que mostra a cidade ou o estado leva o
 * crédito "IP Geolocation by DB-IP" com o link para https://db-ip.com** (`data/README.md`).
 *
 * Como a tabela de países (`ip-country.ts`): busca em memória, o IPv6 pelo prefixo /64, os reservados sem lugar, carga única
 * por processo e conferência do SHA-256. A diferença é o tamanho: o arquivo (uns 14 MB) não vai no git; a imagem o baixa na
 * montagem, com o SHA-256 fixado no Dockerfile (o mesmo de `data/ip-city-meta.ts`). Fora da imagem (no desenvolvimento, nos
 * testes), ele só existe se alguém o gerou; sem ele, `sharedIpCity()` responde null e quem usa segue sem a cidade.
 *
 * O caminho quente usa os métodos numéricos, que não alocam nem criam texto: devolvem um índice (0 é "sem lugar"), e
 * `place(indice)` dá o país, o estado e a cidade (decodificados na primeira vez e guardados, com teto).
 *
 * É o lugar do **endereço**, e não da pessoa: atrás de VPN, proxy, operadora móvel ou nuvem, é o de onde o endereço é
 * anunciado. A cidade da base gratuita é aproximada (a DB-IP diz que a versão Lite é menos precisa que a paga).
 */

/** Tabela mais velha que isto é avisada (a fonte muda todo mês). */
export const IP_CITY_MAX_AGE_DAYS = 180;
const DAY_MS = 24 * 60 * 60_000;
/** Quantos lugares ficam guardados já decodificados. */
const MAX_CACHED_PLACES = 4096;

export interface IpCityMeta {
  formatVersion: number;
  /** Quando a tabela foi gerada (ISO 8601). */
  generatedAt: string;
  /** O mês da base DB-IP (`AAAA-MM`). */
  dataMonth: string;
  sources: readonly { name: string; sha256: string; ranges: number }[];
  counts: { states: number; places: number; v4Boundaries: number; v6Boundaries: number };
  /** De onde a imagem baixa o arquivo (o release de dados do repositório). */
  url: string;
  /** Do arquivo `ip-city.bin.gz` (o mesmo do `--checksum` do Dockerfile). */
  sha256: string;
  /** Do conteúdo, sem o gzip: não muda com a versão do zlib. */
  contentSha256: string;
}

/** O lugar de um endereço. O estado e a cidade são null quando a base não os diz. */
export interface IpPlace {
  /** ISO 3166-1 alpha-2, como a DB-IP o diz (pode divergir da tabela de países; quem vence está em `data/README.md`). */
  country: string;
  state: string | null;
  city: string | null;
}

export class IpCity {
  readonly generatedAt: string;
  /** Quantidade de índices, com o 0. */
  readonly size: number;
  private readonly generatedMs: number;
  private readonly tables: CityTables;
  private readonly places = new Map<number, IpPlace | null>();
  private readonly words = new Uint32Array(4);

  constructor(tables: CityTables, generatedAt: string) {
    this.generatedAt = generatedAt;
    this.generatedMs = Date.parse(generatedAt);
    this.tables = tables;
    this.size = tables.placeState.length;
  }

  /** O índice do lugar de um IPv4 em 32 bits. */
  placeOfV4(word: number): number {
    return walk(this.tables.v4, 0, word | 0);
  }

  /** O índice do lugar de um prefixo /64, em duas palavras de 32 bits. */
  placeOfV6(first: number, second: number): number {
    return walk(this.tables.v6, first | 0, second | 0);
  }

  /** O índice do lugar de um IPv6 inteiro: o IPv4 mapeado e o NAT64 (64:ff9b::/96) valem pelo IPv4. */
  placeOfWords(first: number, second: number, third: number, fourth: number): number {
    if ((second | 0) === 0) {
      if ((first | 0) === 0 && third >>> 0 === 0xffff) return this.placeOfV4(fourth);
      if (first >>> 0 === 0x0064_ff9b && (third | 0) === 0) return this.placeOfV4(fourth);
    }
    return this.placeOfV6(first, second);
  }

  /** O lugar de um índice (decodificado na primeira consulta e guardado); null no 0 e fora da lista. */
  place(index: number): IpPlace | null {
    if (!Number.isInteger(index) || index < 1 || index >= this.size) return null;
    const known = this.places.get(index);
    if (known !== undefined) return known;
    const found = placeAt(this.tables, index);
    const place: IpPlace = Object.freeze({
      country: found.country,
      state: found.state === '' ? null : found.state,
      city: found.city === '' ? null : found.city,
    });
    // Guardados com teto: uma varredura de endereços ao acaso não leva os 196 mil lugares para o heap.
    if (this.places.size >= MAX_CACHED_PLACES) this.places.clear();
    this.places.set(index, place);
    return place;
  }

  /** O lugar do endereço; null se não é um endereço, se é reservado ou se a base não o conhece. Nunca lança. */
  placeOf(ip: string): IpPlace | null {
    if (typeof ip !== 'string') return null;
    const words = this.words;
    const family = parseIp(ip, words);
    if (family === 0) return null;
    const first = words[0] ?? 0;
    if (family === 4) return this.place(this.placeOfV4(first));
    return this.place(this.placeOfWords(first, words[1] ?? 0, words[2] ?? 0, words[3] ?? 0));
  }

  /** Idade da tabela em dias, em relação a `now` (milissegundos). */
  ageDays(now: number): number {
    return Math.max(0, (now - this.generatedMs) / DAY_MS);
  }

  /** Velha demais para não avisar. Com a data ilegível, também. */
  isStale(now: number): boolean {
    return !(this.ageDays(now) <= IP_CITY_MAX_AGE_DAYS);
  }
}

/**
 * O lugar da chave (`keyHigh`, `keyLow`: no IPv4, `keyHigh` é 0) numa família: a busca binária acha o bloco cuja primeira
 * fronteira é a última que começa até a chave, e a caminhada lê o fluxo dali, uma fronteira por vez, até passar da chave.
 * Não aloca: os varints são lidos aqui mesmo, sem objeto nem texto. A chave entra e o índice sai como inteiros de 32 bits
 * com sinal, que o V8 passa sem criar número no heap (um sem sinal acima de 2^31 seria criado a cada chamada). O fluxo já
 * foi conferido inteiro na carga.
 */
function walk(family: CityFamily, keyHigh: number, keyLow: number): number {
  const high = keyHigh >>> 0;
  const low = keyLow >>> 0;
  const { stream, count, blockHigh, blockLow, blockAt } = family;
  const wide = blockHigh.length > 0;
  let lowBlock = 0;
  let highBlock = blockLow.length;
  while (highBlock - lowBlock > 1) {
    const middle = (lowBlock + highBlock) >>> 1;
    const head = wide ? (blockHigh[middle] ?? 0) : 0;
    if (head < high || (head === high && (blockLow[middle] ?? 0) <= low)) lowBlock = middle;
    else highBlock = middle;
  }
  let at = blockAt[lowBlock] ?? 0;
  let currentHigh = wide ? (blockHigh[lowBlock] ?? 0) : 0;
  let currentLow = blockLow[lowBlock] ?? 0;
  const last = Math.min(count, (lowBlock + 1) * CITY_BLOCK);
  let place = 0;
  for (let i = lowBlock * CITY_BLOCK; i < last; i += 1) {
    // A distância, em duas metades de 32 bits (como na carga).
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
    if (i > lowBlock * CITY_BLOCK) {
      const sum = currentLow + ((a | (b << 28)) >>> 0);
      const nextLow = sum >>> 0;
      const nextHigh = currentHigh + (((b >>> 4) | (c << 24)) >>> 0) + (sum > 0xffff_ffff ? 1 : 0);
      if (nextHigh > high || (nextHigh === high && nextLow > low)) break;
      currentHigh = nextHigh;
      currentLow = nextLow;
    }
    // O índice do lugar cabe em 31 bits com folga: a carga recusa lugar fora da lista, que tem no máximo 4 milhões.
    let value = 0;
    for (let shift = 0, more = true; more; shift += 7) {
      const byte = stream[at] ?? 0;
      at += 1;
      value |= (byte & 0x7f) << shift;
      more = byte > 0x7f;
    }
    place = value;
  }
  return place | 0;
}

/** Abre a tabela a partir dos bytes do arquivo; lança se eles não são exatamente os descritos por `meta`. */
export function openIpCity(file: Uint8Array, meta: IpCityMeta): IpCity {
  if (createHash('sha256').update(file).digest('hex') !== meta.sha256) {
    throw new Error('ip-city: dados corrompidos (SHA-256 diferente do registrado)');
  }
  const tables = decodeCity(gunzipSync(file, { maxOutputLength: MAX_CITY_CONTENT_BYTES }));
  return new IpCity(tables, meta.generatedAt);
}

/** O arquivo ao lado deste módulo (na imagem, o que o Dockerfile baixou; no desenvolvimento, o que alguém gerou). */
export const IP_CITY_FILE = new URL('./data/ip-city.bin.gz', import.meta.url);

let loaded: IpCity | undefined;

/**
 * A tabela embutida, lida na primeira chamada (uns 37 MB em memória, fora do heap do V8, e cerca de 1 s de CPU) e
 * guardada. Lança se o arquivo falta ou está corrompido. Síncrona.
 */
export function loadIpCity(): IpCity {
  if (loaded === undefined) {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, ao lado deste módulo
    loaded = openIpCity(readFileSync(IP_CITY_FILE), IP_CITY_META);
  }
  return loaded;
}

/** O estado da tabela para quem nunca lança: aberta, indisponível (com o tipo do erro) ou ainda não lida. */
let shared: { table: IpCity } | { error: string } | undefined;

/** A tabela embutida, ou null se ela não abriu (a falha é guardada: não tenta de novo a cada consulta). Nunca lança. */
export function sharedIpCity(): IpCity | null {
  if (shared === undefined) {
    try {
      shared = { table: loadIpCity() };
    } catch (error) {
      shared = { error: errorKind(error) };
    }
  }
  return 'table' in shared ? shared.table : null;
}

/** Por que a tabela não abriu (o tipo do erro, sem detalhe); null se abriu ou ainda não foi lida. Para o log de quem usa. */
export function ipCityLoadError(): string | null {
  return shared !== undefined && 'error' in shared ? shared.error : null;
}
