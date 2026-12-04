import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import {
  IP_REPUTATION_LISTS,
  type IpNetworkType,
  type IpReputation,
  type IpReputationList,
} from '@verax/shared';
import { errorKind } from '../common/logger/error-kind.js';
import { parseIp } from '../geo/ip-address.js';
import { IP_REPUTATION_META } from './data/ip-reputation-meta.js';
import {
  decodeReputation,
  MAX_REPUTATION_CONTENT_BYTES,
  type ReputationTables,
} from './ip-reputation-format.js';
import { isSharedNetwork, networkTypeOf } from './network-type.js';

/**
 * Reputação de um endereço IP, embutida e offline (03/12/2026): nenhuma consulta sai para a rede, e nenhum endereço sai do nó.
 * Os dados (fontes e licenças em `data/README.md`) são:
 * - o sistema autônomo (ASN) e a operadora de cada faixa, da base `origin-asn` do projeto sapics/ip-location-db (PDDL);
 * - a DROP da Spamhaus (redes sequestradas ou de operadores criminosos; desde abril de 2024 inclui a EDROP);
 * - as saídas da rede Tor, da lista do próprio Tor Project.
 *
 * Como a tabela de países (`geo/ip-country.ts`): arrays ordenados e busca binária, o IPv6 pelo prefixo /64, carga única por
 * processo e conferência do SHA-256. Os endereços reservados (privados, CGNAT, documentação...) não têm reputação.
 *
 * Para quem usa de fora (a frente "Bloqueios do WAF + XDR" e o histórico do cliente): `ipReputation`, `isLikelySharedIp` e
 * `lookupIpNetwork`, que nunca lançam e respondem null (ou false) se a tabela não abriu.
 */

/** Tabela mais velha que isto não dá sinal de lista na severidade (as listas mudam todo dia): só aparece no detalhe. */
export const IP_REPUTATION_MAX_AGE_DAYS = 90;
const DAY_MS = 24 * 60 * 60_000;

export interface IpReputationMeta {
  formatVersion: number;
  /** Quando a tabela foi gerada (ISO 8601). */
  generatedAt: string;
  sources: readonly { name: string; sha256: string; entries: number }[];
  /** A data de cada lista e, quando a fonte pede, o aviso de direitos autorais que acompanha os dados. */
  lists: readonly { id: string; publishedAt: string; copyright: string | null }[];
  counts: {
    asns: number;
    asnV4Boundaries: number;
    asnV6Boundaries: number;
    listV4Boundaries: number;
    listV6Boundaries: number;
  };
  /** Do arquivo `ip-reputation.bin.gz`. */
  sha256: string;
  /** Do conteúdo, sem o gzip: não muda com a versão do zlib. */
  contentSha256: string;
}

/** A rede de um endereço: o contrato com o histórico do cliente ("ASN novo para este cliente"). */
export interface IpNetwork {
  asn: number;
  org: string | null;
  network: IpNetworkType;
}

/** A reputação de um endereço: o contrato do detalhe do alerta (`@verax/shared`). */
export type { IpReputation };

/** Quantos nomes de operadora ficam guardados já decodificados. */
const MAX_CACHED_ORGS = 4096;
const NETWORK_CODES: readonly IpNetworkType[] = ['unknown', 'hosting', 'residential', 'mobile'];
const KNOWN_LISTS: ReadonlySet<string> = new Set<string>(IP_REPUTATION_LISTS);

export class IpReputationTable {
  readonly generatedAt: string;
  private readonly generatedMs: number;
  private readonly tables: ReputationTables;
  /** O bit de cada lista conhecida por este código (uma lista nova no arquivo, sem código que a entenda, fica de fora). */
  private readonly listBits: readonly { bit: number; list: IpReputationList }[];
  /** O tipo de rede de cada ASN, calculado na primeira consulta: 0 ainda não, 1 + o índice em `NETWORK_CODES`. */
  private readonly networks: Uint8Array;
  private readonly orgs = new Map<number, string | null>();
  private readonly decoder = new TextDecoder();
  private readonly words = new Uint32Array(4);

  constructor(tables: ReputationTables, generatedAt: string) {
    this.generatedAt = generatedAt;
    this.generatedMs = Date.parse(generatedAt);
    this.tables = tables;
    this.listBits = tables.lists.flatMap((name, i) =>
      KNOWN_LISTS.has(name) ? [{ bit: 1 << i, list: name as IpReputationList }] : [],
    );
    this.networks = new Uint8Array(tables.asns.length);
  }

  /** O índice do ASN de um IPv4 em 32 bits (0 é "sem ASN"). */
  asnIndexOfV4(word: number): number {
    const { asnV4Starts, asnV4Index } = this.tables;
    return asnV4Index[searchV4(asnV4Starts, word)] ?? 0;
  }

  /** O índice do ASN de um prefixo /64, em duas palavras de 32 bits. */
  asnIndexOfV6(first: number, second: number): number {
    const { asnV6High, asnV6Low, asnV6Index } = this.tables;
    return asnV6Index[searchV6(asnV6High, asnV6Low, first, second)] ?? 0;
  }

  /** Os bits das listas de um IPv4 em 32 bits. */
  listFlagsOfV4(word: number): number {
    const { listV4Starts, listV4Flags } = this.tables;
    return listV4Flags[searchV4(listV4Starts, word)] ?? 0;
  }

  /** Os bits das listas de um prefixo /64. */
  listFlagsOfV6(first: number, second: number): number {
    const { listV6High, listV6Low, listV6Flags } = this.tables;
    return listV6Flags[searchV6(listV6High, listV6Low, first, second)] ?? 0;
  }

  /** O número do ASN de um índice. */
  asn(index: number): number {
    return this.tables.asns[index] ?? 0;
  }

  /** O nome da organização dona do ASN de um índice, decodificado na primeira consulta e guardado. */
  org(index: number): string | null {
    const known = this.orgs.get(index);
    if (known !== undefined) return known;
    const { orgOffsets, orgBytes } = this.tables;
    const from = orgOffsets[index] ?? 0;
    const to = orgOffsets[index + 1] ?? from;
    const org = to > from ? this.decoder.decode(orgBytes.subarray(from, to)) : null;
    // Guardados com teto: uma varredura de endereços ao acaso não leva os 96 mil nomes para o heap.
    if (this.orgs.size >= MAX_CACHED_ORGS) this.orgs.clear();
    this.orgs.set(index, org);
    return org;
  }

  /** O tipo de rede do ASN de um índice. */
  network(index: number): IpNetworkType {
    if (index === 0) return 'unknown';
    const cached = this.networks[index] ?? 0;
    if (cached > 0) return NETWORK_CODES[cached - 1] ?? 'unknown';
    const network = networkTypeOf(this.asn(index), this.org(index));
    this.networks[index] = NETWORK_CODES.indexOf(network) + 1;
    return network;
  }

  /** O índice do ASN e os bits das listas do endereço; null se não é um endereço. */
  private locate(ip: string): { asnIndex: number; flags: number } | null {
    if (typeof ip !== 'string') return null;
    const words = this.words;
    const family = parseIp(ip, words);
    if (family === 0) return null;
    const first = words[0] ?? 0;
    if (family === 4) return { asnIndex: this.asnIndexOfV4(first), flags: this.listFlagsOfV4(first) };
    const second = words[1] ?? 0;
    // O IPv4 mapeado já sai como IPv4 do `parseIp`; o NAT64 (64:ff9b::/96) vale pelo IPv4 embutido.
    if (first >>> 0 === 0x0064_ff9b && second === 0 && (words[2] ?? 0) === 0) {
      const v4 = words[3] ?? 0;
      return { asnIndex: this.asnIndexOfV4(v4), flags: this.listFlagsOfV4(v4) };
    }
    return { asnIndex: this.asnIndexOfV6(first, second), flags: this.listFlagsOfV6(first, second) };
  }

  /** A rede do endereço (ASN, operadora e tipo); null se não é um endereço, se é reservado ou se a base não o conhece. */
  networkOf(ip: string): IpNetwork | null {
    const found = this.locate(ip);
    if (found === null || found.asnIndex === 0) return null;
    return {
      asn: this.asn(found.asnIndex),
      org: this.org(found.asnIndex),
      network: this.network(found.asnIndex),
    };
  }

  /** A reputação do endereço; null se não é um endereço ou se não há nada a dizer (reservado, fora da base). */
  reputationOf(ip: string): IpReputation | null {
    const found = this.locate(ip);
    if (found === null || (found.asnIndex === 0 && found.flags === 0)) return null;
    const lists = this.listBits.filter(({ bit }) => (found.flags & bit) !== 0).map(({ list }) => list);
    const network = this.network(found.asnIndex);
    return {
      lists,
      asn: found.asnIndex === 0 ? null : this.asn(found.asnIndex),
      org: found.asnIndex === 0 ? null : this.org(found.asnIndex),
      network,
      sharedIpPossible: isSharedNetwork(network),
      asOf: this.generatedAt,
    };
  }

  /** Idade da tabela em dias, em relação a `now` (milissegundos). */
  ageDays(now: number): number {
    return Math.max(0, (now - this.generatedMs) / DAY_MS);
  }

  /** Velha demais para dar sinal de lista. Com a data ilegível, também. */
  isStale(now: number): boolean {
    return !(this.ageDays(now) <= IP_REPUTATION_MAX_AGE_DAYS);
  }
}

function searchV4(starts: Uint32Array, word: number): number {
  const key = word >>> 0;
  let low = 0;
  let high = starts.length;
  while (high - low > 1) {
    const middle = (low + high) >>> 1;
    if ((starts[middle] ?? 0) <= key) low = middle;
    else high = middle;
  }
  return low;
}

function searchV6(highs: Uint32Array, lows: Uint32Array, first: number, second: number): number {
  const keyHigh = first >>> 0;
  const keyLow = second >>> 0;
  let low = 0;
  let high = highs.length;
  while (high - low > 1) {
    const middle = (low + high) >>> 1;
    const head = highs[middle] ?? 0;
    if (head < keyHigh || (head === keyHigh && (lows[middle] ?? 0) <= keyLow)) low = middle;
    else high = middle;
  }
  return low;
}

/** Abre a tabela a partir dos bytes do arquivo; lança se eles não são exatamente os descritos por `meta`. */
export function openIpReputation(file: Uint8Array, meta: IpReputationMeta): IpReputationTable {
  if (createHash('sha256').update(file).digest('hex') !== meta.sha256) {
    throw new Error('ip-reputation: dados corrompidos (SHA-256 diferente do registrado)');
  }
  const tables = decodeReputation(gunzipSync(file, { maxOutputLength: MAX_REPUTATION_CONTENT_BYTES }));
  return new IpReputationTable(tables, meta.generatedAt);
}

let loaded: IpReputationTable | undefined;

/**
 * A tabela embutida, lida na primeira chamada (cerca de 10 MB em memória, fora do heap do V8) e guardada. Lança se o arquivo
 * falta ou está corrompido. Síncrona.
 */
export function loadIpReputation(): IpReputationTable {
  if (loaded === undefined) {
    const path = new URL('./data/ip-reputation.bin.gz', import.meta.url);
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, ao lado deste módulo
    loaded = openIpReputation(readFileSync(path), IP_REPUTATION_META);
  }
  return loaded;
}

/** O estado da tabela para as funções que nunca lançam: aberta, indisponível (com o tipo do erro) ou ainda não lida. */
let shared: { table: IpReputationTable } | { error: string } | undefined;

/** A tabela embutida, ou null se ela não abriu (a falha é guardada: não tenta de novo a cada consulta). Nunca lança. */
export function sharedIpReputation(): IpReputationTable | null {
  if (shared === undefined) {
    try {
      shared = { table: loadIpReputation() };
    } catch (error) {
      shared = { error: errorKind(error) };
    }
  }
  return 'table' in shared ? shared.table : null;
}

/** Por que a tabela não abriu (o tipo do erro, sem detalhe); null se abriu ou ainda não foi lida. Para o log de quem usa. */
export function ipReputationLoadError(): string | null {
  return shared !== undefined && 'error' in shared ? shared.error : null;
}

/** A reputação do endereço (listas, ASN, operadora, tipo de rede); null sem tabela, sem endereço ou sem nada a dizer. */
export function ipReputation(ip: string): IpReputation | null {
  return sharedIpReputation()?.reputationOf(ip) ?? null;
}

/**
 * O endereço é de operadora móvel ou residencial, e pode ser de muitas pessoas ao mesmo tempo (CGNAT)? Quem bloqueia IP
 * (a frente "Bloqueios do WAF + XDR") pergunta antes. O CGNAT do próprio provedor (100.64.0.0/10) é reservado e nunca chega
 * à internet como origem: aqui é false, como qualquer endereço sem reputação.
 */
export function isLikelySharedIp(ip: string): boolean {
  return ipReputation(ip)?.sharedIpPossible ?? false;
}

/** A rede do endereço (ASN, operadora e tipo), para o histórico do cliente ("ASN novo para este cliente"); null sem tabela. */
export function lookupIpNetwork(ip: string): IpNetwork | null {
  return sharedIpReputation()?.networkOf(ip) ?? null;
}
