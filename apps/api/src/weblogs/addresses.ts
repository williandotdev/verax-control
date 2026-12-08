import { WEB_ADDRESSES_PER_HOUR, WEB_ADDRESSES_SUSPECT_PER_HOUR } from '@verax/shared';
import type { WebMethod } from './evidence.js';
import { MINUTE_MS, SLOT_MS } from './limits.js';
import type { TrafficClass } from './traffic.js';
import type { ToolFamily, UaFamily } from './user-agent.js';

/**
 * Todo o tráfego de um objeto, por endereço (os relatórios padrão do balanceador, 07/12/2026): por IPv4 ou /64 do IPv6, as
 * requisições, as classes de status, as barradas pelo WAF, as falhas de login, as sondas e ferramentas, o pico em 5 minutos
 * (por intervalo de 5 minutos da hora), os métodos, até 5 rotas mascaradas, até 3 famílias de user agent, a primeira e a
 * última vez e duas estimativas de distintos (rotas e user agents). Puro, sem banco (`store/address-store.ts` grava, na
 * transação do objeto).
 *
 * **Só o agregado, nunca a linha** (regra de 04/12/2026). As estimativas de distintos são mapas de bits (contagem linear):
 * cada rota mascarada ou user agent acende um bit pelo resumo FNV-1a; o banco junta com OU, e o número sai da fração de bits
 * apagados. Não dá para voltar do mapa à rota nem ao user agent.
 *
 * **CDN e proxy ficam numa linha só** (`PROXY_ADDRESS`): o log do ALB não traz o `X-Forwarded-For`, e o endereço da borda
 * não diz quem acessou.
 *
 * **Os tetos olham dois motivos**, como as origens suspeitas (`origins.ts`): os maiores por requisições e os maiores por
 * suspeita (sonda, ferramenta, falha de login e 404). Na memória, `MAX_OBJECT_ADDRESSES`; por objeto, vão para o banco os
 * `OBJECT_ADDRESSES` maiores de cada ordem; por hora, a tarefa `web-logs` deixa os `WEB_ADDRESSES_PER_HOUR` e os
 * `WEB_ADDRESSES_SUSPECT_PER_HOUR`.
 */

export const PROXY_ADDRESS = '*';
export const MAX_OBJECT_ADDRESSES = 4_096;
/** Por objeto, os maiores de cada ordem que vão para o banco (o dobro do que a hora guarda: a soma escolhe). */
export const OBJECT_ADDRESSES = 2 * WEB_ADDRESSES_PER_HOUR;
export const OBJECT_SUSPECT_ADDRESSES = 2 * WEB_ADDRESSES_SUSPECT_PER_HOUR;
export const ADDRESS_ROUTES = 5;
export const ADDRESS_AGENTS = 3;
export const ADDRESS_TOOLS = 3;
export const MAX_ADDRESS_ROUTE_CHARS = 200;
/** Os bits das estimativas de distintos. */
export const ROUTE_SKETCH_BITS = 1_024;
export const AGENT_SKETCH_BITS = 256;
const HELD_ROUTES = 12;
const HOUR_MS = 60 * MINUTE_MS;
export const SLOTS_PER_HOUR = HOUR_MS / SLOT_MS;
const HASH_CACHE = 4_096;

/** Uma linha do balanceador, já com o que a conta por endereço usa. */
export interface AddressLine {
  /** A chave do motor (`ip.ts`, `clientKeyOf`). */
  key: string;
  cls: TrafficClass;
  /** O índice do país (`traffic.ts`). */
  country: number;
  status: number;
  blocked: boolean;
  ambiguous: boolean;
  loginFailure: boolean;
  probe: boolean;
  tool: ToolFamily | null;
  family: UaFamily;
  /** O user agent como veio: só o resumo dele entra na estimativa. */
  userAgent: string;
  method: WebMethod;
  /** O caminho mascarado; null sem caminho. */
  route: string | null;
  timeMs: number;
}

/** Requisições, 4xx, 5xx e barradas de uma rota ou família. */
export interface DimensionCounts {
  n: number;
  c: number;
  e: number;
  b: number;
}
export interface AddressRoute extends DimensionCounts {
  p: string;
}
export interface AddressAgent extends DimensionCounts {
  f: string;
}
export interface AddressMethod {
  m: string;
  n: number;
}

export const ADDRESS_COUNTERS = [
  'requests',
  's2xx',
  's3xx',
  's4xx',
  's404',
  's5xx',
  'blocked',
  'ambiguous',
  'loginFailures',
  'probes',
  'tools',
  'noAgent',
] as const;
export type AddressCounter = (typeof ADDRESS_COUNTERS)[number];
export type AddressCounts = Record<AddressCounter, number>;

/** Uma linha a somar no banco: o endereço numa hora, de um balanceador. */
export interface AddressHourRow extends AddressCounts {
  tenantId: string;
  sourceId: string;
  hourStart: Date;
  /** O IPv4, o /64 do IPv6 ou `PROXY_ADDRESS`. */
  address: string;
  clientClass: TrafficClass;
  /** ISO 3166-1 alfa-2 ou `ZZ` (sempre `ZZ` na linha da CDN e do proxy). */
  country: string;
  /** Requisições por intervalo de 5 minutos da hora (12). */
  slots: number[];
  /** Os mapas de bits, em texto de `0` e `1` (o tipo `bit` do banco). */
  routeSketch: string;
  agentSketch: string;
  methods: AddressMethod[];
  routes: AddressRoute[];
  agents: AddressAgent[];
  toolNames: string[];
  firstSeenAt: Date;
  lastSeenAt: Date;
}

interface Cell extends AddressCounts {
  key: string;
  cls: TrafficClass;
  country: number;
  slots: Uint32Array;
  routeBits: Uint8Array;
  agentBits: Uint8Array;
  methods: Map<string, number>;
  routes: Map<string, DimensionCounts>;
  agents: Map<string, DimensionCounts>;
  toolNames: Set<string>;
  firstMs: number;
  lastMs: number;
}

/** FNV-1a de 32 bits: estável entre execuções (o mapa de bits é somado no banco, entre objetos e horas). */
export function fnv1a(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

const setBit = (bits: Uint8Array, hash: number): void => {
  const bit = hash % (bits.length * 8);
  bits[bit >> 3] = (bits[bit >> 3] ?? 0) | (1 << (bit & 7));
};

/** O mapa de bits em texto de `0` e `1`, do bit 0 ao último. */
export function bitsText(bits: Uint8Array): string {
  let out = '';
  for (let bit = 0; bit < bits.length * 8; bit += 1)
    out += ((bits[bit >> 3] ?? 0) >> (bit & 7)) & 1 ? '1' : '0';
  return out;
}

/**
 * Quantos distintos o mapa diz (contagem linear): `-m ln(z/m)`, com `z` os bits apagados. Sem bit apagado, o mapa encheu: o
 * teto da estimativa (`m ln m`), que é piso.
 */
export function estimateDistinct(bits: number, ones: number): number {
  if (bits <= 0 || ones <= 0) return 0;
  const zeros = bits - Math.min(ones, bits);
  if (zeros === 0) return Math.round(bits * Math.log(bits));
  return Math.round(-bits * Math.log(zeros / bits));
}

const suspicion = (cell: AddressCounts): number => cell.probes + cell.tools + cell.loginFailures + cell.s404;

/** A posição de cada endereço numa ordem (só os que têm algo nela). */
function rankBy(cells: readonly Cell[], pick: (cell: Cell) => number): Map<Cell, number> {
  const ranks = new Map<Cell, number>();
  cells
    .filter((cell) => pick(cell) > 0)
    .sort((a, b) => pick(b) - pick(a) || b.requests - a.requests || (a.key < b.key ? -1 : 1))
    .forEach((cell, index) => ranks.set(cell, index));
  return ranks;
}

/** A posição de cada endereço na melhor das duas ordens (requisições e suspeita). */
function bestRanks(cells: readonly Cell[]): Map<Cell, number> {
  const byRequests = rankBy(cells, (cell) => cell.requests);
  const bySuspicion = rankBy(cells, suspicion);
  return new Map(
    cells.map((cell) => [
      cell,
      Math.min(byRequests.get(cell) ?? Infinity, bySuspicion.get(cell) ?? Infinity),
    ]),
  );
}

function add(
  map: Map<string, DimensionCounts>,
  key: string,
  status: number,
  blocked: boolean,
  held: number,
): void {
  let counts = map.get(key);
  if (counts === undefined) {
    if (map.size >= held) return;
    counts = { n: 0, c: 0, e: 0, b: 0 };
    map.set(key, counts);
  }
  counts.n += 1;
  if (status >= 400 && status <= 499) counts.c += 1;
  else if (status >= 500 && status <= 599) counts.e += 1;
  if (blocked) counts.b += 1;
}

const topOf = (map: Map<string, DimensionCounts>, limit: number): [string, DimensionCounts][] =>
  [...map].sort(([ka, a], [kb, b]) => b.n - a.n || (ka < kb ? -1 : 1)).slice(0, limit);

export class AddressTally {
  /** Algum endereço saiu pelo teto da memória: as contagens dos que sobraram são piso. */
  truncated = false;
  private readonly cells = new Map<string, Cell>();
  private readonly hashes = new Map<string, number>();

  get size(): number {
    return this.cells.size;
  }

  private hashOf(text: string): number {
    const known = this.hashes.get(text);
    if (known !== undefined) return known;
    const hash = fnv1a(text);
    if (this.hashes.size >= HASH_CACHE) this.hashes.clear();
    this.hashes.set(text, hash);
    return hash;
  }

  see(line: AddressLine): void {
    const grouped = line.cls === 'proxy';
    const id = grouped ? PROXY_ADDRESS : line.key;
    let cell = this.cells.get(id);
    if (cell === undefined) {
      if (this.cells.size >= MAX_OBJECT_ADDRESSES) this.shed();
      cell = {
        key: id,
        cls: line.cls,
        country: grouped ? 0 : line.country,
        requests: 0,
        s2xx: 0,
        s3xx: 0,
        s4xx: 0,
        s404: 0,
        s5xx: 0,
        blocked: 0,
        ambiguous: 0,
        loginFailures: 0,
        probes: 0,
        tools: 0,
        noAgent: 0,
        slots: new Uint32Array(SLOTS_PER_HOUR),
        routeBits: new Uint8Array(ROUTE_SKETCH_BITS / 8),
        agentBits: new Uint8Array(AGENT_SKETCH_BITS / 8),
        methods: new Map(),
        routes: new Map(),
        agents: new Map(),
        toolNames: new Set(),
        firstMs: line.timeMs,
        lastMs: line.timeMs,
      };
      this.cells.set(id, cell);
    }
    const { status } = line;
    cell.requests += 1;
    const slot = Math.min(SLOTS_PER_HOUR - 1, Math.max(0, Math.floor((line.timeMs % HOUR_MS) / SLOT_MS)));
    cell.slots[slot] = (cell.slots[slot] ?? 0) + 1;
    if (status >= 200 && status <= 299) cell.s2xx += 1;
    else if (status >= 300 && status <= 399) cell.s3xx += 1;
    else if (status >= 400 && status <= 499) {
      cell.s4xx += 1;
      if (status === 404) cell.s404 += 1;
    } else if (status >= 500 && status <= 599) cell.s5xx += 1;
    if (line.blocked) cell.blocked += 1;
    else if (line.ambiguous) cell.ambiguous += 1;
    if (line.loginFailure) cell.loginFailures += 1;
    if (line.probe) cell.probes += 1;
    if (line.tool !== null) {
      cell.tools += 1;
      if (cell.toolNames.size < ADDRESS_TOOLS) cell.toolNames.add(line.tool);
    }
    if (line.family === 'empty') cell.noAgent += 1;
    else setBit(cell.agentBits, this.hashOf(line.userAgent));
    cell.methods.set(line.method, (cell.methods.get(line.method) ?? 0) + 1);
    add(cell.agents, line.family, status, line.blocked, Infinity);
    if (line.route !== null) {
      const route = line.route.slice(0, MAX_ADDRESS_ROUTE_CHARS);
      setBit(cell.routeBits, this.hashOf(route));
      add(cell.routes, route, status, line.blocked, HELD_ROUTES);
    }
    if (line.timeMs < cell.firstMs) cell.firstMs = line.timeMs;
    if (line.timeMs > cell.lastMs) cell.lastMs = line.timeMs;
  }

  /** Sai a metade que está mais para o fim nas duas ordens; a linha da CDN e do proxy fica. */
  private shed(): void {
    const cells = [...this.cells.values()].filter((cell) => cell.key !== PROXY_ADDRESS);
    const ranks = bestRanks(cells);
    const order = cells.sort(
      (a, b) => (ranks.get(a) ?? Infinity) - (ranks.get(b) ?? Infinity) || b.lastMs - a.lastMs,
    );
    for (const cell of order.slice(Math.floor(order.length / 2))) this.cells.delete(cell.key);
    this.truncated = true;
  }

  /** As linhas a somar no banco, na hora do intervalo: os maiores de cada ordem e a linha da CDN e do proxy. */
  rows(
    source: { tenantId: string; sourceId: string },
    slotStart: Date,
    codeOf: (country: number) => string,
  ): AddressHourRow[] {
    const hourStart = new Date(Math.floor(slotStart.getTime() / HOUR_MS) * HOUR_MS);
    const cells = [...this.cells.values()];
    const others = cells.filter((cell) => cell.key !== PROXY_ADDRESS);
    const byRequests = rankBy(others, (cell) => cell.requests);
    const bySuspicion = rankBy(others, suspicion);
    const kept = cells.filter(
      (cell) =>
        cell.key === PROXY_ADDRESS ||
        (byRequests.get(cell) ?? Infinity) < OBJECT_ADDRESSES ||
        (bySuspicion.get(cell) ?? Infinity) < OBJECT_SUSPECT_ADDRESSES,
    );
    return kept
      .sort((a, b) => b.requests - a.requests || (a.key < b.key ? -1 : 1))
      .map((cell) => ({
        tenantId: source.tenantId,
        sourceId: source.sourceId,
        hourStart,
        address: cell.key,
        clientClass: cell.cls,
        country: cell.key === PROXY_ADDRESS ? 'ZZ' : codeOf(cell.country),
        requests: cell.requests,
        s2xx: cell.s2xx,
        s3xx: cell.s3xx,
        s4xx: cell.s4xx,
        s404: cell.s404,
        s5xx: cell.s5xx,
        blocked: cell.blocked,
        ambiguous: cell.ambiguous,
        loginFailures: cell.loginFailures,
        probes: cell.probes,
        tools: cell.tools,
        noAgent: cell.noAgent,
        slots: [...cell.slots],
        routeSketch: bitsText(cell.routeBits),
        agentSketch: bitsText(cell.agentBits),
        methods: [...cell.methods]
          .sort(([a, na], [b, nb]) => nb - na || (a < b ? -1 : 1))
          .map(([m, n]) => ({ m, n })),
        routes: topOf(cell.routes, ADDRESS_ROUTES).map(([p, counts]) => ({ p, ...counts })),
        agents: topOf(cell.agents, ADDRESS_AGENTS).map(([f, counts]) => ({ f, ...counts })),
        toolNames: [...cell.toolNames].sort(),
        firstSeenAt: new Date(cell.firstMs),
        lastSeenAt: new Date(cell.lastMs),
      }));
  }
}
