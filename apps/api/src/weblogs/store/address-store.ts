import { WEB_ADDRESSES_PER_HOUR, WEB_ADDRESSES_SUSPECT_PER_HOUR } from '@verax/shared';
import type { PrismaService } from '../../common/prisma/prisma.service.js';
import { Prisma } from '../../generated/prisma/client.js';
import {
  ADDRESS_AGENTS,
  ADDRESS_COUNTERS,
  ADDRESS_ROUTES,
  ADDRESS_TOOLS,
  type AddressAgent,
  type AddressHourRow,
  type AddressMethod,
  type AddressRoute,
  AGENT_SKETCH_BITS,
  PROXY_ADDRESS,
  ROUTE_SKETCH_BITS,
  SLOTS_PER_HOUR,
} from '../addresses.js';
import { clientKeyOf, ipOfClientKey } from '../ip.js';
import { CLOSE_DELAY_MS, MINUTE_MS } from '../limits.js';
import { TRAFFIC_CLASSES } from '../traffic.js';
import { storedRoute } from './suspect-origin-store.js';

/**
 * Todo o tráfego de cada balanceador por endereço e hora (`WebAddressHour`): os relatórios padrão do balanceador (os
 * principais IPs, a análise de cada um, as rotas e os user agents). Só o agregado (`addresses.ts`): o endereço (IPv4 ou
 * /64), as contagens, os 12 intervalos de 5 minutos da hora, até 5 rotas mascaradas, até 3 famílias de user agent, os
 * métodos e os mapas de bits das estimativas de distintos. Nunca a linha do log.
 *
 * - **Soma** (`add`): na transação que grava o objeto no registro (`settleWebLogObject`), como o tráfego por país; o objeto
 *   relido não soma de novo.
 * - **Corte** (`prune`): de hora em hora, a tarefa `web-logs` deixa, de cada balanceador em cada hora fechada das últimas 49 h,
 *   só os `WEB_ADDRESSES_PER_HOUR` maiores por requisições, os `WEB_ADDRESSES_SUSPECT_PER_HOUR` maiores por suspeita
 *   (sonda, ferramenta, falha de login e 404) e a linha da CDN e do proxy.
 * - **Expurgo** (`purge`): com 35 dias, como as horas do tráfego (o expurgo diário, `retention/`).
 *
 * Quem chama escolhe o cliente: o worker, o da fonte; a API, o da sessão. Nenhum método aceita um id vindo do request.
 */

const HOUR_MS = 60 * MINUTE_MS;
const CHUNK = 500;
export const ADDRESS_PRUNE_LOOKBACK_MS = 49 * HOUR_MS;
const INT_MAX = 2_147_483_647;
const COUNTRY = /^[A-Z]{2}$/;
const TOOL = /^[a-z0-9-]{1,24}$/;
const FAMILY = /^[a-z0-9_-]{1,24}$/;
const METHOD = /^[A-Z]{1,8}$/;
const CLASSES: ReadonlySet<string> = new Set(TRAFFIC_CLASSES);

const isAddress = (address: string): boolean => {
  if (address === PROXY_ADDRESS) return true;
  if (address.length > 49) return false;
  const ip = ipOfClientKey(address);
  return ip !== null && clientKeyOf(ip) === address;
};
const isBits = (text: string, bits: number): boolean =>
  text.length === bits && [...text].every((char) => char === '0' || char === '1');
const isCount = (value: number): boolean => Number.isSafeInteger(value) && value >= 0;

function assertRow(row: AddressHourRow): void {
  if (row.hourStart.getTime() % HOUR_MS !== 0)
    throw new RangeError('a hora do endereço precisa estar alinhada');
  if (!COUNTRY.test(row.country)) throw new RangeError('país fora do formato de duas letras');
  if (!isAddress(row.address)) throw new RangeError('o endereço é o IPv4, o /64 do IPv6 ou o grupo da CDN');
  if (!CLASSES.has(row.clientClass) || (row.address === PROXY_ADDRESS) !== (row.clientClass === 'proxy')) {
    throw new RangeError('classe do endereço inválida');
  }
  for (const counter of ADDRESS_COUNTERS)
    if (!isCount(row[counter])) throw new RangeError('contagem inválida');
  if (row.requests < 1 || row.s404 > row.s4xx || row.s2xx + row.s3xx + row.s4xx + row.s5xx > row.requests) {
    throw new RangeError('contagem do endereço incoerente');
  }
  if (row.slots.length !== SLOTS_PER_HOUR || !row.slots.every(isCount))
    throw new RangeError('intervalos inválidos');
  if (!isBits(row.routeSketch, ROUTE_SKETCH_BITS) || !isBits(row.agentSketch, AGENT_SKETCH_BITS)) {
    throw new RangeError('mapa de bits inválido');
  }
  if (!(row.firstSeenAt.getTime() <= row.lastSeenAt.getTime())) throw new RangeError('primeira e última vez');
  if (!row.toolNames.every((tool) => TOOL.test(tool))) throw new RangeError('ferramenta fora da lista');
  if (!row.agents.every((agent) => FAMILY.test(agent.f))) throw new RangeError('família fora da lista');
  if (!row.methods.every((method) => METHOD.test(method.m))) throw new RangeError('método inválido');
}

const capped = (value: number): number => Math.min(INT_MAX, value);

/** Soma duas listas de contagens por chave e deixa as maiores. */
function mergeCounts<T extends { n: number }>(
  a: readonly T[],
  b: readonly T[],
  keyOf: (item: T) => string,
  limit: number,
): T[] {
  const sum = new Map<string, T>();
  for (const item of [...a, ...b]) {
    const key = keyOf(item);
    const held = sum.get(key);
    if (held === undefined) {
      sum.set(key, { ...item });
      continue;
    }
    for (const field of Object.keys(item) as (keyof T)[]) {
      const value = item[field];
      if (typeof value === 'number') (held[field] as number) = capped((held[field] as number) + value);
    }
  }
  return [...sum.values()].sort((x, y) => y.n - x.n || (keyOf(x) < keyOf(y) ? -1 : 1)).slice(0, limit);
}

const orBits = (a: string, b: string): string => {
  let out = '';
  for (let i = 0; i < a.length; i += 1) out += a[i] === '1' || b[i] === '1' ? '1' : '0';
  return out;
};

/** Uma linha por chave (o comando não pode tocar a mesma duas vezes), na ordem da chave. */
function merge(rows: readonly AddressHourRow[]): AddressHourRow[] {
  const held = new Map<string, AddressHourRow>();
  for (const row of rows) {
    assertRow(row);
    const key = [row.tenantId, row.sourceId, row.hourStart.toISOString(), row.address].join('|');
    const before = held.get(key);
    if (before === undefined) {
      held.set(key, { ...row, slots: [...row.slots] });
      continue;
    }
    for (const counter of ADDRESS_COUNTERS) before[counter] = capped(before[counter] + row[counter]);
    before.slots = before.slots.map((value, index) => capped(value + (row.slots[index] ?? 0)));
    before.routeSketch = orBits(before.routeSketch, row.routeSketch);
    before.agentSketch = orBits(before.agentSketch, row.agentSketch);
    before.methods = mergeCounts(before.methods, row.methods, (item) => item.m, 16);
    before.routes = mergeCounts(before.routes, row.routes, (item) => item.p, ADDRESS_ROUTES);
    before.agents = mergeCounts(before.agents, row.agents, (item) => item.f, ADDRESS_AGENTS);
    before.toolNames = [...new Set([...before.toolNames, ...row.toolNames])].sort().slice(0, ADDRESS_TOOLS);
    if (row.firstSeenAt < before.firstSeenAt) before.firstSeenAt = row.firstSeenAt;
    if (row.lastSeenAt > before.lastSeenAt) before.lastSeenAt = row.lastSeenAt;
  }
  return [...held].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, row]) => row);
}

/** Um endereço somado na janela, como a lista o lê. */
export interface StoredAddress {
  address: string;
  clientClass: string;
  country: string;
  requests: bigint;
  s2xx: bigint;
  s3xx: bigint;
  s4xx: bigint;
  s404: bigint;
  s5xx: bigint;
  blocked: bigint;
  ambiguous: bigint;
  loginFailures: bigint;
  probes: bigint;
  tools: bigint;
  noAgent: bigint;
  routeOnes: number;
  agentOnes: number;
  peak5m: number;
  activeHours: bigint;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

export interface AddressDetails {
  methods: AddressMethod[];
  routes: AddressRoute[];
  agents: AddressAgent[];
  toolNames: string[];
}

export interface AddressWindow {
  from: Date;
  to: Date;
  /** Um balanceador; null: todos os do cliente. */
  sourceId: string | null;
}

/** O que o banco guardou, conferido de novo na leitura. */
function listOf<T>(value: unknown, check: (item: Record<string, unknown>) => T | null): T[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item: unknown) => {
    if (typeof item !== 'object' || item === null) return [];
    const parsed = check(item as Record<string, unknown>);
    return parsed === null ? [] : [parsed];
  });
}
const num = (value: unknown): number => (typeof value === 'number' && isCount(value) ? value : 0);
const routeOf = (item: Record<string, unknown>): AddressRoute | null =>
  typeof item['p'] === 'string'
    ? {
        p: storedRoute(item['p']),
        n: num(item['n']),
        c: num(item['c']),
        e: num(item['e']),
        b: num(item['b']),
      }
    : null;
const agentOf = (item: Record<string, unknown>): AddressAgent | null =>
  typeof item['f'] === 'string' && FAMILY.test(item['f'])
    ? { f: item['f'], n: num(item['n']), c: num(item['c']), e: num(item['e']), b: num(item['b']) }
    : null;
const methodOf = (item: Record<string, unknown>): AddressMethod | null =>
  typeof item['m'] === 'string' && METHOD.test(item['m']) ? { m: item['m'], n: num(item['n']) } : null;
const toolsOf = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && TOOL.test(item))
    : [];

export class AddressStore {
  constructor(private readonly prisma: PrismaService) {}

  /** Soma, na transação do chamador: a que gravou o objeto no registro, e só se ele é novo. */
  async add(tx: Prisma.TransactionClient, rows: readonly AddressHourRow[]): Promise<void> {
    const merged = merge(
      rows.map((row) => ({
        ...row,
        routes: row.routes.map((route) => ({ ...route, p: storedRoute(route.p) })),
      })),
    );
    for (let start = 0; start < merged.length; start += CHUNK) {
      const chunk = merged.slice(start, start + CHUNK);
      const ints = (counter: (typeof ADDRESS_COUNTERS)[number]): number[] => chunk.map((row) => row[counter]);
      await tx.$executeRaw`
        INSERT INTO "WebAddressHour" AS held (
          "tenantId", "sourceId", "hourStart", "address", "clientClass", "country",
          "requests", "s2xx", "s3xx", "s4xx", "s404", "s5xx", "blocked", "ambiguous", "loginFailures", "probes",
          "tools", "noAgent", "slots", "routeSketch", "agentSketch", "methods", "routes", "agents", "toolNames",
          "firstSeenAt", "lastSeenAt"
        )
        SELECT "tenantId", "sourceId", "hourStart", "address", "clientClass", "country",
          "requests", "s2xx", "s3xx", "s4xx", "s404", "s5xx", "blocked", "ambiguous", "loginFailures", "probes",
          "tools", "noAgent", ("slots")::int[], ("routeSketch")::bit(1024), ("agentSketch")::bit(256),
          "methods", "routes", "agents", "toolNames", "firstSeenAt", "lastSeenAt"
        FROM unnest(
          ${chunk.map((row) => row.tenantId)}::uuid[],
          ${chunk.map((row) => row.sourceId)}::uuid[],
          ${chunk.map((row) => row.hourStart.toISOString())}::timestamptz[],
          ${chunk.map((row) => row.address)}::text[],
          ${chunk.map((row) => row.clientClass)}::text[],
          ${chunk.map((row) => row.country)}::text[],
          ${ints('requests')}::int[],
          ${ints('s2xx')}::int[],
          ${ints('s3xx')}::int[],
          ${ints('s4xx')}::int[],
          ${ints('s404')}::int[],
          ${ints('s5xx')}::int[],
          ${ints('blocked')}::int[],
          ${ints('ambiguous')}::int[],
          ${ints('loginFailures')}::int[],
          ${ints('probes')}::int[],
          ${ints('tools')}::int[],
          ${ints('noAgent')}::int[],
          ${chunk.map((row) => `{${row.slots.join(',')}}`)}::text[],
          ${chunk.map((row) => row.routeSketch)}::text[],
          ${chunk.map((row) => row.agentSketch)}::text[],
          ${chunk.map((row) => JSON.stringify(row.methods))}::jsonb[],
          ${chunk.map((row) => JSON.stringify(row.routes))}::jsonb[],
          ${chunk.map((row) => JSON.stringify(row.agents))}::jsonb[],
          ${chunk.map((row) => JSON.stringify(row.toolNames))}::jsonb[],
          ${chunk.map((row) => row.firstSeenAt.toISOString())}::timestamptz[],
          ${chunk.map((row) => row.lastSeenAt.toISOString())}::timestamptz[]
        ) AS incoming (
          "tenantId", "sourceId", "hourStart", "address", "clientClass", "country",
          "requests", "s2xx", "s3xx", "s4xx", "s404", "s5xx", "blocked", "ambiguous", "loginFailures", "probes",
          "tools", "noAgent", "slots", "routeSketch", "agentSketch", "methods", "routes", "agents", "toolNames",
          "firstSeenAt", "lastSeenAt"
        )
        ON CONFLICT ("tenantId", "sourceId", "hourStart", "address") DO UPDATE SET
          "requests" = LEAST(held."requests"::bigint + EXCLUDED."requests", ${INT_MAX})::int,
          "s2xx" = LEAST(held."s2xx"::bigint + EXCLUDED."s2xx", ${INT_MAX})::int,
          "s3xx" = LEAST(held."s3xx"::bigint + EXCLUDED."s3xx", ${INT_MAX})::int,
          "s4xx" = LEAST(held."s4xx"::bigint + EXCLUDED."s4xx", ${INT_MAX})::int,
          "s404" = LEAST(held."s404"::bigint + EXCLUDED."s404", ${INT_MAX})::int,
          "s5xx" = LEAST(held."s5xx"::bigint + EXCLUDED."s5xx", ${INT_MAX})::int,
          "blocked" = LEAST(held."blocked"::bigint + EXCLUDED."blocked", ${INT_MAX})::int,
          "ambiguous" = LEAST(held."ambiguous"::bigint + EXCLUDED."ambiguous", ${INT_MAX})::int,
          "loginFailures" = LEAST(held."loginFailures"::bigint + EXCLUDED."loginFailures", ${INT_MAX})::int,
          "probes" = LEAST(held."probes"::bigint + EXCLUDED."probes", ${INT_MAX})::int,
          "tools" = LEAST(held."tools"::bigint + EXCLUDED."tools", ${INT_MAX})::int,
          "noAgent" = LEAST(held."noAgent"::bigint + EXCLUDED."noAgent", ${INT_MAX})::int,
          "slots" = (
            SELECT array_agg(LEAST(a::bigint + b, ${INT_MAX})::int ORDER BY i)
            FROM unnest(held."slots", EXCLUDED."slots") WITH ORDINALITY AS pair(a, b, i)
          ),
          "routeSketch" = held."routeSketch" | EXCLUDED."routeSketch",
          "agentSketch" = held."agentSketch" | EXCLUDED."agentSketch",
          "methods" = (
            SELECT coalesce(jsonb_agg(jsonb_build_object('m', top.m, 'n', top.n) ORDER BY top.n DESC, top.m), '[]'::jsonb)
            FROM (
              SELECT item.m, LEAST(sum(item.n), ${INT_MAX})::int AS n
              FROM jsonb_to_recordset(held."methods" || EXCLUDED."methods") AS item(m text, n int)
              GROUP BY item.m
            ) AS top
          ),
          "routes" = (
            SELECT coalesce(jsonb_agg(
              jsonb_build_object('p', top.p, 'n', top.n, 'c', top.c, 'e', top.e, 'b', top.b) ORDER BY top.n DESC, top.p
            ), '[]'::jsonb)
            FROM (
              SELECT item.p, LEAST(sum(item.n), ${INT_MAX})::int AS n, LEAST(sum(item.c), ${INT_MAX})::int AS c,
                LEAST(sum(item.e), ${INT_MAX})::int AS e, LEAST(sum(item.b), ${INT_MAX})::int AS b
              FROM jsonb_to_recordset(held."routes" || EXCLUDED."routes") AS item(p text, n int, c int, e int, b int)
              GROUP BY item.p
              ORDER BY n DESC, item.p
              LIMIT ${ADDRESS_ROUTES}
            ) AS top
          ),
          "agents" = (
            SELECT coalesce(jsonb_agg(
              jsonb_build_object('f', top.f, 'n', top.n, 'c', top.c, 'e', top.e, 'b', top.b) ORDER BY top.n DESC, top.f
            ), '[]'::jsonb)
            FROM (
              SELECT item.f, LEAST(sum(item.n), ${INT_MAX})::int AS n, LEAST(sum(item.c), ${INT_MAX})::int AS c,
                LEAST(sum(item.e), ${INT_MAX})::int AS e, LEAST(sum(item.b), ${INT_MAX})::int AS b
              FROM jsonb_to_recordset(held."agents" || EXCLUDED."agents") AS item(f text, n int, c int, e int, b int)
              GROUP BY item.f
              ORDER BY n DESC, item.f
              LIMIT ${ADDRESS_AGENTS}
            ) AS top
          ),
          "toolNames" = (
            SELECT coalesce(jsonb_agg(tool ORDER BY tool), '[]'::jsonb)
            FROM (
              SELECT DISTINCT tool
              FROM jsonb_array_elements_text(held."toolNames" || EXCLUDED."toolNames") AS tool
              ORDER BY tool
              LIMIT ${ADDRESS_TOOLS}
            ) AS kept
          ),
          "firstSeenAt" = LEAST(held."firstSeenAt", EXCLUDED."firstSeenAt"),
          "lastSeenAt" = GREATEST(held."lastSeenAt", EXCLUDED."lastSeenAt")`;
    }
  }

  /**
   * Deixa, de cada balanceador em cada hora fechada, só os maiores por requisições, os maiores por suspeita e a linha da CDN
   * e do proxy, de `lookback` atrás até a última hora que fechou. Devolve quantos saíram.
   */
  async prune(tenantId: string, now: Date, lookback = ADDRESS_PRUNE_LOOKBACK_MS): Promise<number> {
    const to = new Date(Math.floor((now.getTime() - CLOSE_DELAY_MS) / HOUR_MS) * HOUR_MS);
    const from = new Date(Math.floor((now.getTime() - lookback) / HOUR_MS) * HOUR_MS);
    if (from >= to) return 0;
    return this.prisma.$executeRaw`
      DELETE FROM "WebAddressHour" AS held
      USING (
        SELECT "sourceId", "hourStart", "address",
          "probes"::bigint + "tools" + "loginFailures" + "s404" AS "suspicion",
          row_number() OVER (
            PARTITION BY "sourceId", "hourStart" ORDER BY "requests" DESC, "lastSeenAt" DESC, "address"
          ) AS "requestRank",
          row_number() OVER (
            PARTITION BY "sourceId", "hourStart"
            ORDER BY "probes"::bigint + "tools" + "loginFailures" + "s404" DESC, "requests" DESC, "address"
          ) AS "suspectRank"
        FROM "WebAddressHour"
        WHERE "tenantId" = ${tenantId}::uuid AND "address" <> ${PROXY_ADDRESS}
          AND "hourStart" >= ${from}::timestamptz AND "hourStart" < ${to}::timestamptz
      ) AS ranked
      WHERE held."tenantId" = ${tenantId}::uuid AND held."sourceId" = ranked."sourceId"
        AND held."hourStart" = ranked."hourStart" AND held."address" = ranked."address"
        AND ranked."requestRank" > ${WEB_ADDRESSES_PER_HOUR}
        AND NOT (ranked."suspicion" > 0 AND ranked."suspectRank" <= ${WEB_ADDRESSES_SUSPECT_PER_HOUR})`;
  }

  /** Apaga as horas antes do corte (o das horas do tráfego, 35 dias). */
  async purge(tenantId: string, cutoff: Date): Promise<number> {
    return (await this.prisma.webAddressHour.deleteMany({ where: { tenantId, hourStart: { lt: cutoff } } }))
      .count;
  }

  private where(tenantId: string, range: AddressWindow): Prisma.Sql {
    const fromHour = new Date(Math.floor(range.from.getTime() / HOUR_MS) * HOUR_MS);
    const source =
      range.sourceId === null ? Prisma.empty : Prisma.sql`AND "sourceId" = ${range.sourceId}::uuid`;
    return Prisma.sql`"tenantId" = ${tenantId}::uuid ${source}
      AND "hourStart" >= ${fromHour}::timestamptz AND "hourStart" < ${range.to}::timestamptz`;
  }

  private sums(): Prisma.Sql {
    return Prisma.sql`
      sum("requests")::bigint AS "requests", sum("s2xx")::bigint AS "s2xx", sum("s3xx")::bigint AS "s3xx",
      sum("s4xx")::bigint AS "s4xx", sum("s404")::bigint AS "s404", sum("s5xx")::bigint AS "s5xx",
      sum("blocked")::bigint AS "blocked", sum("ambiguous")::bigint AS "ambiguous",
      sum("loginFailures")::bigint AS "loginFailures", sum("probes")::bigint AS "probes",
      sum("tools")::bigint AS "tools", sum("noAgent")::bigint AS "noAgent",
      bit_count(bit_or("routeSketch"))::int AS "routeOnes", bit_count(bit_or("agentSketch"))::int AS "agentOnes",
      coalesce(max((SELECT max(value) FROM unnest("slots") AS value)), 0)::int AS "peak5m",
      count(DISTINCT "hourStart")::bigint AS "activeHours",
      min("firstSeenAt") AS "firstSeenAt", max("lastSeenAt") AS "lastSeenAt"`;
  }

  /** Os maiores endereços da janela (sem a linha da CDN e do proxy), por requisições, e quantos há. */
  async top(
    tenantId: string,
    range: AddressWindow,
    limit: number,
  ): Promise<{ addresses: StoredAddress[]; total: number }> {
    const where = this.where(tenantId, range);
    const [addresses, counted] = await Promise.all([
      this.prisma.db().$queryRaw<StoredAddress[]>`
        SELECT "address",
          (array_agg("clientClass" ORDER BY "hourStart" DESC))[1] AS "clientClass",
          (array_agg("country" ORDER BY "hourStart" DESC))[1] AS "country",
          ${this.sums()}
        FROM "WebAddressHour"
        WHERE ${where} AND "address" <> ${PROXY_ADDRESS}
        GROUP BY "address"
        ORDER BY sum("requests") DESC, "address"
        LIMIT ${limit}`,
      this.prisma.db().$queryRaw<{ total: bigint }[]>`
        SELECT count(DISTINCT "address")::bigint AS "total"
        FROM "WebAddressHour" WHERE ${where} AND "address" <> ${PROXY_ADDRESS}`,
    ]);
    return { addresses, total: Number(counted[0]?.total ?? 0n) };
  }

  /** Um endereço só (ou a linha da CDN e do proxy) na janela; null sem nenhuma hora dele. */
  async one(tenantId: string, range: AddressWindow, address: string): Promise<StoredAddress | null> {
    const rows = await this.prisma.db().$queryRaw<StoredAddress[]>`
      SELECT "address",
        (array_agg("clientClass" ORDER BY "hourStart" DESC))[1] AS "clientClass",
        (array_agg("country" ORDER BY "hourStart" DESC))[1] AS "country",
        ${this.sums()}
      FROM "WebAddressHour"
      WHERE ${this.where(tenantId, range)} AND "address" = ${address}
      GROUP BY "address"`;
    return rows[0] ?? null;
  }

  /** As rotas, as famílias, os métodos e as ferramentas dos endereços escolhidos, somados na janela. */
  async detailsOf(
    tenantId: string,
    range: AddressWindow,
    addresses: readonly string[],
  ): Promise<Map<string, AddressDetails>> {
    const out = new Map<string, AddressDetails>();
    if (addresses.length === 0) return out;
    const rows = await this.prisma.db().$queryRaw<
      { address: string; methods: unknown; routes: unknown; agents: unknown; toolNames: unknown }[]
    >`
      SELECT "address", "methods", "routes", "agents", "toolNames"
      FROM "WebAddressHour"
      WHERE ${this.where(tenantId, range)} AND "address" = ANY(${[...addresses]}::text[])`;
    for (const row of rows) {
      const held = out.get(row.address) ?? { methods: [], routes: [], agents: [], toolNames: [] };
      held.methods = mergeCounts(held.methods, listOf(row.methods, methodOf), (item) => item.m, 10);
      held.routes = mergeCounts(held.routes, listOf(row.routes, routeOf), (item) => item.p, ADDRESS_ROUTES);
      held.agents = mergeCounts(held.agents, listOf(row.agents, agentOf), (item) => item.f, ADDRESS_AGENTS);
      held.toolNames = [...new Set([...held.toolNames, ...toolsOf(row.toolNames)])]
        .sort()
        .slice(0, ADDRESS_TOOLS);
      out.set(row.address, held);
    }
    return out;
  }

  /** O histórico dos endereços escolhidos: requisições e horas ativas. */
  async history(
    tenantId: string,
    range: AddressWindow,
    addresses: readonly string[],
  ): Promise<Map<string, { requests: number; activeHours: number }>> {
    const out = new Map<string, { requests: number; activeHours: number }>();
    if (addresses.length === 0) return out;
    const rows = await this.prisma.db().$queryRaw<
      { address: string; requests: bigint; activeHours: bigint }[]
    >`
      SELECT "address", sum("requests")::bigint AS "requests", count(DISTINCT "hourStart")::bigint AS "activeHours"
      FROM "WebAddressHour"
      WHERE ${this.where(tenantId, range)} AND "address" = ANY(${[...addresses]}::text[])
      GROUP BY "address"`;
    for (const row of rows) {
      out.set(row.address, { requests: Number(row.requests), activeHours: Number(row.activeHours) });
    }
    return out;
  }

  /** As requisições por hora do dia (UTC, 0 a 23): de todos os endereços (`null`) ou de cada escolhido. */
  async byHourOfDay(
    tenantId: string,
    range: AddressWindow,
    addresses: readonly string[] | null,
  ): Promise<Map<string, number[]>> {
    const only =
      addresses === null ? Prisma.empty : Prisma.sql`AND "address" = ANY(${[...addresses]}::text[])`;
    const key = addresses === null ? Prisma.sql`''` : Prisma.sql`"address"`;
    const rows = await this.prisma.db().$queryRaw<{ address: string; hour: number; requests: bigint }[]>`
      SELECT ${key} AS "address", extract(hour FROM "hourStart" AT TIME ZONE 'UTC')::int AS "hour",
        sum("requests")::bigint AS "requests"
      FROM "WebAddressHour"
      WHERE ${this.where(tenantId, range)} ${only}
      GROUP BY ${addresses === null ? Prisma.sql`2` : Prisma.sql`1, 2`}`;
    const out = new Map<string, number[]>();
    for (const row of rows) {
      const hours = out.get(row.address) ?? new Array<number>(24).fill(0);
      hours[row.hour] = (hours[row.hour] ?? 0) + Number(row.requests);
      out.set(row.address, hours);
    }
    return out;
  }

  /** Um endereço por hora, do mais antigo ao mais recente. */
  async timeline(
    tenantId: string,
    range: AddressWindow,
    address: string,
  ): Promise<
    {
      hourStart: Date;
      requests: bigint;
      s2xx: bigint;
      s3xx: bigint;
      s4xx: bigint;
      s404: bigint;
      s5xx: bigint;
      blocked: bigint;
      peak5m: number;
    }[]
  > {
    return this.prisma.db().$queryRaw`
      SELECT "hourStart", sum("requests")::bigint AS "requests", sum("s2xx")::bigint AS "s2xx",
        sum("s3xx")::bigint AS "s3xx", sum("s4xx")::bigint AS "s4xx", sum("s404")::bigint AS "s404",
        sum("s5xx")::bigint AS "s5xx", sum("blocked")::bigint AS "blocked",
        coalesce(max((SELECT max(value) FROM unnest("slots") AS value)), 0)::int AS "peak5m"
      FROM "WebAddressHour"
      WHERE ${this.where(tenantId, range)} AND "address" = ${address}
      GROUP BY "hourStart"
      ORDER BY "hourStart"`;
  }

  /** As rotas ou as famílias de user agent, somadas entre os endereços guardados da janela. */
  async dimension(
    tenantId: string,
    range: AddressWindow,
    kind: 'routes' | 'agents',
    order: 'requests' | 'serverErrors' | 'blocked',
    limit: number,
  ): Promise<{ key: string; n: bigint; c: bigint; e: bigint; b: bigint }[]> {
    const column = kind === 'routes' ? Prisma.sql`"routes"` : Prisma.sql`"agents"`;
    const field = kind === 'routes' ? Prisma.sql`item.p` : Prisma.sql`item.f`;
    const record =
      kind === 'routes'
        ? Prisma.sql`item(p text, n int, c int, e int, b int)`
        : Prisma.sql`item(f text, n int, c int, e int, b int)`;
    // Pelos erros 5xx ou pelas barradas pelo WAF, só as que tiveram algum.
    const sorted =
      order === 'requests'
        ? Prisma.sql`sum(item.n) DESC`
        : order === 'serverErrors'
          ? Prisma.sql`sum(item.e) DESC, sum(item.n) DESC`
          : Prisma.sql`sum(item.b) DESC, sum(item.n) DESC`;
    const keep =
      order === 'serverErrors'
        ? Prisma.sql`HAVING sum(item.e) > 0`
        : order === 'blocked'
          ? Prisma.sql`HAVING sum(item.b) > 0`
          : Prisma.empty;
    return this.prisma.db().$queryRaw`
      SELECT ${field} AS "key", sum(item.n)::bigint AS "n", sum(item.c)::bigint AS "c",
        sum(item.e)::bigint AS "e", sum(item.b)::bigint AS "b"
      FROM "WebAddressHour", jsonb_to_recordset(${column}) AS ${record}
      WHERE ${this.where(tenantId, range)}
      GROUP BY 1
      ${keep}
      ORDER BY ${sorted}, 1
      LIMIT ${limit}`;
  }

  /** A primeira hora guardada do cliente (de um balanceador ou de todos); null sem nenhuma. */
  async since(tenantId: string, sourceId: string | null): Promise<Date | null> {
    const first = await this.prisma.db().webAddressHour.findFirst({
      where: { tenantId, ...(sourceId === null ? {} : { sourceId }) },
      orderBy: { hourStart: 'asc' },
      select: { hourStart: true },
    });
    return first?.hourStart ?? null;
  }
}
