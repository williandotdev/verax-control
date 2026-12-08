import type { PrismaService } from '../../common/prisma/prisma.service.js';
import { Prisma } from '../../generated/prisma/client.js';
import { clientKeyOf, ipOfClientKey } from '../ip.js';
import { CLOSE_DELAY_MS, MINUTE_MS } from '../limits.js';
import {
  MAX_ORIGIN_ROUTE_CHARS,
  ORIGIN_ROUTES,
  ORIGIN_TOOLS,
  type OriginRoute,
  SUSPECT_ORIGINS_PER_HOUR,
  type SuspectOriginRow,
} from '../origins.js';

/**
 * As origens suspeitas de cada balanceador, por hora e país (`WebSuspectOrigin`): a lista que o mapa abre ao clicar num
 * país. Só o agregado (`origins.ts`): a origem (IPv4 ou /64), as contagens, a primeira e a última vez e até 5 rotas
 * mascaradas. Nunca a linha do log.
 *
 * - **Soma** (`add`): na transação que grava o objeto no registro (`settleWebLogObject`), como o tráfego por país; o objeto
 *   relido não soma de novo.
 * - **Corte** (`prune`): de hora em hora, a tarefa `web-logs` deixa, de cada país em cada hora já fechada das últimas 49 h,
 *   só as `SUSPECT_ORIGINS_PER_HOUR` maiores por ataques e as maiores por falhas de login (a união: quem só sondou não sai
 *   por causa de quem só errou a senha). O objeto atrasado que chega depois é cortado na vez seguinte.
 * - **Expurgo** (`purge`): com 35 dias, como as horas do tráfego (o expurgo diário, `retention/`).
 *
 * Quem chama escolhe o cliente: o worker, o da fonte; a API, o da sessão. Nenhum método aceita um id vindo do request.
 */

const HOUR_MS = 60 * MINUTE_MS;
/** Linhas por comando. */
const CHUNK = 500;
/** As horas que o corte revê: as que um objeto atrasado ainda alcança (a leitura vai até 24 h atrás), com folga. */
export const ORIGIN_PRUNE_LOOKBACK_MS = 49 * HOUR_MS;
/** Até o teto do inteiro de 32 bits: a soma nunca estoura a coluna (o objeto ficaria sem gravar para sempre). */
const INT_MAX = 2_147_483_647;
const COUNTS = ['lines', 'attacks', 'probes', 'tools', 'loginFailures', 'blocked', 'ambiguous'] as const;

const COUNTRY = /^[A-Z]{2}$/;
const TOOL = /^[a-z0-9-]{1,24}$/;

/** A rota que vai para o banco: só ASCII visível (o resto vira `?`), até 200 caracteres. */
export function storedRoute(route: string): string {
  let out = '';
  for (const char of route.slice(0, MAX_ORIGIN_ROUTE_CHARS)) {
    const code = char.charCodeAt(0);
    out += code >= 0x21 && code <= 0x7e ? char : '?';
  }
  return out;
}

/** A origem é a chave do motor, na forma dele: o IPv4 ou o /64 do IPv6 (`ip.ts`). */
function isOriginKey(origin: string): boolean {
  if (origin.length > 49) return false;
  const ip = ipOfClientKey(origin);
  return ip !== null && clientKeyOf(ip) === origin;
}

function assertRow(row: SuspectOriginRow): void {
  if (row.hourStart.getTime() % HOUR_MS !== 0)
    throw new RangeError('a hora da origem precisa estar alinhada');
  if (!COUNTRY.test(row.country)) throw new RangeError('país fora do formato de duas letras');
  if (!isOriginKey(row.origin)) throw new RangeError('a origem é o IPv4 ou o /64 do IPv6');
  for (const counter of COUNTS) {
    const value = row[counter];
    if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('contagem da origem inválida');
  }
  if (
    row.lines < 1 ||
    row.attacks + row.loginFailures > row.lines ||
    row.blocked + row.ambiguous > row.lines
  ) {
    throw new RangeError('contagem da origem incoerente');
  }
  if (row.probes > row.attacks || row.tools > row.attacks)
    throw new RangeError('contagem da origem incoerente');
  if (!(row.firstSeenAt.getTime() <= row.lastSeenAt.getTime())) throw new RangeError('primeira e última vez');
  if (!row.toolNames.every((tool) => TOOL.test(tool))) throw new RangeError('ferramenta fora da lista');
}

const capped = (value: number): number => Math.min(INT_MAX, value);

/** Uma linha por chave (o comando não pode tocar a mesma duas vezes), na ordem da chave (dois comandos não se travam). */
function merge(rows: readonly SuspectOriginRow[]): SuspectOriginRow[] {
  const held = new Map<string, SuspectOriginRow>();
  for (const row of rows) {
    assertRow(row);
    const key = [row.tenantId, row.sourceId, row.hourStart.toISOString(), row.country, row.origin].join('|');
    const before = held.get(key);
    if (before === undefined) {
      held.set(key, { ...row, routes: [...row.routes], toolNames: [...row.toolNames] });
      continue;
    }
    for (const counter of COUNTS) before[counter] = capped(before[counter] + row[counter]);
    if (row.firstSeenAt < before.firstSeenAt) before.firstSeenAt = row.firstSeenAt;
    if (row.lastSeenAt > before.lastSeenAt) before.lastSeenAt = row.lastSeenAt;
    before.routes = mergeRoutes(before.routes, row.routes);
    before.toolNames = [...new Set([...before.toolNames, ...row.toolNames])].sort().slice(0, ORIGIN_TOOLS);
  }
  return [...held].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, row]) => row);
}

/** As maiores rotas de duas listas (o mesmo que o banco faz na soma). */
export function mergeRoutes(a: readonly OriginRoute[], b: readonly OriginRoute[]): OriginRoute[] {
  const sum = new Map<string, number>();
  for (const { p, n } of [...a, ...b]) sum.set(p, capped((sum.get(p) ?? 0) + n));
  return [...sum]
    .sort(([pa, na], [pb, nb]) => nb - na || (pa < pb ? -1 : 1))
    .slice(0, ORIGIN_ROUTES)
    .map(([p, n]) => ({ p, n }));
}

/** A origem como a lista a lê: a do banco, ou a rede /24 do IPv4 (`network`). */
export interface StoredOrigin {
  origin: string;
  /** Quantas origens do banco entraram (mais de uma só na rede /24). */
  members: bigint;
  lines: bigint;
  attacks: bigint;
  probes: bigint;
  tools: bigint;
  loginFailures: bigint;
  blocked: bigint;
  ambiguous: bigint;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

export type OriginFocus = 'all' | 'attack' | 'login';

export class SuspectOriginStore {
  constructor(private readonly prisma: PrismaService) {}

  /** Soma, na transação do chamador: a que gravou o objeto no registro, e só se ele é novo. */
  async add(tx: Prisma.TransactionClient, rows: readonly SuspectOriginRow[]): Promise<void> {
    const merged = merge(
      rows.map((row) => ({
        ...row,
        routes: row.routes.map((route) => ({ ...route, p: storedRoute(route.p) })),
      })),
    );
    for (let start = 0; start < merged.length; start += CHUNK) {
      const chunk = merged.slice(start, start + CHUNK);
      const ints = (counter: (typeof COUNTS)[number]): number[] => chunk.map((row) => row[counter]);
      await tx.$executeRaw`
        INSERT INTO "WebSuspectOrigin" AS held (
          "tenantId", "sourceId", "hourStart", "country", "origin",
          "lines", "attacks", "probes", "tools", "loginFailures", "blocked", "ambiguous",
          "firstSeenAt", "lastSeenAt", "routes", "toolNames"
        )
        SELECT * FROM unnest(
          ${chunk.map((row) => row.tenantId)}::uuid[],
          ${chunk.map((row) => row.sourceId)}::uuid[],
          ${chunk.map((row) => row.hourStart.toISOString())}::timestamptz[],
          ${chunk.map((row) => row.country)}::text[],
          ${chunk.map((row) => row.origin)}::text[],
          ${ints('lines')}::int[],
          ${ints('attacks')}::int[],
          ${ints('probes')}::int[],
          ${ints('tools')}::int[],
          ${ints('loginFailures')}::int[],
          ${ints('blocked')}::int[],
          ${ints('ambiguous')}::int[],
          ${chunk.map((row) => row.firstSeenAt.toISOString())}::timestamptz[],
          ${chunk.map((row) => row.lastSeenAt.toISOString())}::timestamptz[],
          ${chunk.map((row) => JSON.stringify(row.routes))}::jsonb[],
          ${chunk.map((row) => JSON.stringify(row.toolNames))}::jsonb[]
        )
        ON CONFLICT ("tenantId", "sourceId", "hourStart", "country", "origin") DO UPDATE SET
          "lines" = LEAST(held."lines"::bigint + EXCLUDED."lines", ${INT_MAX})::int,
          "attacks" = LEAST(held."attacks"::bigint + EXCLUDED."attacks", ${INT_MAX})::int,
          "probes" = LEAST(held."probes"::bigint + EXCLUDED."probes", ${INT_MAX})::int,
          "tools" = LEAST(held."tools"::bigint + EXCLUDED."tools", ${INT_MAX})::int,
          "loginFailures" = LEAST(held."loginFailures"::bigint + EXCLUDED."loginFailures", ${INT_MAX})::int,
          "blocked" = LEAST(held."blocked"::bigint + EXCLUDED."blocked", ${INT_MAX})::int,
          "ambiguous" = LEAST(held."ambiguous"::bigint + EXCLUDED."ambiguous", ${INT_MAX})::int,
          "firstSeenAt" = LEAST(held."firstSeenAt", EXCLUDED."firstSeenAt"),
          "lastSeenAt" = GREATEST(held."lastSeenAt", EXCLUDED."lastSeenAt"),
          "routes" = (
            SELECT coalesce(jsonb_agg(jsonb_build_object('p', top.p, 'n', top.n) ORDER BY top.n DESC, top.p), '[]'::jsonb)
            FROM (
              SELECT route.p, LEAST(sum(route.n), ${INT_MAX})::int AS n
              FROM jsonb_to_recordset(held."routes" || EXCLUDED."routes") AS route(p text, n int)
              GROUP BY route.p
              ORDER BY n DESC, route.p
              LIMIT ${ORIGIN_ROUTES}
            ) AS top
          ),
          "toolNames" = (
            SELECT coalesce(jsonb_agg(tool ORDER BY tool), '[]'::jsonb)
            FROM (
              SELECT DISTINCT tool
              FROM jsonb_array_elements_text(held."toolNames" || EXCLUDED."toolNames") AS tool
              ORDER BY tool
              LIMIT ${ORIGIN_TOOLS}
            ) AS kept
          )`;
    }
  }

  /**
   * Deixa, de cada país em cada hora fechada, só as maiores por ataques e as maiores por falhas de login (no empate, mais
   * linhas, depois a vista por último), de `lookback` atrás até a última hora que fechou. Devolve quantas saíram.
   */
  async prune(tenantId: string, now: Date, lookback = ORIGIN_PRUNE_LOOKBACK_MS): Promise<number> {
    const to = new Date(Math.floor((now.getTime() - CLOSE_DELAY_MS) / HOUR_MS) * HOUR_MS);
    const from = new Date(Math.floor((now.getTime() - lookback) / HOUR_MS) * HOUR_MS);
    if (from >= to) return 0;
    return this.prisma.$executeRaw`
      DELETE FROM "WebSuspectOrigin" AS held
      USING (
        SELECT "sourceId", "hourStart", "country", "origin", "attacks", "loginFailures",
          row_number() OVER (
            PARTITION BY "sourceId", "hourStart", "country"
            ORDER BY "attacks" DESC, "lines" DESC, "lastSeenAt" DESC, "origin"
          ) AS "attackRank",
          row_number() OVER (
            PARTITION BY "sourceId", "hourStart", "country"
            ORDER BY "loginFailures" DESC, "lines" DESC, "lastSeenAt" DESC, "origin"
          ) AS "loginRank"
        FROM "WebSuspectOrigin"
        WHERE "tenantId" = ${tenantId}::uuid
          AND "hourStart" >= ${from}::timestamptz AND "hourStart" < ${to}::timestamptz
      ) AS ranked
      WHERE held."tenantId" = ${tenantId}::uuid AND held."sourceId" = ranked."sourceId"
        AND held."hourStart" = ranked."hourStart" AND held."country" = ranked."country"
        AND held."origin" = ranked."origin"
        AND NOT (ranked."attacks" > 0 AND ranked."attackRank" <= ${SUSPECT_ORIGINS_PER_HOUR})
        AND NOT (ranked."loginFailures" > 0 AND ranked."loginRank" <= ${SUSPECT_ORIGINS_PER_HOUR})`;
  }

  /** Apaga as horas antes do corte (o das horas do tráfego, 35 dias). */
  async purge(tenantId: string, cutoff: Date): Promise<number> {
    return (await this.prisma.webSuspectOrigin.deleteMany({ where: { tenantId, hourStart: { lt: cutoff } } }))
      .count;
  }

  /**
   * As origens de um país, de `from` (inclusive) a `to` (exclusive), por hora inteira, somadas entre as horas e os
   * balanceadores. `network` junta os IPv4 na rede /24 (o IPv6 já é o /64). `focus` escolhe quem entra e a ordem: todas
   * (por linhas contadas), as com ataque (por ataques) ou as com falha de login (por falhas).
   *
   * `tenantId` é o da sessão (`prisma.scopeTenantId()`), nunca um vindo do request.
   */
  async byCountry(
    tenantId: string,
    query: { from: Date; to: Date; country: string; network: boolean; focus: OriginFocus; limit: number },
  ): Promise<{ origins: StoredOrigin[]; total: number }> {
    const { from, to, country, network, focus, limit } = query;
    const fromHour = new Date(Math.floor(from.getTime() / HOUR_MS) * HOUR_MS);
    const keep =
      focus === 'attack'
        ? Prisma.sql`HAVING sum("attacks") > 0`
        : focus === 'login'
          ? Prisma.sql`HAVING sum("loginFailures") > 0`
          : Prisma.empty;
    const grouped = Prisma.sql`
      SELECT
        CASE WHEN ${network}::boolean AND strpos("origin", ':') = 0
          THEN regexp_replace("origin", '\\.[0-9]+$', '.0/24') ELSE "origin" END AS "origin",
        count(DISTINCT "origin")::bigint AS "members",
        sum("lines")::bigint AS "lines", sum("attacks")::bigint AS "attacks", sum("probes")::bigint AS "probes",
        sum("tools")::bigint AS "tools", sum("loginFailures")::bigint AS "loginFailures",
        sum("blocked")::bigint AS "blocked", sum("ambiguous")::bigint AS "ambiguous",
        min("firstSeenAt") AS "firstSeenAt", max("lastSeenAt") AS "lastSeenAt"
      FROM "WebSuspectOrigin"
      WHERE "tenantId" = ${tenantId}::uuid AND "country" = ${country}
        AND "hourStart" >= ${fromHour}::timestamptz AND "hourStart" < ${to}::timestamptz
      GROUP BY 1
      ${keep}`;
    const [origins, counted] = await Promise.all([
      this.prisma.db().$queryRaw<StoredOrigin[]>`
        SELECT * FROM (${grouped}) AS grouped
        ORDER BY ${orderBy(focus)}, "origin"
        LIMIT ${limit}`,
      this.prisma.db().$queryRaw<
        { total: bigint }[]
      >`SELECT count(*)::bigint AS "total" FROM (${grouped}) AS grouped`,
    ]);
    return { origins, total: Number(counted[0]?.total ?? 0n) };
  }

  /** As rotas e as ferramentas das origens escolhidas (a mesma conta de `byCountry`, só para elas). */
  async detailsOf(
    tenantId: string,
    query: { from: Date; to: Date; country: string; network: boolean; origins: readonly string[] },
  ): Promise<Map<string, { routes: OriginRoute[]; toolNames: string[] }>> {
    const { from, to, country, network, origins } = query;
    const out = new Map<string, { routes: OriginRoute[]; toolNames: string[] }>();
    if (origins.length === 0) return out;
    const fromHour = new Date(Math.floor(from.getTime() / HOUR_MS) * HOUR_MS);
    const rows = await this.prisma.db().$queryRaw<{ origin: string; routes: unknown; toolNames: unknown }[]>`
      SELECT "origin", "routes", "toolNames" FROM (
        SELECT
          CASE WHEN ${network}::boolean AND strpos("origin", ':') = 0
            THEN regexp_replace("origin", '\\.[0-9]+$', '.0/24') ELSE "origin" END AS "origin",
          "routes", "toolNames"
        FROM "WebSuspectOrigin"
        WHERE "tenantId" = ${tenantId}::uuid AND "country" = ${country}
          AND "hourStart" >= ${fromHour}::timestamptz AND "hourStart" < ${to}::timestamptz
      ) AS stored
      WHERE "origin" = ANY(${[...origins]}::text[])`;
    for (const row of rows) {
      const held = out.get(row.origin) ?? { routes: [], toolNames: [] };
      held.routes = mergeRoutes(held.routes, routesOf(row.routes));
      held.toolNames = [...new Set([...held.toolNames, ...toolsOf(row.toolNames)])]
        .sort()
        .slice(0, ORIGIN_TOOLS);
      out.set(row.origin, held);
    }
    return out;
  }
}

function orderBy(focus: OriginFocus): Prisma.Sql {
  if (focus === 'attack') return Prisma.sql`"attacks" DESC, "lines" DESC`;
  if (focus === 'login') return Prisma.sql`"loginFailures" DESC, "lines" DESC`;
  return Prisma.sql`"lines" DESC`;
}

/** O que o banco guardou, conferido de novo na leitura (o CHECK garante a forma; isto, os tipos). */
function routesOf(value: unknown): OriginRoute[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item: unknown) => {
    if (typeof item !== 'object' || item === null) return [];
    const { p, n } = item as { p?: unknown; n?: unknown };
    return typeof p === 'string' && typeof n === 'number' && Number.isSafeInteger(n) && n > 0
      ? [{ p: storedRoute(p), n }]
      : [];
  });
}

function toolsOf(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && TOOL.test(item));
}
