import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import {
  analyzeAddress,
  addressSet,
  AWS_SOURCE_ACTIVE_STATES,
  EXECUTIVE_ALB_ROWS,
  quietHours,
  WEB_ADDRESS_HISTORY_DAYS,
  WEB_ADDRESS_LIST_LIMIT,
  WEB_ADDRESSES_PER_HOUR,
  WEB_REPORT_AGENTS_LIMIT,
  WEB_REPORT_BUCKET_HOURS,
  WEB_REPORT_ROUTES_LIMIT,
  WEB_TRAFFIC_WINDOW_HOURS,
  type WebAddress,
  type WebAddressClass,
  type WebAddressCounts,
  type WebAddressDetail,
  type WebAddressDetailQuery,
  type WebAddresses,
  type WebAddressesQuery,
  type WebAddressInput,
  type WebAddressSet,
  type WebAddressSource,
  type WebAddressWindow,
  type WebAlbPeriodSummary,
  type WebReport,
  type WebReportRoute,
  webAddressKind,
} from '@verax/shared';
import { PrismaService } from '../../common/prisma/prisma.service.js';
import { Prisma } from '../../generated/prisma/client.js';
import { findingReputation } from '../../reputation/finding-reputation.js';
import { AGENT_SKETCH_BITS, estimateDistinct, PROXY_ADDRESS, ROUTE_SKETCH_BITS } from '../addresses.js';
import { type Cidr, cidrContains, ipOfClientKey, parseCidr } from '../ip.js';
import { MINUTE_MS } from '../limits.js';
import {
  type AddressDetails,
  AddressStore,
  type AddressWindow,
  type StoredAddress,
} from '../store/address-store.js';
import { windowRange } from './traffic-view.js';

/**
 * Os relatórios padrão do balanceador (07/12/2026), do cliente da sessão: os principais endereços com a análise de cada um
 * (`analyzeAddress`, a mesma do modo de demonstração), o detalhe de um endereço e as rotas, o status no tempo e os user
 * agents. Só leitura do agregado que o nó guarda (`WebAddressHour`, `WebTrafficSlot` e `WebTrafficHour`): nenhuma linha de
 * log. O cliente é sempre o da sessão (ou o que o relatório executivo passa, que é o da sessão dele), nunca um do request.
 */

const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;
/** O perfil de horas do cliente: os últimos 30 dias. */
const PROFILE_DAYS = 30;
const SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const n = (value: bigint | number | null | undefined): number => {
  if (value === null || value === undefined) return 0;
  if (typeof value === 'number') return Math.max(0, Math.floor(value));
  return Number(value > SAFE ? SAFE : value < 0n ? 0n : value);
};

/** Uma rota somada entre os endereços guardados (`AddressStore.dimension`). */
const routeOf = (row: { key: string; n: bigint; c: bigint; e: bigint; b: bigint }): WebReportRoute => ({
  path: row.key.slice(0, 200) || '/',
  requests: n(row.n),
  clientErrors: n(row.c),
  serverErrors: n(row.e),
  blocked: n(row.b),
});

/** O nome do balanceador: `app/<nome>/<id>` (ou o ARN que termina assim) vira `<nome>`. */
export function balancerName(resourceId: string): string {
  const match = /(?:^|\/)app\/([^/]{1,64})\//.exec(resourceId);
  return (match?.[1] ?? resourceId).slice(0, 64) || 'balanceador';
}

/** O IP de um endereço da lista, para a reputação e a busca dos alertas: o IPv4, ou o começo do /64. */
const ipText = (address: string): string => address.replace(/\/64$/, '');

interface Context {
  tenantId: string;
  window: WebAddressWindow;
  range: AddressWindow;
  sources: WebAddressSource[];
  now: Date;
}

interface Built {
  addresses: WebAddress[];
  set: WebAddressSet;
  totals: WebAddresses['totals'];
  throughProxy: WebAddressCounts | null;
  since: Date | null;
  trusted: Cidr[];
  quiet: Set<number> | null;
}

@Injectable()
export class WebAddressReportService {
  private readonly logger = new Logger(WebAddressReportService.name);
  private readonly store: AddressStore;

  constructor(private readonly prisma: PrismaService) {
    this.store = new AddressStore(prisma);
  }

  /** `GET /v1/web-logs/addresses`: os principais endereços, já analisados. */
  async addresses(query: WebAddressesQuery, now = new Date()): Promise<WebAddresses> {
    const context = await this.context(this.prisma.scopeTenantId(), query.window, query.source ?? null, now);
    const built = await this.build(context);
    return {
      ...this.windowOf(context, built.since),
      totals: built.totals,
      addresses: built.addresses,
      throughProxy: built.throughProxy,
      limit: WEB_ADDRESS_LIST_LIMIT,
      perHour: WEB_ADDRESSES_PER_HOUR,
    };
  }

  /** `GET /v1/web-logs/addresses/detail`: um endereço, com a linha do tempo, a reputação, os alertas e os casos. */
  async detail(query: WebAddressDetailQuery, now = new Date()): Promise<WebAddressDetail> {
    const tenantId = this.prisma.scopeTenantId();
    const context = await this.context(tenantId, query.window, query.source ?? null, now);
    const built = await this.build(context);
    const { address } = query;
    const summary =
      built.addresses.find((item) => item.address === address) ??
      (await this.single(context, built, address));
    const historyRange = this.historyRange(context.range);
    const isPrivate = summary?.clientClass === 'private';
    const [timeline, history, alerts] = await Promise.all([
      this.store.timeline(tenantId, context.range, address),
      this.store.history(tenantId, historyRange, [address]),
      this.alertList(tenantId, address, context.range.from),
    ]);
    const past = history.get(address);
    return {
      ...this.windowOf(context, built.since),
      address,
      summary,
      timeline: timeline.map((row) => ({
        hourStart: row.hourStart.toISOString(),
        requests: n(row.requests),
        status: {
          s2xx: n(row.s2xx),
          s3xx: n(row.s3xx),
          s4xx: n(row.s4xx),
          s404: n(row.s404),
          s5xx: n(row.s5xx),
        },
        blocked: n(row.blocked),
        peak5m: n(row.peak5m),
      })),
      history: {
        requests: past?.requests ?? 0,
        activeHours: past?.activeHours ?? 0,
        days: WEB_ADDRESS_HISTORY_DAYS,
      },
      reputation: isPrivate ? null : findingReputation(ipText(address), this.logger),
      ...alerts,
    };
  }

  /** `GET /v1/web-logs/report`: o status no tempo, as rotas, os erros 5xx por rota e os user agents. */
  async report(query: WebAddressesQuery, now = new Date()): Promise<WebReport> {
    const tenantId = this.prisma.scopeTenantId();
    const context = await this.context(tenantId, query.window, query.source ?? null, now);
    const bucketHours = WEB_REPORT_BUCKET_HOURS[query.window];
    const [since, timeline, routes, failing, agents] = await Promise.all([
      this.store.since(tenantId, context.range.sourceId),
      this.timeline(tenantId, context.range, bucketHours),
      this.store.dimension(tenantId, context.range, 'routes', 'requests', WEB_REPORT_ROUTES_LIMIT),
      this.store.dimension(tenantId, context.range, 'routes', 'serverErrors', WEB_REPORT_ROUTES_LIMIT),
      this.store.dimension(tenantId, context.range, 'agents', 'requests', WEB_REPORT_AGENTS_LIMIT),
    ]);
    return {
      ...this.windowOf(context, since),
      bucketHours,
      timeline,
      routes: routes.map(routeOf),
      serverErrorRoutes: failing.map(routeOf),
      agents: agents
        .filter((row) => /^[a-z0-9_-]{1,24}$/.test(row.key))
        .map((row) => ({
          family: row.key,
          requests: n(row.n),
          clientErrors: n(row.c),
          serverErrors: n(row.e),
          blocked: n(row.b),
        })),
    };
  }

  /**
   * O ALB no período, para o relatório executivo: os totais, os 10 principais endereços, os fora do padrão, o tráfego por
   * CDN ou proxy e as 10 rotas mais pedidas e mais barradas pelo WAF, de todos os balanceadores do cliente. `tenantId` é o
   * da sessão de quem pede o relatório.
   */
  async periodSummary(tenantId: string, period: { from: Date; to: Date }): Promise<WebAlbPeriodSummary> {
    const sources = await this.sources(tenantId);
    const days = (period.to.getTime() - period.from.getTime()) / DAY_MS;
    const window: WebAddressWindow = days <= 1 ? '24h' : days <= 7 ? '7d' : '30d';
    const range = { from: period.from, to: period.to, sourceId: null };
    const [built, routes, blockedRoutes] = await Promise.all([
      this.build({ tenantId, window, range, sources, now: period.to }),
      this.store.dimension(tenantId, range, 'routes', 'requests', EXECUTIVE_ALB_ROWS),
      this.store.dimension(tenantId, range, 'routes', 'blocked', EXECUTIVE_ALB_ROWS),
    ]);
    return {
      from: period.from.toISOString(),
      to: period.to.toISOString(),
      totals: built.totals,
      top: built.addresses.slice(0, 10),
      outliers: built.addresses
        .filter((item) => item.analysis.state === 'outlier')
        .sort((a, b) => b.analysis.score - a.analysis.score || b.requests - a.requests)
        .slice(0, 10),
      throughProxy: built.throughProxy,
      routes: routes.map(routeOf),
      blockedRoutes: blockedRoutes.map(routeOf),
    };
  }

  private windowOf(context: Context, since: Date | null) {
    return {
      window: context.window,
      windowHours: WEB_TRAFFIC_WINDOW_HOURS[context.window],
      generatedAt: context.range.to.toISOString(),
      source: context.range.sourceId,
      sources: context.sources,
      since: since?.toISOString() ?? null,
    };
  }

  private async context(
    tenantId: string,
    window: WebAddressWindow,
    sourceId: string | null,
    now: Date,
  ): Promise<Context> {
    const sources = await this.sources(tenantId);
    // O balanceador de outro cliente (ou que não existe) não é deste: a resposta é a mesma.
    if (sourceId !== null && !sources.some((source) => source.id === sourceId)) {
      throw new NotFoundException('Balanceador não encontrado.');
    }
    const { from, to } = windowRange(window, now);
    return { tenantId, window, range: { from, to, sourceId }, sources, now };
  }

  /** Os balanceadores com a leitura autorizada, de contas ativas. */
  private async sources(tenantId: string): Promise<WebAddressSource[]> {
    const rows = await this.prisma.forTenant(tenantId).awsSource.findMany({
      where: {
        kind: 'elb_logs',
        origin: 'discovered',
        authorizedAt: { not: null },
        revokedAt: null,
        state: { in: [...AWS_SOURCE_ACTIVE_STATES] },
        cloudAccount: { status: 'active' },
      },
      orderBy: [{ resourceId: 'asc' }, { id: 'asc' }],
      take: 100,
      select: { id: true, region: true, resourceId: true },
    });
    return rows.map((row) => ({
      id: row.id,
      name: balancerName(row.resourceId),
      region: row.region.slice(0, 32),
    }));
  }

  private historyRange(range: AddressWindow): AddressWindow {
    return {
      from: new Date(range.from.getTime() - WEB_ADDRESS_HISTORY_DAYS * DAY_MS),
      to: range.from,
      sourceId: range.sourceId,
    };
  }

  /** A lista analisada, os totais e o grupo da CDN e do proxy. */
  private async build(context: Context): Promise<Built> {
    const { tenantId, range, now } = context;
    const profileRange: AddressWindow = {
      from: new Date(now.getTime() - PROFILE_DAYS * DAY_MS),
      to: now,
      sourceId: range.sourceId,
    };
    const [top, overall, proxy, since, trustedRows, profile] = await Promise.all([
      this.store.top(tenantId, range, WEB_ADDRESS_LIST_LIMIT),
      this.overall(tenantId, range),
      this.store.one(tenantId, range, PROXY_ADDRESS),
      this.store.since(tenantId, range.sourceId),
      this.prisma.forTenant(tenantId).webTrustedSource.findMany({
        where: { expiresAt: { gt: now }, kind: { not: 'proxy' }, ...this.trustedScope(range.sourceId) },
        select: { cidr: true },
        take: 1_000,
      }),
      this.store.byHourOfDay(tenantId, profileRange, null),
    ]);
    const keys = top.addresses.map((row) => row.address);
    const [details, history, hours, alerts, proxyDetails] = await Promise.all([
      this.store.detailsOf(tenantId, range, keys),
      this.store.history(tenantId, this.historyRange(range), keys),
      this.store.byHourOfDay(tenantId, range, keys),
      this.alertCounts(tenantId, keys, range.from),
      proxy === null
        ? Promise.resolve(new Map<string, AddressDetails>())
        : this.store.detailsOf(tenantId, range, [PROXY_ADDRESS]),
    ]);
    const trusted = trustedRows.flatMap((row) => {
      const cidr = parseCidr(row.cidr);
      return cidr === null ? [] : [cidr];
    });
    const quietProfile = profile.get('');
    const quiet = quietProfile === undefined ? null : quietHours(quietProfile);
    const inputs = top.addresses.map((row) =>
      this.input(
        row,
        details.get(row.address),
        trusted,
        quiet,
        hours.get(row.address),
        history.get(row.address),
      ),
    );
    const set = addressSet(inputs, overall.requests);
    const addresses = inputs.flatMap((input, index) => {
      const row = top.addresses[index];
      return row === undefined ? [] : [this.entry(input, row, set, alerts.get(row.address))];
    });
    return {
      addresses,
      set,
      totals: {
        ...overall,
        addresses: top.total,
        outliers: addresses.filter((item) => item.analysis.state === 'outlier').length,
      },
      throughProxy: proxy === null ? null : countsOf(proxy, proxyDetails.get(PROXY_ADDRESS)),
      since,
      trusted,
      quiet,
    };
  }

  /** O endereço que não está entre os principais: analisado contra o mesmo conjunto. */
  private async single(context: Context, built: Built, address: string): Promise<WebAddress | null> {
    const { tenantId, range } = context;
    const row = await this.store.one(tenantId, range, address);
    if (row === null) return null;
    const [details, history, hours, alerts] = await Promise.all([
      this.store.detailsOf(tenantId, range, [address]),
      this.store.history(tenantId, this.historyRange(range), [address]),
      this.store.byHourOfDay(tenantId, range, [address]),
      this.alertCounts(tenantId, [address], range.from),
    ]);
    const input = this.input(
      row,
      details.get(address),
      built.trusted,
      built.quiet,
      hours.get(address),
      history.get(address),
    );
    return this.entry(input, row, built.set, alerts.get(address));
  }

  private trustedScope(sourceId: string | null): Prisma.WebTrustedSourceWhereInput {
    return sourceId === null ? {} : { OR: [{ sourceId: null }, { sourceId }] };
  }

  private input(
    row: StoredAddress,
    details: AddressDetails | undefined,
    trusted: readonly Cidr[],
    quiet: Set<number> | null,
    hours: number[] | undefined,
    history: { requests: number; activeHours: number } | undefined,
  ): WebAddressInput {
    const clientClass = classOf(row.clientClass);
    const ip = ipOfClientKey(row.address);
    const reputation = clientClass === 'private' ? null : findingReputation(ipText(row.address), this.logger);
    const offHoursRequests =
      quiet === null || quiet.size === 0 || hours === undefined
        ? null
        : hours.reduce((sum, value, hour) => (quiet.has(hour) ? sum + value : sum), 0);
    return {
      ...countsOf(row, details),
      address: row.address,
      clientClass,
      trusted: ip !== null && trusted.some((cidr) => cidrContains(cidr, ip)),
      reputation: reputation === null ? null : { lists: reputation.lists, network: reputation.network },
      history: history ?? null,
      offHoursRequests,
    };
  }

  private entry(
    input: WebAddressInput,
    row: StoredAddress,
    set: WebAddressSet,
    alerts: { count: number; latestId: string | null } | undefined,
  ): WebAddress {
    const { history: _history, offHoursRequests: _off, ...rest } = input;
    const kind = webAddressKind(row.address) ?? 'ipv4';
    return {
      ...rest,
      reputation:
        rest.reputation === null
          ? null
          : { lists: [...rest.reputation.lists], network: rest.reputation.network },
      kind,
      country: /^[A-Z]{2}$/.test(row.country) ? row.country : 'ZZ',
      analysis: analyzeAddress(input, set),
      alerts: alerts?.count ?? 0,
      latestAlertId: alerts?.latestId ?? null,
    };
  }

  /** Os totais da janela: requisições, barradas e status, de todos os endereços guardados (com a CDN e o proxy). */
  private async overall(
    tenantId: string,
    range: AddressWindow,
  ): Promise<Omit<WebAddresses['totals'], 'addresses' | 'outliers'>> {
    const fromHour = new Date(Math.floor(range.from.getTime() / HOUR_MS) * HOUR_MS);
    const source =
      range.sourceId === null ? Prisma.empty : Prisma.sql`AND "sourceId" = ${range.sourceId}::uuid`;
    const rows = await this.prisma.db().$queryRaw<
      {
        requests: bigint;
        blocked: bigint;
        s2xx: bigint;
        s3xx: bigint;
        s4xx: bigint;
        s404: bigint;
        s5xx: bigint;
      }[]
    >`
      SELECT sum("requests")::bigint AS "requests", sum("blocked")::bigint AS "blocked",
        sum("s2xx")::bigint AS "s2xx", sum("s3xx")::bigint AS "s3xx", sum("s4xx")::bigint AS "s4xx",
        sum("s404")::bigint AS "s404", sum("s5xx")::bigint AS "s5xx"
      FROM "WebAddressHour"
      WHERE "tenantId" = ${tenantId}::uuid ${source}
        AND "hourStart" >= ${fromHour}::timestamptz AND "hourStart" < ${range.to}::timestamptz`;
    const row = rows[0];
    return {
      requests: n(row?.requests),
      blocked: n(row?.blocked),
      status: {
        s2xx: n(row?.s2xx),
        s3xx: n(row?.s3xx),
        s4xx: n(row?.s4xx),
        s404: n(row?.s404),
        s5xx: n(row?.s5xx),
      },
    };
  }

  /**
   * Os alertas de cada endereço IPv4 desde `from` (de qualquer fonte) e o mais recente dos logs do balanceador (é dele que
   * sai o "Bloquear no WAF"). O /64 não tem busca por endereço.
   */
  private async alertCounts(
    tenantId: string,
    addresses: readonly string[],
    from: Date,
  ): Promise<Map<string, { count: number; latestId: string | null }>> {
    const out = new Map<string, { count: number; latestId: string | null }>();
    const ips = addresses.filter((address) => webAddressKind(address) === 'ipv4');
    if (ips.length === 0) return out;
    const rows = await this.prisma.db().$queryRaw<
      { sourceIp: string; count: bigint; latestId: string | null }[]
    >`
      SELECT "sourceIp", count(*)::bigint AS "count",
        (array_agg("id"::text ORDER BY "occurredAt" DESC, "id" DESC) FILTER (WHERE "logSource" = 'alb'))[1]
          AS "latestId"
      FROM "Finding"
      WHERE "tenantId" = ${tenantId}::uuid AND "sourceIp" = ANY(${ips}::text[])
        AND "occurredAt" >= ${from}::timestamptz
      GROUP BY "sourceIp"`;
    for (const row of rows) out.set(row.sourceIp, { count: n(row.count), latestId: row.latestId });
    return out;
  }

  /** Os alertas do endereço no período (até 20) e os casos deles (até 10). */
  private async alertList(
    tenantId: string,
    address: string,
    from: Date,
  ): Promise<Pick<WebAddressDetail, 'alerts' | 'alertsTotal' | 'cases'>> {
    if (webAddressKind(address) !== 'ipv4') return { alerts: [], alertsTotal: 0, cases: [] };
    const db = this.prisma.forTenant(tenantId);
    const where = { sourceIp: address, occurredAt: { gte: from } };
    const [rows, total] = await Promise.all([
      db.finding.findMany({
        where,
        orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
        take: 20,
        select: { id: true, title: true, severity: true, status: true, occurredAt: true, caseId: true },
      }),
      db.finding.count({ where }),
    ]);
    const caseIds = [...new Set(rows.flatMap((row) => (row.caseId === null ? [] : [row.caseId])))].slice(
      0,
      10,
    );
    const cases =
      caseIds.length === 0
        ? []
        : await db.alertCase.findMany({
            where: { id: { in: caseIds } },
            select: { id: true, title: true, sealedAt: true },
          });
    return {
      alerts: rows.map((row) => ({
        id: row.id,
        title: row.title.slice(0, 500),
        severity: row.severity,
        status: row.status,
        occurredAt: row.occurredAt.toISOString(),
        caseId: row.caseId,
      })),
      alertsTotal: total,
      cases: cases.map((row) => ({
        id: row.id,
        title: row.title.slice(0, 200),
        open: row.sealedAt === null,
      })),
    };
  }

  /** Requisições, 4xx, 5xx e barradas no tempo, de todo o tráfego do balanceador (as contagens por país). */
  private async timeline(
    tenantId: string,
    range: AddressWindow,
    bucketHours: number,
  ): Promise<WebReport['timeline']> {
    const step = bucketHours * HOUR_MS;
    const fromHour = new Date(Math.ceil(range.from.getTime() / HOUR_MS) * HOUR_MS);
    const toHour = new Date(Math.floor(range.to.getTime() / HOUR_MS) * HOUR_MS);
    const source =
      range.sourceId === null ? Prisma.empty : Prisma.sql`AND "sourceId" = ${range.sourceId}::uuid`;
    const interval = `${bucketHours} hours`;
    const rows = await this.prisma.db().$queryRaw<
      { at: Date; requests: bigint; clientErrors: bigint; serverErrors: bigint; blocked: bigint }[]
    >`
      SELECT date_bin(${interval}::interval, "at", TIMESTAMPTZ '2000-01-01 00:00:00+00') AS "at",
        sum("requests")::bigint AS "requests", sum("clientErrors")::bigint AS "clientErrors",
        sum("serverErrors")::bigint AS "serverErrors", sum("blocked")::bigint AS "blocked"
      FROM (
        SELECT "slotStart" AS "at", "requests", "clientErrors", "serverErrors", "blocked"
        FROM "WebTrafficSlot"
        WHERE "tenantId" = ${tenantId}::uuid ${source}
          AND "slotStart" >= ${range.from}::timestamptz AND "slotStart" < ${range.to}::timestamptz
        UNION ALL
        SELECT "hourStart", "requests", "clientErrors", "serverErrors", "blocked"
        FROM "WebTrafficHour"
        WHERE "tenantId" = ${tenantId}::uuid ${source}
          AND "hourStart" >= ${fromHour}::timestamptz AND "hourStart" < ${toHour}::timestamptz
      ) AS traffic
      GROUP BY 1
      ORDER BY 1`;
    const byAt = new Map(rows.map((row) => [row.at.getTime(), row]));
    const out: WebReport['timeline'] = [];
    for (let at = Math.floor(range.from.getTime() / step) * step; at < range.to.getTime(); at += step) {
      const row = byAt.get(at);
      out.push({
        at: new Date(at).toISOString(),
        requests: n(row?.requests),
        clientErrors: n(row?.clientErrors),
        serverErrors: n(row?.serverErrors),
        blocked: n(row?.blocked),
      });
    }
    return out;
  }
}

const CLASSES: ReadonlySet<string> = new Set(['direct', 'private', 'unverified']);
const classOf = (value: string): WebAddressClass =>
  CLASSES.has(value) ? (value as WebAddressClass) : 'unverified';

/** As contagens como o contrato as lê. */
export function countsOf(row: StoredAddress, details: AddressDetails | undefined): WebAddressCounts {
  return {
    requests: n(row.requests),
    status: { s2xx: n(row.s2xx), s3xx: n(row.s3xx), s4xx: n(row.s4xx), s404: n(row.s404), s5xx: n(row.s5xx) },
    blocked: n(row.blocked),
    ambiguous: n(row.ambiguous),
    loginFailures: n(row.loginFailures),
    probes: n(row.probes),
    tools: n(row.tools),
    noAgent: n(row.noAgent),
    routesDistinct: estimateDistinct(ROUTE_SKETCH_BITS, n(row.routeOnes)),
    agentsDistinct: estimateDistinct(AGENT_SKETCH_BITS, n(row.agentOnes)),
    peak5m: n(row.peak5m),
    activeHours: n(row.activeHours),
    firstSeenAt: row.firstSeenAt.toISOString(),
    lastSeenAt: row.lastSeenAt.toISOString(),
    methods: (details?.methods ?? []).slice(0, 10).map((item) => ({ method: item.m, count: item.n })),
    routes: (details?.routes ?? []).map((item) => ({ path: item.p, count: item.n })),
    agents: (details?.agents ?? []).map((item) => ({ family: item.f, count: item.n })),
    toolNames: details?.toolNames ?? [],
  };
}
