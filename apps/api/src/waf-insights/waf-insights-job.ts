import { createHash, randomUUID } from 'node:crypto';
import { AWS_SOURCE_ACTIVE_STATES, AWS_WAF_LOG_GROUP_PREFIX, isAwsRegion } from '@verax/shared';
import { type ActiveException, matchingException } from '../alerts/exception-match.js';
import { FindingStore, storeOptions, SyncLease } from '../alerts/finding-store.js';
import type { ScopedExceptionSource } from '../alerts/scoped-exception-match.js';
import type { DiscoveryClientFactory } from '../aws/discovery/clients.js';
import { lockAwsOnboarding } from '../aws/discovery/discovery-runs.js';
import {
  addVolume,
  AWS_FINDINGS_ERROR_AFTER,
  decodeCursorState,
  encodeCursorState,
  type SourceOutcome,
  sourceChange,
  volumeLast24h,
} from '../aws/findings/finding-health.js';
import type { Sleep } from '../aws/findings/throttle.js';
import { entersRole } from '../aws/onboarding/account-access.js';
import type { AwsReaderCredentials } from '../aws/web-identity.js';
import {
  type Backoff,
  backoffDelay,
  CollectorCursors,
  type CursorKey,
} from '../collectors/collector-cursor.js';
import { AuditService } from '../common/audit/audit.service.js';
import { errorKind } from '../common/logger/error-kind.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';
import { loadTenantDetections } from '../detection-rules/compile.js';
import type { IocWatch } from '../detection-rules/ioc-findings.js';
import type { Prisma } from '../generated/prisma/client.js';
import type { AlertNotices } from '../notifications/finding-notices.js';
import { COLLECTING_TENANT } from '../tenants/tenant-status.js';
import { addAnalyzed, purgeAnalyzed, scannedToday } from './analyzed-usage.js';
import { detectWafWindow, type Ja4Ioc, type WafHit } from './detections.js';
import { toWafFindingDraft, type WafSource } from './draft.js';
import {
  type InsightsResult,
  type InsightsStatistics,
  InsightsQueryError,
  insightsClient,
  type LogsSender,
  NO_STATISTICS,
  runInsightsQuery,
} from './insights-client.js';
import { Ja4Baseline } from './ja4-baseline.js';
import {
  JA4_QUERY_ROWS,
  ja4Query,
  type QueryWindow,
  queryRange,
  ROUTES_QUERY_ROWS,
  routesQuery,
  WAF_SETTLE_MS,
  WAF_WINDOW_MS,
} from './queries.js';
import { type Ja4Row, parseJa4Row, parseRouteRow, type RouteRow } from './rows.js';

/** Nome da concessão em `SyncState`: um worker por vez na tarefa. */
export const WAF_INSIGHTS_SYNC = 'waf-insights';
/** A tarefa roda a cada 2 min; cada fonte anda até 3 janelas de 5 min por execução (alcança quem ficou para trás). */
export const WAF_INSIGHTS_TICK_MS = 2 * 60 * 1000;
export const WAF_INSIGHTS_MAX_WINDOWS = 3;
/** Passado este tempo de execução, nenhuma janela nova começa. */
export const WAF_INSIGHTS_RUN_BUDGET_MS = 4 * 60 * 1000;
/** O orçamento do agendador (a janela em curso termina: as consultas têm o tempo delas). */
export const WAF_INSIGHTS_BUDGET_MS = 10 * 60 * 1000;
export const WAF_INSIGHTS_LEASE_MS = 6 * 60 * 1000;
/** Atrás mais que isso (o worker parado, a fonte com erro), as janelas do meio são puladas, contadas e ditas na trilha. */
export const WAF_INSIGHTS_MAX_LAG_MS = 6 * 60 * 60 * 1000;
/** A primeira janela de uma fonte é no máximo de 1 h antes (nada de histórico). */
export const WAF_INSIGHTS_FIRST_LOOKBACK_MS = 60 * 60 * 1000;
/**
 * O teto de volume varrido por fonte e dia (calendário de Brasília): 400 GB, uns US$ 2 por dia na conta do cliente. Cabe o
 * pico visto no cliente piloto (168 GB de log num dia, uns 336 GB varridos com as duas consultas): o dia do ataque é o que
 * mais importa ver. Passado dele, as janelas do resto do dia são puladas (contadas em `skipped`), e a fonte fica com o
 * código `waf_scan_budget`.
 */
export const WAF_INSIGHTS_DAILY_SCAN_BYTES = 400 * 1000 ** 3;
/** Recuo depois de uma falha passageira e depois de uma recusa (cada tentativa recusada é uma linha no CloudTrail). */
export const WAF_INSIGHTS_BACKOFF: Readonly<Backoff> = { baseMs: 5 * 60 * 1000, maxMs: 60 * 60 * 1000 };
export const WAF_INSIGHTS_REFUSAL_BACKOFF: Readonly<Backoff> = {
  baseMs: 15 * 60 * 1000,
  maxMs: 6 * 60 * 60 * 1000,
};
/** Fontes por execução (as mais atrasadas primeiro). */
export const WAF_INSIGHTS_SOURCES_PER_RUN = 20;

const AUDIT_ACTION = 'cloud_account.aws_source_collection';
const SCAN_BUDGET_CODE = 'waf_scan_budget';
/**
 * As transações que gravam o que a AWS já cobrou (a janela consultada, o volume de uma consulta que falhou), com a folga
 * das outras tarefas do worker em vez da do Prisma (2 s para pegar a conexão, 5 s para terminar): a janela que não
 * grava é consultada de novo, e o cliente paga a varredura duas vezes.
 */
const PAID_TRANSACTION = { maxWait: 10_000, timeout: 30_000 } as const;

export type WafInsightsCredentials = Pick<AwsReaderCredentials, 'credentialsFor'>;

/** Contagens de uma execução (para o log do agendador): nada de cliente, nada da AWS. */
export interface WafInsightsReport {
  status: 'done' | 'locked' | 'lease_lost';
  sources: number;
  waiting: number;
  notDue: number;
  deferred: number;
  windows: number;
  /** Janelas puladas: o atraso grande demais ou o teto do dia. */
  skipped: number;
  queries: number;
  bytesScanned: number;
  records: number;
  findings: number;
  excepted: number;
  /** Detecções da regra de IOC em observação (só contadas). */
  observed: number;
  /** Detecções além do teto por regra. */
  dropped: number;
  failed: number;
  transitions: number;
  failures?: Record<string, number>;
}

export interface WafInsightsOptions {
  audit?: AuditService;
  name?: string;
  owner?: string;
  leaseMs?: number;
  now?: () => Date;
  elapsed?: () => number;
  sleep?: Sleep;
  notices?: AlertNotices;
  scopedExceptions?: ScopedExceptionSource;
  iocs?: IocWatch;
  runBudgetMs?: number;
  maxWindows?: number;
  dailyScanBytes?: number;
  pollMs?: number;
  queryTimeoutMs?: number;
  /** Só os testes, que dividem o banco: restringe às fontes destes clientes. */
  tenantIds?: readonly string[];
}

const ACCOUNT_SELECT = {
  id: true,
  tenantId: true,
  accountId: true,
  connection: true,
  connectionError: true,
  ingestFrom: true,
} as const satisfies Prisma.CloudAccountSelect;
type AccountRow = Prisma.CloudAccountGetPayload<{ select: typeof ACCOUNT_SELECT }>;

const SOURCE_SELECT = {
  id: true,
  tenantId: true,
  cloudAccountId: true,
  kind: true,
  region: true,
  resourceId: true,
  state: true,
  stateCode: true,
  permission: true,
  permissionDetail: true,
  missingSince: true,
  authorizedAt: true,
  lastSyncAt: true,
  lastEventAt: true,
} as const satisfies Prisma.AwsSourceSelect;
type SourceRow = Prisma.AwsSourceGetPayload<{ select: typeof SOURCE_SELECT }>;

/** A fonte não pode mais ser lida (revogada, sumida, a conta desativada): nada desta janela é gravado. */
class SourceNotCollected extends Error {
  constructor() {
    super('log do WAF: a fonte saiu da coleta');
    this.name = 'SourceNotCollected';
  }
}

class WafLeaseLost extends Error {
  constructor() {
    super('log do WAF: concessão perdida');
    this.name = 'WafLeaseLost';
  }
}

/** O fluxo do cursor de um grupo: um por grupo, pelo resumo do nome (o nome pode ter 512 caracteres). */
export function wafInsightsStream(logGroup: string): string {
  return `waf_insights_${createHash('sha256').update(logGroup).digest('hex').slice(0, 10)}`;
}

const align = (ms: number): number => Math.floor(ms / WAF_WINDOW_MS) * WAF_WINDOW_MS;

interface RunContext {
  signal: AbortSignal;
  report: WafInsightsReport;
  exceptions: ReadonlyMap<string, ActiveException[]>;
  iocs: Map<string, Promise<Ja4Ioc[]>>;
  exhausted: () => boolean;
}

/**
 * Tarefa `waf-insights` do worker (`docs/ARQUITETURA.md`, "Log do WAF de passagem"): o log do WAF no CloudWatch Logs
 * (`aws-waf-logs-*`), lido por consultas agregadas do CloudWatch Logs Insights na conta do cliente.
 *
 * A cada execução (2 min), sob a concessão no banco:
 * 1. **Quem entra:** os grupos `aws-waf-logs-*` autorizados (`cloudwatch_log_group`, a autorização valendo e dentro da
 *    coleta), de conta ativa que entra no papel, de cliente coletado. O Wazuh nunca os lê (`aws/wazuh-sources.ts`).
 * 2. **A janela:** de 5 min, consultada 10 min depois do fim dela (o atraso da entrega do WAF ao CloudWatch Logs), a partir
 *    do cursor da fonte (`CollectorCursor`, um fluxo por grupo); a primeira, no máximo 1 h antes; até 3 por execução.
 *    Atrasada mais de 6 h, a fonte pula para a janela de agora, e as do meio são contadas como puladas.
 * 3. **As consultas:** duas por janela (`queries.ts`), ao mesmo tempo, com a trava que só deixa passar as chamadas das
 *    consultas (`insights-client.ts`). Nenhuma devolve linha de log.
 * 4. **As detecções** (`detections.ts`), com a linha de base das impressões JA4 do cliente antes da janela; os achados pelo
 *    `FindingStore` (exceção, caso, aviso, IOC de endereço, severidade ajustada), com a autorização conferida na transação
 *    de cada um. Só então a linha de base aprende as impressões da janela.
 * 5. **O volume analisado** (`AnalyzedUsageDay`) e o cursor andam juntos, numa transação: a janela que conta é a que ficou
 *    lida, uma vez só. O volume do plano não muda.
 * 6. **A saúde da fonte** (`finding-health.ts`, a mesma das fontes lidas por API): `collecting` com a última leitura;
 *    `permission_error` com a ação negada (`logs:StartQuery`, o papel sem a permissão); `source_missing` sem o grupo; o
 *    resto, `ingestion_error` na terceira falha seguida (`throttled`, `query_rejected`, `query_timeout` ou o nome do erro).
 *
 * O teto do dia (400 GB varridos por fonte) limita o custo na conta do cliente. O relatório só tem contagens e códigos.
 */
export class WafInsights {
  private readonly audit: AuditService;
  private readonly lease: SyncLease;
  private readonly cursors: CollectorCursors;
  private readonly store: FindingStore;
  private readonly baseline: Ja4Baseline;
  private readonly name: string;
  private readonly now: () => Date;
  private readonly elapsed: () => number;
  private readonly sleep: Sleep | undefined;
  private readonly runBudgetMs: number;
  private readonly maxWindows: number;
  private readonly dailyScanBytes: number;
  private readonly pollMs: number | undefined;
  private readonly queryTimeoutMs: number | undefined;
  private readonly tenantIds: readonly string[] | undefined;
  private readonly countedIocs = new Set<string>();
  private readonly renewEveryMs: number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly credentials: WafInsightsCredentials,
    private readonly clients: DiscoveryClientFactory,
    {
      audit = new AuditService(),
      name = WAF_INSIGHTS_SYNC,
      owner = `worker-${randomUUID()}`,
      leaseMs = WAF_INSIGHTS_LEASE_MS,
      now = () => new Date(),
      elapsed = () => performance.now(),
      sleep,
      notices,
      scopedExceptions,
      iocs,
      runBudgetMs = WAF_INSIGHTS_RUN_BUDGET_MS,
      maxWindows = WAF_INSIGHTS_MAX_WINDOWS,
      dailyScanBytes = WAF_INSIGHTS_DAILY_SCAN_BYTES,
      pollMs,
      queryTimeoutMs,
      tenantIds,
    }: WafInsightsOptions = {},
  ) {
    this.audit = audit;
    this.name = name;
    this.lease = new SyncLease(prisma, name, owner, leaseMs);
    this.renewEveryMs = Math.max(250, Math.floor(leaseMs / 3));
    this.cursors = new CollectorCursors(prisma);
    this.store = new FindingStore(prisma, notices, storeOptions({ scopedExceptions, iocs }));
    this.baseline = new Ja4Baseline(prisma);
    this.now = now;
    this.elapsed = elapsed;
    this.sleep = sleep;
    this.runBudgetMs = runBudgetMs;
    this.maxWindows = maxWindows;
    this.dailyScanBytes = dailyScanBytes;
    this.pollMs = pollMs;
    this.queryTimeoutMs = queryTimeoutMs;
    this.tenantIds = tenantIds;
  }

  async runOnce(signal: AbortSignal = new AbortController().signal): Promise<WafInsightsReport> {
    const report: WafInsightsReport = {
      status: 'done',
      sources: 0,
      waiting: 0,
      notDue: 0,
      deferred: 0,
      windows: 0,
      skipped: 0,
      queries: 0,
      bytesScanned: 0,
      records: 0,
      findings: 0,
      excepted: 0,
      observed: 0,
      dropped: 0,
      failed: 0,
      transitions: 0,
    };
    const startedAt = this.now();
    if (!(await this.lease.acquire(startedAt))) return { ...report, status: 'locked' };
    const ownership = new AbortController();
    const active = AbortSignal.any([signal, ownership.signal]);
    const keeper = setInterval(() => void this.keepLease(ownership), this.renewEveryMs);
    const startedClock = this.elapsed();
    try {
      const rows = await this.prisma.awsSource.findMany({
        where: {
          kind: 'cloudwatch_log_group',
          resourceId: { startsWith: AWS_WAF_LOG_GROUP_PREFIX },
          authorizedAt: { not: null },
          revokedAt: null,
          state: { in: [...AWS_SOURCE_ACTIVE_STATES] },
          cloudAccount: {
            provider: 'aws',
            status: 'active',
            ingestFrom: { not: null },
            connection: { in: ['connected', 'error'] },
            ...COLLECTING_TENANT,
          },
          ...(this.tenantIds !== undefined && { tenantId: { in: [...this.tenantIds] } }),
        },
        select: { ...SOURCE_SELECT, cloudAccount: { select: ACCOUNT_SELECT } },
        orderBy: [{ lastSyncAt: { sort: 'asc', nulls: 'first' } }, { id: 'asc' }],
        take: WAF_INSIGHTS_SOURCES_PER_RUN,
      });
      const sources = rows.filter((row) => isAwsRegion(row.region));
      report.sources = sources.length;
      const context: RunContext = {
        signal: active,
        report,
        exceptions: sources.length === 0 ? new Map() : await this.store.activeExceptions(startedAt),
        iocs: new Map(),
        exhausted: () => this.elapsed() - startedClock >= this.runBudgetMs,
      };
      let firstError: string | null = null;
      for (const { cloudAccount, ...source } of sources) {
        active.throwIfAborted();
        if (context.exhausted()) {
          report.deferred += 1;
          continue;
        }
        try {
          await this.collectSource(cloudAccount, source, context);
        } catch (error) {
          if (active.aborted) throw error;
          // Um erro que não é da AWS (banco, gravação) numa fonte não para as outras.
          report.failed += 1;
          firstError ??= errorKind(error);
        }
      }
      active.throwIfAborted();
      await this.prisma.syncState.update({
        where: { name: this.name },
        data: {
          lastRunAt: startedAt,
          ...(firstError === null && { lastSuccessAt: this.now() }),
          lastError: firstError,
        },
      });
      return report;
    } catch (error) {
      if (ownership.signal.aborted && !signal.aborted) return { ...report, status: 'lease_lost' };
      await this.prisma.syncState.update({
        where: { name: this.name },
        data: { lastRunAt: startedAt, lastError: errorKind(error) },
      });
      throw error;
    } finally {
      clearInterval(keeper);
      await this.lease.release();
    }
  }

  private async keepLease(ownership: AbortController): Promise<void> {
    if (ownership.signal.aborted) return;
    try {
      if (!(await this.lease.renew())) ownership.abort(new WafLeaseLost());
    } catch {
      // O banco fora agora: a próxima renovação decide.
    }
  }

  private iocsOf(tenantId: string, context: RunContext): Promise<Ja4Ioc[]> {
    const known = context.iocs.get(tenantId);
    if (known !== undefined) return known;
    const loaded = loadTenantDetections(this.prisma, tenantId, this.now())
      .then((detections) =>
        detections.iocs
          .filter((rule) => rule.albTraffic && rule.ja4s.size > 0)
          .map((rule) => ({
            id: rule.id,
            name: rule.name,
            level: rule.level,
            technique: rule.technique,
            alerting: rule.alerting,
            ja4s: rule.ja4s,
          })),
      )
      // Sem as listas (a leitura falhou), a janela segue sem a regra de IOC.
      .catch(() => []);
    context.iocs.set(tenantId, loaded);
    return loaded;
  }

  /** As janelas de uma fonte, até o teto da execução. */
  private async collectSource(account: AccountRow, source: SourceRow, context: RunContext): Promise<void> {
    const { report, signal } = context;
    if (!entersRole(account)) {
      report.waiting += 1;
      return;
    }
    const logGroup = source.resourceId;
    const key: CursorKey = {
      cloudAccountId: account.id,
      stream: wafInsightsStream(logGroup),
      region: source.region,
    };
    const now = this.now();
    const cursor = await this.cursors.read(key, now);
    if (cursor.nextRunAt > now) {
      report.notDue += 1;
      return;
    }
    const ready = align(now.getTime() - WAF_SETTLE_MS);
    const authorizedMs = source.authorizedAt?.getTime() ?? now.getTime();
    const fromMs =
      cursor.cursorAt?.getTime() ??
      align(Math.max(authorizedMs, now.getTime() - WAF_INSIGHTS_FIRST_LOOKBACK_MS));
    const hours = decodeCursorState(cursor.continuation).hours;
    const target: WafSource = {
      tenantId: account.tenantId,
      accountId: account.accountId,
      region: source.region,
      logGroup,
    };
    const raw = this.clients(
      this.credentials.credentialsFor(account.accountId, source.region),
      source.region,
    ).logs(source.region);
    try {
      await this.collectWindows(
        account,
        source,
        context,
        { key, cursor: { fromMs, hours }, ready, target, now },
        insightsClient(raw, signal),
      );
    } finally {
      raw.destroy?.();
    }
  }

  private async collectWindows(
    account: AccountRow,
    source: SourceRow,
    context: RunContext,
    start: {
      key: CursorKey;
      cursor: { fromMs: number; hours: ReturnType<typeof decodeCursorState>['hours'] };
      ready: number;
      target: WafSource;
      now: Date;
    },
    client: LogsSender,
  ): Promise<void> {
    const { report, signal } = context;
    const { key, ready, target, now } = start;
    const logGroup = target.logGroup;
    let { fromMs, hours } = start.cursor;
    let analyzed = 0;
    let newest: Date | null = null;
    let budgetHit = false;
    let firstWindow = true;

    // Atrasada demais: pula para a janela de agora, e as do meio ficam contadas.
    if (ready - fromMs > WAF_INSIGHTS_MAX_LAG_MS) {
      const jumpTo = ready - WAF_WINDOW_MS;
      const skipped = Math.floor((jumpTo - fromMs) / WAF_WINDOW_MS);
      await this.advance(
        account,
        source,
        key,
        { fromMs, toMs: jumpTo },
        { skipped, statistics: NO_STATISTICS, queries: 0, hours, windows: 0 },
        now,
      );
      report.skipped += skipped;
      fromMs = jumpTo;
    }

    for (let index = 0; index < this.maxWindows; index += 1) {
      const window: QueryWindow = { fromMs, toMs: fromMs + WAF_WINDOW_MS };
      if (window.toMs > ready) break;
      if (!firstWindow && context.exhausted()) break;
      firstWindow = false;
      signal.throwIfAborted();
      const at = this.now();
      // O teto do dia: a janela é pulada (contada) e o cursor anda, sem consulta.
      if (
        (await scannedToday(this.prisma, { tenantId: account.tenantId, sourceId: source.id }, at)) >=
        this.dailyScanBytes
      ) {
        budgetHit = true;
        await this.advance(
          account,
          source,
          key,
          window,
          { skipped: 1, statistics: NO_STATISTICS, queries: 0, hours, windows: 0 },
          at,
        );
        report.skipped += 1;
        fromMs = window.toMs;
        continue;
      }
      let results: [InsightsResult, InsightsResult];
      try {
        results = await this.queryWindow(client, logGroup, window, signal);
      } catch (error) {
        if (!(error instanceof InsightsQueryError) || signal.aborted) throw error;
        await this.failSource(account, source, key, error, at, context);
        return;
      }
      report.queries += 2;
      const statistics: InsightsStatistics = {
        bytesScanned: results[0].statistics.bytesScanned + results[1].statistics.bytesScanned,
        recordsScanned: Math.max(results[0].statistics.recordsScanned, results[1].statistics.recordsScanned),
      };
      report.bytesScanned += statistics.bytesScanned;
      report.records += statistics.recordsScanned;
      const ja4Rows = results[0].rows.flatMap((row) => parseJa4Row(row) ?? []);
      const routeRows = results[1].rows.flatMap((row) => parseRouteRow(row) ?? []);
      const latest = Math.max(0, ...ja4Rows.map((row) => row.lastMs), ...routeRows.map((row) => row.lastMs));
      if (latest > 0 && (newest === null || latest > newest.getTime())) newest = new Date(latest);
      await this.detect(
        account,
        source,
        target,
        window,
        { ja4Rows, routeRows, results, statistics },
        at,
        context,
      );
      hours = addVolume(hours, at, statistics.recordsScanned, statistics.bytesScanned);
      const advanced = await this.advance(
        account,
        source,
        key,
        window,
        { skipped: 0, statistics, queries: 2, hours, windows: 1 },
        at,
      );
      if (!advanced) return;
      report.windows += 1;
      analyzed += 1;
      fromMs = window.toMs;
    }
    if (analyzed === 0 && !budgetHit) return;
    const at = this.now();
    const outcome: SourceOutcome = {
      type: 'synced',
      newestEventAt: newest,
      ingested: analyzed > 0,
      volume: volumeLast24h(hours, at),
    };
    await this.record(account, source, outcome, at, context, budgetHit ? SCAN_BUDGET_CODE : null);
  }

  /** As duas consultas da janela, ao mesmo tempo. */
  private async queryWindow(
    client: LogsSender,
    logGroup: string,
    window: QueryWindow,
    signal: AbortSignal,
  ): Promise<[InsightsResult, InsightsResult]> {
    const range = queryRange(window);
    const options = {
      signal,
      ...(this.sleep !== undefined && { sleep: this.sleep }),
      ...(this.pollMs !== undefined && { pollMs: this.pollMs }),
      ...(this.queryTimeoutMs !== undefined && { timeoutMs: this.queryTimeoutMs }),
      elapsed: this.elapsed,
    };
    const settled = await Promise.allSettled([
      runInsightsQuery(client, { logGroup, ...range, queryString: ja4Query(window) }, options),
      runInsightsQuery(client, { logGroup, ...range, queryString: routesQuery(window) }, options),
    ]);
    const [ja4s, routes] = settled;
    if (ja4s.status === 'fulfilled' && routes.status === 'fulfilled') return [ja4s.value, routes.value];
    // O que a consulta que deu certo varreu também custou: vai junto no erro, para o medidor.
    const failure = settled.find((result) => result.status === 'rejected');
    const reason: unknown = failure?.status === 'rejected' ? failure.reason : undefined;
    if (!(reason instanceof InsightsQueryError)) throw reason;
    const done = settled.flatMap((result) =>
      result.status === 'fulfilled' ? [result.value.statistics] : [],
    );
    const other = settled.flatMap((result) =>
      result.status === 'rejected' && result.reason instanceof InsightsQueryError && result.reason !== reason
        ? [result.reason.statistics]
        : [],
    );
    const bytes = [reason.statistics, ...done, ...other].reduce((sum, stats) => sum + stats.bytesScanned, 0);
    throw new InsightsQueryError(reason.failure, reason.detail, {
      bytesScanned: bytes,
      recordsScanned: reason.statistics.recordsScanned,
    });
  }

  /** As detecções da janela e a gravação dos achados; depois, a linha de base aprende as impressões da janela. */
  private async detect(
    account: AccountRow,
    source: SourceRow,
    target: WafSource,
    window: QueryWindow,
    data: {
      ja4Rows: Ja4Row[];
      routeRows: RouteRow[];
      results: [InsightsResult, InsightsResult];
      statistics: InsightsStatistics;
    },
    now: Date,
    context: RunContext,
  ): Promise<void> {
    const { report } = context;
    const ja4s = [
      ...new Set([
        ...data.ja4Rows.map((row) => row.ja4),
        ...data.routeRows.flatMap((row) => (row.ja4 === null ? [] : [row.ja4])),
      ]),
    ];
    const view = await this.baseline.view(account.tenantId, ja4s, now);
    const output = detectWafWindow({
      window,
      ja4Rows: data.ja4Rows,
      ja4Truncated: data.results[0].rows.length >= JA4_QUERY_ROWS,
      routeRows: data.routeRows,
      routesTruncated: data.results[1].rows.length >= ROUTES_QUERY_ROWS,
      knowledge: view,
      iocs: await this.iocsOf(account.tenantId, context),
      nowMs: now.getTime(),
    });
    report.dropped += output.dropped;
    const authorize = async (tx: Prisma.TransactionClient): Promise<void> => {
      await lockAwsOnboarding(tx, account.id);
      const still = await scopeToTenant(tx, account.tenantId).awsSource.count({
        where: {
          id: source.id,
          authorizedAt: { not: null },
          revokedAt: null,
          state: { in: [...AWS_SOURCE_ACTIVE_STATES] },
          cloudAccount: { status: 'active' },
        },
      });
      if (still === 0) throw new SourceNotCollected();
    };
    for (const hit of output.hits) {
      context.signal.throwIfAborted();
      const draft = toWafFindingDraft(target, hit, {
        window,
        scannedBytes: data.statistics.bytesScanned,
        learning: view.learning,
      });
      if (hit.ioc !== undefined && !hit.ioc.alerting) {
        await this.countIoc(
          account.tenantId,
          hit,
          draft.recurrence?.sourceEventId ?? draft.sourceEventId,
          now,
        );
        report.observed += 1;
        continue;
      }
      const exception = matchingException(draft, context.exceptions.get(account.tenantId) ?? [], now);
      const outcome = await this.store.persist(draft, exception, now, authorize);
      if (outcome !== 'duplicate') report.findings += 1;
      if (outcome === 'excepted') report.excepted += 1;
      if (hit.ioc !== undefined) {
        await this.countIoc(
          account.tenantId,
          hit,
          draft.recurrence?.sourceEventId ?? draft.sourceEventId,
          now,
        );
      }
    }
    await view.learn(
      data.ja4Rows.map((row) => row.ja4),
      now,
    );
  }

  /**
   * Soma a detecção na regra do cliente (a contagem que a equipe olha antes de deixar alertar), uma vez por achado e hora:
   * a mesma impressão na janela seguinte não conta de novo (aproximado: um reinício do worker pode contar de novo).
   */
  private async countIoc(tenantId: string, hit: WafHit, key: string, now: Date): Promise<void> {
    if (hit.ioc === undefined || this.countedIocs.has(key)) return;
    if (this.countedIocs.size >= 5_000) this.countedIocs.clear();
    this.countedIocs.add(key);
    const db = this.prisma.forTenant(tenantId);
    await db.detectionRule.updateMany({ where: { id: hit.ioc.id }, data: { matchCount: { increment: 1 } } });
    await db.detectionRule.updateMany({
      where: { id: hit.ioc.id, OR: [{ lastMatchAt: null }, { lastMatchAt: { lt: now } }] },
      data: { lastMatchAt: now },
    });
  }

  /**
   * O cursor anda e o volume analisado soma, na mesma transação e só se o cursor ainda estiver antes do fim da janela
   * (outra réplica, ou esta mesma numa execução anterior, não conta de novo). Sob o lock da conta, só com a fonte ainda
   * na coleta. Devolve se andou.
   */
  private async advance(
    account: AccountRow,
    source: SourceRow,
    key: CursorKey,
    window: QueryWindow,
    tally: {
      skipped: number;
      statistics: InsightsStatistics;
      queries: number;
      windows: number;
      hours: ReturnType<typeof decodeCursorState>['hours'];
    },
    now: Date,
  ): Promise<boolean> {
    const cursorAt = new Date(window.toMs);
    const nextRunAt = new Date(now.getTime() + WAF_WINDOW_MS / 5);
    const continuation = encodeCursorState({ resume: null, hours: tally.hours }).text;
    return this.prisma.$transaction(async (tx) => {
      await lockAwsOnboarding(tx, account.id);
      const still = await scopeToTenant(tx, account.tenantId).awsSource.count({
        where: { id: source.id, authorizedAt: { not: null }, revokedAt: null },
      });
      if (still === 0) return false;
      const { count } = await tx.collectorCursor.updateMany({
        where: {
          cloudAccountId: key.cloudAccountId,
          stream: key.stream,
          region: key.region ?? '',
          OR: [{ cursorAt: null }, { cursorAt: { lt: cursorAt } }],
        },
        data: {
          cursorAt,
          continuation,
          nextRunAt,
          lastSuccessAt: now,
          lastErrorKind: null,
          failures: 0,
        },
      });
      if (count === 0) return false;
      await addAnalyzed(tx, {
        tenantId: account.tenantId,
        sourceId: source.id,
        at: now,
        bytesScanned: tally.statistics.bytesScanned,
        records: tally.statistics.recordsScanned,
        queries: tally.queries,
        windows: tally.windows,
        skipped: tally.skipped,
      });
      await purgeAnalyzed(tx, account.tenantId, now);
      return true;
    }, PAID_TRANSACTION);
  }

  /** A falha de uma consulta: o recuo no cursor, o volume que ela já varreu e o estado da fonte. */
  private async failSource(
    account: AccountRow,
    source: SourceRow,
    key: CursorKey,
    error: InsightsQueryError,
    now: Date,
    context: RunContext,
  ): Promise<void> {
    const { report } = context;
    const code =
      error.failure === 'denied'
        ? error.detail
        : error.failure === 'rejected'
          ? 'query_rejected'
          : error.failure === 'timeout'
            ? 'query_timeout'
            : error.failure === 'throttled'
              ? 'throttled'
              : error.detail;
    report.failed += 1;
    report.failures = { ...report.failures, [code]: (report.failures?.[code] ?? 0) + 1 };
    report.bytesScanned += error.statistics.bytesScanned;
    const refused = error.failure === 'denied' || error.failure === 'missing';
    const cursor = await this.cursors.fail(key, error, now, {
      backoff: refused ? WAF_INSIGHTS_REFUSAL_BACKOFF : WAF_INSIGHTS_BACKOFF,
    });
    // O que a AWS já varreu foi cobrado: entra no volume analisado, sem a janela (que será consultada de novo).
    if (error.statistics.bytesScanned > 0) {
      await this.prisma.$transaction(
        (tx) =>
          addAnalyzed(tx, {
            tenantId: account.tenantId,
            sourceId: source.id,
            at: now,
            bytesScanned: error.statistics.bytesScanned,
            records: 0,
            queries: 2,
            windows: 0,
            skipped: 0,
          }),
        PAID_TRANSACTION,
      );
    }
    const outcome: SourceOutcome =
      error.failure === 'denied'
        ? { type: 'permission', detail: error.detail }
        : error.failure === 'missing'
          ? { type: 'missing', code: 'not_found' }
          : { type: 'failed', code, failures: cursor.failures };
    await this.record(account, source, outcome, now, context, null);
  }

  /** Grava o estado e a saúde da fonte, sob o lock da conta, só se a autorização ainda valer. */
  private async record(
    account: AccountRow,
    source: SourceRow,
    outcome: SourceOutcome,
    now: Date,
    context: RunContext,
    stateCode: string | null,
  ): Promise<void> {
    const changed = await this.prisma.$transaction(async (tx) => {
      await lockAwsOnboarding(tx, account.id);
      const db = scopeToTenant(tx, account.tenantId);
      const current = await db.awsSource.findFirst({
        where: {
          id: source.id,
          cloudAccountId: account.id,
          authorizedAt: { not: null },
          revokedAt: null,
          state: { in: [...AWS_SOURCE_ACTIVE_STATES] },
        },
        select: SOURCE_SELECT,
      });
      if (current === null) return false;
      const change = sourceChange(current, outcome, now);
      const data =
        stateCode !== null && outcome.type === 'synced' ? { ...change.data, stateCode } : change.data;
      await db.awsSource.updateMany({ where: { id: source.id, revokedAt: null }, data });
      if (change.transition === null) return false;
      await this.audit.write(tx, {
        actor: { type: 'system', tenantId: account.tenantId },
        action: AUDIT_ACTION,
        outcome: 'success',
        resourceType: 'cloud_account',
        resourceId: account.id,
        before: { sourceId: source.id, kind: source.kind, region: source.region, ...change.transition.from },
        after: { sourceId: source.id, kind: source.kind, region: source.region, ...change.transition.to },
      });
      return true;
    });
    if (changed) context.report.transitions += 1;
  }
}

/** O que muda o estado da fonte depois de tantas falhas seguidas (o mesmo das fontes lidas por API). */
export const WAF_INSIGHTS_ERROR_AFTER = AWS_FINDINGS_ERROR_AFTER;
/** O recuo de uma fonte depois da n-ésima falha (para a documentação e os testes). */
export const wafInsightsBackoff = (failures: number, refused: boolean): number =>
  backoffDelay(failures, refused ? WAF_INSIGHTS_REFUSAL_BACKOFF : WAF_INSIGHTS_BACKOFF);
