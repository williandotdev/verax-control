import { AWS_WAF_LOG_GROUP_PREFIX, FINDING_SEVERITIES } from '@verax/shared';
import { z } from 'zod';
import { type ActiveException, matchingException } from '../../alerts/exception-match.js';
import type { FindingStore } from '../../alerts/finding-store.js';
import type { DiscoveryClientFactory } from '../../aws/discovery/clients.js';
import { lockAwsOnboarding } from '../../aws/discovery/discovery-runs.js';
import type { Sleep } from '../../aws/findings/throttle.js';
import { entersRole } from '../../aws/onboarding/account-access.js';
import type { AwsReaderCredentials } from '../../aws/web-identity.js';
import type { PrismaService } from '../../common/prisma/prisma.service.js';
import { loadVisitorHeader } from '../../detection-rules/tuning.js';
import { Prisma } from '../../generated/prisma/client.js';
import { COLLECTING_TENANT } from '../../tenants/tenant-status.js';
import { addAnalyzed, scannedToday } from '../../waf-insights/analyzed-usage.js';
import {
  type InsightsStatistics,
  insightsClient,
  NO_STATISTICS,
  runInsightsQuery,
} from '../../waf-insights/insights-client.js';
import { Ja4Baseline } from '../../waf-insights/ja4-baseline.js';
import {
  decideLoginSignal,
  type LoginSignalCandidate,
  type LoginSignalVerdict,
} from '../../waf-insights/login-signal.js';
import {
  LOGIN_SIGNAL_ROWS,
  loginSignalQuery,
  type QueryWindow,
  queryRange,
  WAF_SETTLE_MS,
} from '../../waf-insights/queries.js';
import { type LoginSignalRow, parseLoginSignalRow } from '../../waf-insights/rows.js';
import { WAF_INSIGHTS_DAILY_SCAN_BYTES } from '../../waf-insights/waf-insights-job.js';
import type { WebFindingDraft } from '../draft.js';
import { type EvidenceNote, sealEvidence, webEvidenceSchema } from '../evidence.js';
import { MINUTE_MS } from '../limits.js';
import { LOGIN_METHODS } from '../login-paths.js';
import { normalizePath } from '../path.js';
import { RouteTable, type WebRoute, webRouteSchema } from '../routes.js';
import { heuristicLoginLabel } from '../tally.js';

/**
 * A 990406 (falhas de login seguidas de sucesso) conferida no log do WAF antes de virar alerta (decisão do responsável,
 * 09/12/2026). O motor do ALB não muda: o achado que ele monta passa por aqui na gravação (`source-reader.ts`).
 *
 * **Quando confere:** o balanceador alertando (`mode: alert`), na conta e região com um grupo do log do WAF
 * (`aws-waf-logs-*`) autorizado e coletando pelas consultas agregadas (`waf-insights/`), e o achado sem exceção do cliente.
 * Fora disso, o achado é gravado como sempre, na hora.
 *
 * **A espera** (`WebLoginCheck`, só o sistema grava): o achado pronto fica guardado, no lugar do alerta, até o log do WAF do
 * período chegar ao CloudWatch Logs (o fim do período, mais 1 min de folga entre os relógios, mais os 10 min do WAF,
 * `WAF_SETTLE_MS`). Guardado no banco, e não na memória: o reinício do worker não perde o candidato. Nada de linha de log:
 * só o achado que seria gravado (a evidência mascarada, com teto) e o período.
 *
 * **A conferência** (`resolve`, a cada execução da tarefa `web-logs`, depois da leitura): uma consulta por grupo do WAF da
 * conta e região, para os achados que esperam juntos (o período de todos, até 2 h), e só quando há achado esperando.
 * Decide `waf-insights/login-signal.ts`:
 * - **com sinal** (logins sem o cabeçalho do visitante, ou impressão TLS que não é de navegador): o alerta sai, com a nota
 *   do sinal na evidência (`waf_no_visitor_header`, `waf_tool_ja4`) e no nome do evento;
 * - **sem sinal**, com o log do WAF lido inteiro: nada sai. Fica só a decisão (sem o achado) por 24 h, para a
 *   reavaliação do motor não conferir de novo, e a contagem no relatório da execução;
 * - **sem como conferir** (o grupo sem a autorização ou fora da coleta, a consulta falhando ou cortada no teto, o endereço
 *   sem tentativa no log do WAF, o teto do dia do volume varrido): o alerta sai como antes, com a nota `waf_unchecked`.
 *   Também o achado que passou do prazo (20 min depois de pronto) sem conferência.
 *
 * O cliente que retirou a autorização do balanceador, ou que o pôs para observar, não recebe o alerta guardado.
 */

/** A regra conferida. A 990405 e a 990407 não mudam. */
export const LOGIN_CHECK_RULE = '990406';
/** A folga entre os relógios: o ALB marca a resposta; o WAF, a inspeção da requisição. */
export const LOGIN_CHECK_PAD_MS = MINUTE_MS;
/** Depois de pronto, quanto a conferência pode esperar antes de o achado sair como antes. */
export const LOGIN_CHECK_GRACE_MS = 20 * MINUTE_MS;
/** A decisão fica 24 h depois da última atividade (ou da gravação). */
export const LOGIN_CHECK_KEEP_MS = 24 * 60 * MINUTE_MS;
/** O período de uma consulta: os achados que esperam juntos, até 2 h. */
export const LOGIN_CHECK_MAX_SPAN_MS = 2 * 60 * MINUTE_MS;
/** Achados conferidos por execução (o resto fica para a seguinte). */
export const LOGIN_CHECK_DUE_PER_RUN = 200;
/** Consultas por execução, somados todos os clientes. */
export const LOGIN_CHECK_QUERIES_PER_RUN = 8;
/** Passado este tempo da conferência, nenhuma consulta nova começa (as que estão no ar terminam). */
export const LOGIN_CHECK_BUDGET_MS = 2 * MINUTE_MS;

const WRITE_TRANSACTION = { maxWait: 10_000, timeout: 20_000 } as const;
/** A gravação do volume que a AWS já cobrou, com a folga das outras tarefas (`waf-insights-job.ts`). */
const PAID_TRANSACTION = { maxWait: 10_000, timeout: 30_000 } as const;
const ABORTED_TRANSACTION = { maxWait: 2_000, timeout: 5_000 } as const;

/** As notas que a conferência põe na evidência. */
export const LOGIN_CHECK_NOTES = ['waf_no_visitor_header', 'waf_tool_ja4', 'waf_unchecked'] as const;
export type LoginCheckNote = (typeof LOGIN_CHECK_NOTES)[number] & EvidenceNote;
const CHECK_NOTES: ReadonlySet<string> = new Set(LOGIN_CHECK_NOTES);

export type LoginCheckState = 'pending' | 'alerted' | 'dropped';

/** Contagens de uma execução (para o log do agendador): nada de cliente, nada do log. */
export interface LoginChecksReport {
  /** Achados que passaram a esperar a conferência. */
  held: number;
  /** Viraram alerta com sinal do WAF. */
  alerted: number;
  /** Sem sinal no log do WAF: não saíram. */
  dropped: number;
  /** Sem como conferir: saíram como antes. */
  unchecked: number;
  /** Descartados: o balanceador retirado ou observando. */
  discarded: number;
  queries: number;
  bytesScanned: number;
  /** Consultas que falharam, e gravações que falharam (o achado espera a execução seguinte). */
  failed: number;
}

export const emptyLoginChecks = (): LoginChecksReport => ({
  held: 0,
  alerted: 0,
  dropped: 0,
  unchecked: 0,
  discarded: 0,
  queries: 0,
  bytesScanned: 0,
  failed: 0,
});

/** O que o leitor do balanceador usa: guardar o achado, ou devolver o que gravar já. */
export interface LoginCheckHold {
  hold(
    source: { tenantId: string; sourceId: string },
    draft: WebFindingDraft,
    now: Date,
    authorize: (tx: Prisma.TransactionClient) => Promise<void>,
  ): Promise<WebFindingDraft | null>;
}

/** O achado é da 990406, de um endereço, numa rota: o que dá para conferir. */
export function needsLoginCheck(draft: WebFindingDraft): boolean {
  return draft.ruleId === LOGIN_CHECK_RULE && draft.evidence.client !== null && draft.evidence.route !== null;
}

/** O período das tentativas do endereço na rota (da primeira à última), em ms. */
function rangeOf(draft: WebFindingDraft): QueryWindow {
  const fromMs = Date.parse(draft.evidence.firstSeenAt);
  const toMs = Date.parse(draft.evidence.lastSeenAt);
  return { fromMs: Math.min(fromMs, toMs), toMs: Math.max(fromMs, toMs) };
}

/** Pronto quando o log do WAF do período chegou; o prazo conta da gravação, para o atraso lido de uma vez. */
export function scheduleOf(range: QueryWindow, now: Date): { readyAt: Date; deadlineAt: Date } {
  const readyMs = range.toMs + LOGIN_CHECK_PAD_MS + WAF_SETTLE_MS;
  return {
    readyAt: new Date(readyMs),
    deadlineAt: new Date(Math.max(readyMs, now.getTime()) + LOGIN_CHECK_GRACE_MS),
  };
}

const SUFFIXES: Readonly<Record<string, string>> = {
  'waf_no_visitor_header|waf_tool_ja4':
    ', confirmadas no log do WAF: logins sem o cabeçalho do visitante e com impressão TLS de ferramenta',
  waf_no_visitor_header: ', confirmadas no log do WAF: logins sem o cabeçalho do visitante',
  waf_tool_ja4: ', confirmadas no log do WAF: impressão TLS de ferramenta',
};

/**
 * O achado com o que a conferência viu: as notas na evidência (selada de novo, com o teto de sempre) e, com sinal, o sinal
 * no nome do evento. Nenhum dado do visitante: nem o valor do cabeçalho, nem a impressão.
 */
export function confirmedDraft(draft: WebFindingDraft, notes: readonly LoginCheckNote[]): WebFindingDraft {
  if (notes.length === 0) return draft;
  const evidence = sealEvidence({
    ...draft.evidence,
    notes: [...new Set<EvidenceNote>([...draft.evidence.notes, ...notes])],
  });
  const key = LOGIN_CHECK_NOTES.filter((note) => notes.includes(note) && note !== 'waf_unchecked').join('|');
  const suffix = SUFFIXES[key];
  return {
    ...draft,
    evidence,
    eventName: suffix === undefined ? draft.eventName : `${draft.eventName ?? ''}${suffix}`.slice(0, 256),
  };
}

/** As notas de um sinal. */
export function notesOf(verdict: LoginSignalVerdict): LoginCheckNote[] {
  if (verdict.kind === 'unknown') return ['waf_unchecked'];
  if (verdict.kind === 'clean') return [];
  const notes: LoginCheckNote[] = [];
  if (verdict.withoutHeader > 0) notes.push('waf_no_visitor_header');
  if (verdict.toolJa4) notes.push('waf_tool_ja4');
  return notes;
}

/**
 * A tentativa do WAF é da rota do achado. A declarada pelo cliente (o rótulo é o caminho dela) casa pelo método e pelos
 * segmentos (`RouteTable`; o host não vem na consulta, e o da rota vale). A sem configuração casa pelo mesmo rótulo
 * que a contagem do ALB daria ao caminho (`heuristicLoginLabel`), num POST ou PUT.
 */
export function routeMatcher(label: string, declared: readonly WebRoute[]): LoginSignalCandidate['matches'] {
  const route = declared.find((item) => item.path === label && item.kind !== 'ignore');
  if (route !== undefined) {
    const table = new RouteTable([route]);
    return (method, path) => table.match(route.host, method, normalizePath(path).segments) !== null;
  }
  return (method, path) => LOGIN_METHODS.has(method) && heuristicLoginLabel(path) === label;
}

const instant = z.iso.datetime();
/** O achado guardado, conferido na volta (o banco é entrada: o que não está no formato não vira alerta torto). */
const heldDraftSchema = z.strictObject({
  tenantId: z.string().max(64),
  accountId: z.string().regex(/^\d{12}$/),
  source: z.literal('aws'),
  sourceEventId: z.string().max(128),
  occurredAt: instant,
  severity: z.enum(FINDING_SEVERITIES),
  ruleId: z.literal(LOGIN_CHECK_RULE),
  ruleLevel: z.int().min(0).max(16),
  title: z.string().max(256),
  logSource: z.literal('alb'),
  eventName: z.string().max(256).nullable(),
  region: z.string().max(32).nullable(),
  resource: z.string().max(512).nullable(),
  actorUser: z.null(),
  actorType: z.null(),
  accessKeyId: z.null(),
  sourceIp: z.string().max(45).nullable(),
  mitreTactics: z.array(z.string().max(64)).max(32),
  mitreTechniques: z.array(z.string().max(64)).max(32),
  recurrence: z.strictObject({
    lastSeenAt: instant,
    chainKey: z.string().max(128),
    sourceEventId: z.string().max(160),
  }),
  evidence: webEvidenceSchema,
  correlation: z.strictObject({
    firstSeenAt: instant,
    lastSeenAt: instant,
    keys: z.array(z.string().max(512)).max(8),
  }),
});

export function parseHeldDraft(value: unknown): WebFindingDraft | null {
  const parsed = heldDraftSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/** Sem como conferir. */
const UNCHECKED: LoginSignalVerdict = { kind: 'unknown', reason: 'incomplete' };

/** O grupo do log do WAF lido pelas consultas agregadas, autorizado e coletando. */
const COLLECTING_WAF_GROUP = {
  kind: 'cloudwatch_log_group',
  resourceId: { startsWith: AWS_WAF_LOG_GROUP_PREFIX },
  authorizedAt: { not: null },
  revokedAt: null,
  state: 'collecting',
} as const satisfies Prisma.AwsSourceWhereInput;

/** A autorização do balanceador deixou de valer: o achado guardado não sai. */
class CheckWithdrawn extends Error {
  constructor() {
    super('a autorização do balanceador foi retirada');
    this.name = 'CheckWithdrawn';
  }
}

const DUE_SELECT = {
  id: true,
  tenantId: true,
  sourceId: true,
  findingKey: true,
  draft: true,
  checkTo: true,
  deadlineAt: true,
  source: {
    select: {
      cloudAccountId: true,
      region: true,
      cloudAccount: {
        select: { accountId: true, connection: true, connectionError: true, ingestFrom: true },
      },
    },
  },
} as const satisfies Prisma.WebLoginCheckSelect;
type DueRow = Prisma.WebLoginCheckGetPayload<{ select: typeof DUE_SELECT }>;

interface Held {
  row: DueRow;
  draft: WebFindingDraft;
  range: QueryWindow;
}

interface WafGroup {
  id: string;
  resourceId: string;
  authorizedAt: Date | null;
}

export interface LoginChecksOptions {
  now?: () => Date;
  elapsed?: () => number;
  sleep?: Sleep;
  pollMs?: number;
  queryTimeoutMs?: number;
  queriesPerRun?: number;
  dailyScanBytes?: number;
  /** Só os testes, que dividem o banco. */
  tenantIds?: readonly string[];
}

export class LoginChecks implements LoginCheckHold {
  private counts = emptyLoginChecks();
  private readonly ja4: Ja4Baseline;
  private readonly now: () => Date;
  private readonly elapsed: () => number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly store: FindingStore,
    private readonly credentials: Pick<AwsReaderCredentials, 'credentialsFor'>,
    private readonly clients: DiscoveryClientFactory,
    private readonly options: LoginChecksOptions = {},
  ) {
    this.ja4 = new Ja4Baseline(prisma);
    this.now = options.now ?? (() => new Date());
    this.elapsed = options.elapsed ?? (() => performance.now());
  }

  /** As contagens desde a última vez (o relatório da execução). */
  takeCounts(): LoginChecksReport {
    const counts = this.counts;
    this.counts = emptyLoginChecks();
    return counts;
  }

  /**
   * As contas e regiões (`<id da conta>|<região>`) com grupo do log do WAF autorizado e coletando: onde a 990406 espera a
   * conferência.
   */
  async collectingGroups(cloudAccountIds: readonly string[]): Promise<Set<string>> {
    if (cloudAccountIds.length === 0) return new Set();
    const rows = await this.prisma.awsSource.findMany({
      where: { cloudAccountId: { in: [...new Set(cloudAccountIds)] }, ...COLLECTING_WAF_GROUP },
      select: { cloudAccountId: true, region: true },
    });
    return new Set(rows.map((row) => `${row.cloudAccountId}|${row.region}`));
  }

  // --- A espera ---

  async hold(
    source: { tenantId: string; sourceId: string },
    draft: WebFindingDraft,
    now: Date,
    authorize: (tx: Prisma.TransactionClient) => Promise<void>,
  ): Promise<WebFindingDraft | null> {
    if (!needsLoginCheck(draft)) return draft;
    const range = rangeOf(draft);
    const lastSeen = new Date(range.toMs);
    const expiresAt = new Date(Math.max(range.toMs, now.getTime()) + LOGIN_CHECK_KEEP_MS);
    const pending = {
      state: 'pending',
      draft: draft as unknown as Prisma.InputJsonObject,
      notes: [],
      checkFrom: new Date(range.fromMs),
      checkTo: lastSeen,
      lastSeenAt: lastSeen,
      ...scheduleOf(range, now),
      expiresAt,
    } satisfies Prisma.WebLoginCheckUncheckedUpdateInput;
    const outcome = await this.prisma.$transaction(async (tx) => {
      await authorize(tx);
      const where = { tenantId_findingKey: { tenantId: source.tenantId, findingKey: draft.sourceEventId } };
      const row = await tx.webLoginCheck.findUnique({
        where,
        select: { state: true, checkTo: true, lastSeenAt: true, notes: true },
      });
      if (row === null) {
        await tx.webLoginCheck.create({
          data: {
            tenantId: source.tenantId,
            sourceId: source.sourceId,
            findingKey: draft.sourceEventId,
            ...pending,
          },
        });
        return { held: true, notes: null };
      }
      const later = lastSeen > row.lastSeenAt ? lastSeen : row.lastSeenAt;
      if (row.state === 'pending') {
        // O período fica o da primeira gravação: a conferência não é adiada a cada atualização. O que vier depois dele é
        // conferido de novo, se o primeiro não tiver sinal (`conclude`).
        await tx.webLoginCheck.update({
          where,
          data: { draft: pending.draft, lastSeenAt: later, expiresAt },
        });
        return { held: false, notes: null };
      }
      if (row.state === 'alerted') {
        await tx.webLoginCheck.update({ where, data: { lastSeenAt: later, expiresAt } });
        return {
          held: false,
          notes: row.notes.filter((note): note is LoginCheckNote => CHECK_NOTES.has(note)),
        };
      }
      // Sem sinal antes: só a atividade depois do período conferido volta a esperar.
      if (range.toMs > row.checkTo.getTime()) {
        await tx.webLoginCheck.update({ where, data: pending });
        return { held: true, notes: null };
      }
      return { held: false, notes: null };
    }, WRITE_TRANSACTION);
    if (outcome.held) this.counts.held += 1;
    return outcome.notes === null ? null : confirmedDraft(draft, outcome.notes);
  }

  // --- A conferência ---

  /** Os achados prontos, conferidos no log do WAF. A falha de um achado não para os outros. */
  async resolve(signal: AbortSignal): Promise<void> {
    const now = this.now();
    const scope =
      this.options.tenantIds === undefined ? {} : { tenantId: { in: [...this.options.tenantIds] } };
    await this.prisma.webLoginCheck.deleteMany({ where: { expiresAt: { lt: now }, ...scope } });
    const due = await this.prisma.webLoginCheck.findMany({
      where: { state: 'pending', readyAt: { lte: now }, ...scope },
      orderBy: [{ readyAt: 'asc' }, { id: 'asc' }],
      take: LOGIN_CHECK_DUE_PER_RUN,
      select: DUE_SELECT,
    });
    if (due.length === 0) return;
    const exceptions = await this.store.activeExceptions(now);
    const startedClock = this.elapsed();
    const budget = {
      queries: this.options.queriesPerRun ?? LOGIN_CHECK_QUERIES_PER_RUN,
      exhausted: (): boolean => this.elapsed() - startedClock >= LOGIN_CHECK_BUDGET_MS,
    };
    const groups = new Map<string, DueRow[]>();
    for (const row of due) {
      const key = `${row.tenantId}|${row.source.cloudAccountId}|${row.source.region}`;
      const list = groups.get(key);
      if (list === undefined) groups.set(key, [row]);
      else list.push(row);
    }
    for (const rows of groups.values()) {
      signal.throwIfAborted();
      await this.resolveGroup(rows, exceptions, budget, signal);
    }
  }

  private async resolveGroup(
    rows: readonly DueRow[],
    exceptions: ReadonlyMap<string, readonly ActiveException[]>,
    budget: { queries: number; exhausted: () => boolean },
    signal: AbortSignal,
  ): Promise<void> {
    const [first] = rows;
    if (first === undefined) return;
    const { tenantId } = first;
    const { cloudAccountId, region, cloudAccount: account } = first.source;
    const sourceIds = [...new Set(rows.map((row) => row.sourceId))];
    const db = this.prisma.forTenant(tenantId);
    const settings = await db.webSourceSettings.findMany({
      where: { sourceId: { in: sourceIds } },
      select: { sourceId: true, mode: true },
    });
    const alerting = new Set(settings.filter((row) => row.mode === 'alert').map((row) => row.sourceId));
    const held: Held[] = [];
    for (const row of rows) {
      const draft = parseHeldDraft(row.draft);
      // Observando (o cliente voltou o balanceador para a observação), ou fora do formato: nada sai.
      if (draft === null || draft.tenantId !== tenantId || !alerting.has(row.sourceId)) {
        await this.prisma.webLoginCheck.deleteMany({ where: { id: row.id, tenantId } });
        this.counts.discarded += 1;
        continue;
      }
      held.push({ row, draft, range: rangeOf(draft) });
    }
    if (held.length === 0) return;
    const groups: WafGroup[] = entersRole(account)
      ? await this.prisma.awsSource.findMany({
          where: { cloudAccountId, region, tenantId, ...COLLECTING_WAF_GROUP },
          select: { id: true, resourceId: true, authorizedAt: true },
          orderBy: { id: 'asc' },
        })
      : [];
    // O log do WAF não é mais lido: sai como antes, sem esperar o prazo.
    if (groups.length === 0) {
      for (const item of held) await this.conclude(item, UNCHECKED, exceptions, signal);
      return;
    }
    const [visitorHeader, declared] = await Promise.all([
      loadVisitorHeader(this.prisma, tenantId),
      this.declaredRoutes(tenantId, sourceIds),
    ]);
    for (const bucket of bucketsOf(held)) {
      signal.throwIfAborted();
      const now = this.now();
      if (budget.queries < groups.length || budget.exhausted()) {
        // Fica para a execução seguinte; passado o prazo, sai como antes.
        for (const item of bucket) {
          if (item.row.deadlineAt <= now) await this.conclude(item, UNCHECKED, exceptions, signal);
        }
        continue;
      }
      budget.queries -= groups.length;
      const window: QueryWindow = {
        fromMs: Math.min(...bucket.map((item) => item.range.fromMs)) - LOGIN_CHECK_PAD_MS,
        toMs: Math.max(...bucket.map((item) => item.range.toMs)) + LOGIN_CHECK_PAD_MS + 1,
      };
      const read = await this.query(
        { tenantId, accountId: account.accountId, region },
        groups,
        window,
        visitorHeader,
        signal,
      );
      const ja4s = [...new Set(read.rows.flatMap((row) => (row.ja4 === null ? [] : [row.ja4])))];
      const knowledge = await this.ja4.view(tenantId, ja4s, now);
      for (const item of bucket) {
        const evidence = item.draft.evidence;
        const verdict = decideLoginSignal(
          {
            client: evidence.client ?? '',
            matches: routeMatcher(evidence.route ?? '', declared.get(item.row.sourceId) ?? []),
          },
          {
            rows: read.rows,
            complete: read.complete,
            headerChecked: visitorHeader !== null,
            ja4: knowledge,
            nowMs: now.getTime(),
          },
        );
        await this.conclude(item, verdict, exceptions, signal);
      }
    }
  }

  /** As rotas declaradas dos balanceadores (a do achado pode ser uma delas). */
  private async declaredRoutes(
    tenantId: string,
    sourceIds: readonly string[],
  ): Promise<Map<string, WebRoute[]>> {
    const rows = await this.prisma.forTenant(tenantId).webRoute.findMany({
      where: { sourceId: { in: [...sourceIds] } },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      select: {
        id: true,
        sourceId: true,
        host: true,
        method: true,
        path: true,
        kind: true,
        failureCodes: true,
        successCodes: true,
        multiplier: true,
      },
    });
    const routes = new Map<string, WebRoute[]>();
    for (const { sourceId, ...row } of rows) {
      const parsed = webRouteSchema.safeParse(row);
      if (!parsed.success) continue;
      const list = routes.get(sourceId);
      if (list === undefined) routes.set(sourceId, [parsed.data]);
      else list.push(parsed.data);
    }
    return routes;
  }

  /**
   * A consulta do período em cada grupo do WAF da conta e região. O grupo autorizado depois do começo do período, o que
   * passou do teto do dia e a consulta que falhou deixam o resultado incompleto (o que não teve sinal sai como antes). O
   * volume que a AWS já varreu entra no medidor do grupo em qualquer saída; as linhas lidas não (já contaram na janela).
   */
  private async query(
    target: { tenantId: string; accountId: string; region: string },
    groups: readonly WafGroup[],
    window: QueryWindow,
    visitorHeader: string | null,
    signal: AbortSignal,
  ): Promise<{ rows: LoginSignalRow[]; complete: boolean }> {
    const rows: LoginSignalRow[] = [];
    let complete = true;
    const raw = this.clients(
      this.credentials.credentialsFor(target.accountId, target.region),
      target.region,
    ).logs(target.region);
    try {
      const client = insightsClient(raw, signal);
      const queryString = loginSignalQuery(window, visitorHeader);
      for (const group of groups) {
        signal.throwIfAborted();
        const now = this.now();
        if (group.authorizedAt === null || group.authorizedAt.getTime() > window.fromMs) {
          complete = false;
          continue;
        }
        const scanned = await scannedToday(
          this.prisma,
          { tenantId: target.tenantId, sourceId: group.id },
          now,
        );
        if (scanned >= (this.options.dailyScanBytes ?? WAF_INSIGHTS_DAILY_SCAN_BYTES)) {
          complete = false;
          continue;
        }
        const meter = { queries: 0, statistics: NO_STATISTICS };
        try {
          const result = await runInsightsQuery(
            client,
            { logGroup: group.resourceId, ...queryRange(window), queryString },
            {
              signal,
              meter: {
                started: () => {
                  meter.queries = 1;
                },
                scanned: (statistics) => {
                  meter.statistics = statistics;
                },
              },
              elapsed: this.elapsed,
              ...(this.options.sleep !== undefined && { sleep: this.options.sleep }),
              ...(this.options.pollMs !== undefined && { pollMs: this.options.pollMs }),
              ...(this.options.queryTimeoutMs !== undefined && { timeoutMs: this.options.queryTimeoutMs }),
            },
          );
          for (const row of result.rows) {
            const parsed = parseLoginSignalRow(row);
            if (parsed !== null) rows.push(parsed);
          }
          if (result.rows.length >= LOGIN_SIGNAL_ROWS) complete = false;
        } catch (error) {
          if (signal.aborted) throw error;
          // A recusa, o grupo que sumiu, o limite da AWS, a sessão que caiu: o que não teve sinal sai como antes.
          complete = false;
          this.counts.failed += 1;
        } finally {
          await this.charge(target.tenantId, group.id, meter, now, signal.aborted);
        }
      }
    } finally {
      raw.destroy?.();
    }
    return { rows, complete };
  }

  private async charge(
    tenantId: string,
    sourceId: string,
    meter: { queries: number; statistics: InsightsStatistics },
    now: Date,
    aborted: boolean,
  ): Promise<void> {
    this.counts.queries += meter.queries;
    this.counts.bytesScanned += meter.statistics.bytesScanned;
    if (meter.queries === 0 && meter.statistics.bytesScanned === 0) return;
    const write = this.prisma.$transaction(
      (tx) =>
        addAnalyzed(tx, {
          tenantId,
          sourceId,
          at: now,
          bytesScanned: meter.statistics.bytesScanned,
          // O log do período já foi contado pela janela que o leu: só o custo da consulta a mais entra.
          records: 0,
          queries: meter.queries,
          windows: 0,
          skipped: 0,
        }),
      aborted ? ABORTED_TRANSACTION : PAID_TRANSACTION,
    );
    if (!aborted) {
      await write;
      return;
    }
    await write.catch(() => undefined);
  }

  /** A decisão de um achado: o alerta (com a nota), ou só a decisão guardada. */
  private async conclude(
    item: Held,
    verdict: LoginSignalVerdict,
    exceptions: ReadonlyMap<string, readonly ActiveException[]>,
    signal: AbortSignal,
  ): Promise<void> {
    const { row, draft } = item;
    const now = this.now();
    try {
      if (verdict.kind === 'clean') {
        const lastMs = Date.parse(draft.evidence.lastSeenAt);
        // Atividade depois do período conferido (atualizações enquanto esperava): o resto volta a esperar.
        if (lastMs > row.checkTo.getTime()) {
          const range = rangeOf(draft);
          await this.prisma.webLoginCheck.updateMany({
            where: { id: row.id, tenantId: row.tenantId, state: 'pending' },
            data: {
              checkFrom: new Date(range.fromMs),
              checkTo: new Date(range.toMs),
              ...scheduleOf(range, now),
            },
          });
          return;
        }
        await this.prisma.webLoginCheck.updateMany({
          where: { id: row.id, tenantId: row.tenantId, state: 'pending' },
          data: { state: 'dropped', draft: Prisma.DbNull, notes: [] },
        });
        this.counts.dropped += 1;
        return;
      }
      const notes = notesOf(verdict);
      const finding = confirmedDraft(draft, notes);
      const exception = matchingException(finding, exceptions.get(row.tenantId) ?? [], now);
      await this.store.persist(finding, exception, now, (tx) => this.authorize(tx, row));
      await this.prisma.webLoginCheck.updateMany({
        where: { id: row.id, tenantId: row.tenantId, state: 'pending' },
        data: { state: 'alerted', draft: Prisma.DbNull, notes },
      });
      if (verdict.kind === 'signal') this.counts.alerted += 1;
      else this.counts.unchecked += 1;
    } catch (error) {
      if (signal.aborted) throw error;
      if (error instanceof CheckWithdrawn) {
        await this.prisma.webLoginCheck.deleteMany({ where: { id: row.id, tenantId: row.tenantId } });
        this.counts.discarded += 1;
        return;
      }
      // O banco: o achado espera a execução seguinte.
      this.counts.failed += 1;
    }
  }

  /** O balanceador do achado ainda está autorizado, a conta ativa e o cliente coletado, sob o lock da conta. */
  private async authorize(tx: Prisma.TransactionClient, row: DueRow): Promise<void> {
    await lockAwsOnboarding(tx, row.source.cloudAccountId);
    const allowed = await tx.awsSource.findFirst({
      where: {
        id: row.sourceId,
        tenantId: row.tenantId,
        authorizedAt: { not: null },
        revokedAt: null,
        cloudAccount: { status: 'active', ...COLLECTING_TENANT },
      },
      select: { id: true },
    });
    if (allowed === null) throw new CheckWithdrawn();
  }
}

/** Os achados em grupos de até 2 h (o período de uma consulta), pelo começo de cada um. */
export function bucketsOf<T extends { range: QueryWindow }>(items: readonly T[]): T[][] {
  const sorted = [...items].sort((a, b) => a.range.fromMs - b.range.fromMs);
  const buckets: T[][] = [];
  let current: T[] = [];
  let fromMs = 0;
  for (const item of sorted) {
    const span = Math.max(item.range.toMs, ...current.map((held) => held.range.toMs)) - fromMs;
    if (current.length > 0 && span <= LOGIN_CHECK_MAX_SPAN_MS) {
      current.push(item);
      continue;
    }
    if (current.length > 0) buckets.push(current);
    current = [item];
    fromMs = item.range.fromMs;
  }
  if (current.length > 0) buckets.push(current);
  return buckets;
}
