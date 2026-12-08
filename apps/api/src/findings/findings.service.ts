import { HttpStatus, Inject, Injectable, Logger } from '@nestjs/common';
import {
  CLOSE_REASON_REQUIRED_CODE,
  closeReasonFits,
  CLOSE_REASONS,
  type CloseReason,
  FINDING_CHANGE_REPEAT_DAYS,
  FINDING_SOURCES,
  type FindingChange,
  type FindingAssessment,
  type FindingChangeContext,
  findingChangeSchema,
  type Finding,
  type FindingComment,
  type FindingCommentCreate,
  type FindingDetail,
  type FindingEvidence,
  type FindingListQuery,
  type FindingSource,
  type FindingStatusUpdate,
  type IpContainment,
  MAX_RELATED_FINDINGS,
  type Paginated,
  RELATED_FINDINGS_WINDOW_MINUTES,
  type RelatedFindings,
  type SeverityReason,
  severityReasonSchema,
  isClosingStatus,
  MAX_SEVERITY_REASONS,
  noveltyOf,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { toPaginated, toPrismaPage } from '../common/http/pagination.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { relatedFindings } from '../incidents/correlation.js';
import { findingReputation } from '../reputation/finding-reputation.js';
import { ipContainment } from '../waf-blocks/ip-containment.js';
import { wafEvidenceSchema } from '../waf-insights/evidence.js';
import { webEvidenceSchema } from '../weblogs/evidence.js';
import { isVulnerabilityFinding, notVulnerabilityFindingWhere } from '../cases/vulnerability-finding.js';
import { findingWhere } from './finding-filters.js';
import { storedAlertEvent } from '../alerts/alert-event.js';
import { RAW_EVENT_READER, type RawEventReader } from './raw-events.js';

/** O detalhe mostra os 500 comentários mais recentes, o limite do contrato; a contagem traz o total. */
const MAX_COMMENTS = 500;

const commentSelect = {
  id: true,
  body: true,
  createdAt: true,
  author: { select: { id: true, name: true } },
} as const satisfies Prisma.FindingCommentSelect;

export const findingSelect = {
  id: true,
  accountId: true,
  occurredAt: true,
  severity: true,
  status: true,
  title: true,
  logSource: true,
  eventName: true,
  region: true,
  resource: true,
  actorUser: true,
  actorType: true,
  accessKeyId: true,
  sourceIp: true,
  mitreTactics: true,
  incidentId: true,
  _count: { select: { comments: true } },
} as const satisfies Prisma.FindingSelect;

const detailSelect = {
  ...findingSelect,
  triagedAt: true,
  closeReason: true,
  source: true,
  rawEventId: true,
  alertEvent: true,
  ruleId: true,
  ruleLevel: true,
  mitreTechniques: true,
  // Os mais recentes: um comentário novo nunca fica de fora. Na tela, voltam à ordem cronológica.
  comments: { select: commentSelect, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: MAX_COMMENTS },
} as const satisfies Prisma.FindingSelect;

/** Os campos que a sugestão de relacionados compara (as chaves de correlação, o cliente e o horário). */
const relatedSelect = {
  id: true,
  tenantId: true,
  occurredAt: true,
  actorUser: true,
  accessKeyId: true,
  sourceIp: true,
  resource: true,
  // O que diz se é vulnerabilidade, que nem sugere nem é sugerida.
  logSource: true,
  ruleId: true,
  title: true,
  eventName: true,
} as const satisfies Prisma.FindingSelect;

export type FindingRow = Prisma.FindingGetPayload<{ select: typeof findingSelect }>;
type DetailRow = Prisma.FindingGetPayload<{ select: typeof detailSelect }>;
type CommentRow = Prisma.FindingCommentGetPayload<{ select: typeof commentSelect }>;

/** O motivo do fechamento gravado, se é um que esta versão conhece. */
function closeReasonOf(value: string | null): CloseReason | null {
  return value !== null && (CLOSE_REASONS as readonly string[]).includes(value)
    ? (value as CloseReason)
    : null;
}

/** O sync só grava fontes conhecidas; uma fora da lista indica dado corrompido, e não vai para a tela. */
function logSourceOf(value: string): FindingSource {
  if ((FINDING_SOURCES as readonly string[]).includes(value)) return value as FindingSource;
  throw new Error(`Fonte de log desconhecida num achado: ${value}`);
}

export function toFinding(row: FindingRow): Finding {
  return {
    id: row.id,
    accountId: row.accountId,
    occurredAt: row.occurredAt.toISOString(),
    severity: row.severity,
    status: row.status,
    title: row.title,
    source: logSourceOf(row.logSource),
    eventName: row.eventName,
    region: row.region,
    resource: row.resource,
    actor: { user: row.actorUser, type: row.actorType, accessKeyId: row.accessKeyId, ip: row.sourceIp },
    mitreTactics: row.mitreTactics,
    incidentId: row.incidentId,
    commentCount: row._count.comments,
  };
}

function toComment(row: CommentRow): FindingComment {
  return { id: row.id, body: row.body, createdAt: row.createdAt.toISOString(), author: row.author };
}

const NOT_FOUND = 'Alerta não encontrado';

/** Quantos candidatos a sugestão lê do banco antes de conferir as chaves (o bastante para os 49 que ela mostra). */
const RELATED_SCAN = 500;

/**
 * Achados do cliente da sessão (T5.4 e T5.5): lista com filtros, detalhe com o evento bruto, mudança de status e
 * comentários. Os achados são criados só pelo sync; pela API, só os estados humanos mudam, e tudo é auditado.
 */
@Injectable()
export class FindingsService {
  private readonly logger = new Logger(FindingsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    @Inject(RAW_EVENT_READER) private readonly rawEvents: RawEventReader,
  ) {}

  async list(query: FindingListQuery, now = new Date()): Promise<Paginated<Finding>> {
    const where: Prisma.FindingWhereInput = {
      AND: [
        findingWhere(query, now),
        // A exceção que marcou o alerta, na chegada ou ao ser criada (os em aberto que ela resolveu). À parte, para não
        // trocar o `OR` da busca nem o `AND` do tipo.
        ...(query.exception === undefined
          ? []
          : [{ OR: [{ exceptionId: query.exception }, { scopedExceptionId: query.exception }] }]),
      ],
    };
    const db = this.prisma.scoped();
    const [rows, total] = await Promise.all([
      db.finding.findMany({
        where,
        select: findingSelect,
        // A mais grave primeiro, quando pedida (E-06): o enum do Prisma é declarado `critical, high, medium, low`, então
        // `asc` é a mais grave; dentro dela, a mais recente, como sempre.
        orderBy: [
          ...(query.sort === 'severity' ? [{ severity: 'asc' as const }] : []),
          { occurredAt: 'desc' as const },
          { id: 'desc' as const },
        ],
        ...toPrismaPage(query),
      }),
      db.finding.count({ where }),
    ]);
    return toPaginated(rows.map(toFinding), total, query);
  }

  async get(id: string): Promise<FindingDetail> {
    return this.toDetail(await this.find(id));
  }

  /**
   * Alertas relacionados (decisão de 17/11/2026): a sugestão que o painel pré-seleciona ao promover um alerta a
   * incidente. Do cliente da sessão, ainda em validação (novo ou em análise), fora de incidente, com usuário, chave de
   * acesso, IP ou recurso em comum e a até 60 minutos do alerta. A regra é a de `correlation.ts`; o banco só estreita.
   */
  async related(id: string): Promise<RelatedFindings> {
    const db = this.prisma.scoped();
    const anchor = await db.finding.findUnique({ where: { id }, select: relatedSelect });
    if (!anchor) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (isVulnerabilityFinding(anchor)) return { items: [] };
    const shared: Prisma.FindingWhereInput[] = [
      ...(anchor.actorUser === null ? [] : [{ actorUser: anchor.actorUser }]),
      ...(anchor.accessKeyId === null ? [] : [{ accessKeyId: anchor.accessKeyId }]),
      ...(anchor.sourceIp === null ? [] : [{ sourceIp: anchor.sourceIp }]),
      ...(anchor.resource === null ? [] : [{ resource: anchor.resource }]),
    ];
    if (shared.length === 0) return { items: [] };
    const window = RELATED_FINDINGS_WINDOW_MINUTES * 60_000;
    const at = anchor.occurredAt.getTime();
    const rows = await db.finding.findMany({
      where: {
        id: { not: id },
        incidentId: null,
        status: { in: ['new', 'investigating'] },
        occurredAt: { gte: new Date(at - window), lte: new Date(at + window) },
        OR: shared,
        // A vulnerabilidade não é ataque: não entra no incidente pela sugestão (decisão de 27/11/2026).
        ...notVulnerabilityFindingWhere,
      },
      select: { ...findingSelect, ...relatedSelect },
      orderBy: [{ occurredAt: 'desc' }, { id: 'asc' }],
      take: RELATED_SCAN,
    });
    const asCandidate = (row: Prisma.FindingGetPayload<{ select: typeof relatedSelect }>) => ({
      ...row,
      occurredAt: row.occurredAt.toISOString(),
    });
    const byId = new Map(rows.map((row) => [row.id, row]));
    const related = relatedFindings(
      asCandidate(anchor),
      rows.map(asCandidate),
      RELATED_FINDINGS_WINDOW_MINUTES,
    );
    return {
      items: related.slice(0, MAX_RELATED_FINDINGS).flatMap((candidate) => {
        const row = byId.get(candidate.id);
        return row ? [toFinding(row)] : [];
      }),
    };
  }

  /**
   * A evidência própria do achado (os ataques web pelos logs do ALB), numa rota à parte do detalhe: o contrato do detalhe é
   * estrito, e um painel de antes recusaria um campo novo. Sem evidência, `null`, e não 404: o 404 é do achado que não
   * existe, ou de outro cliente.
   *
   * O que vem do banco passa pelo schema estrito antes de ir para a tela, como qualquer entrada. O que não passa (um
   * formato de outra versão do nó, depois de uma volta de versão) não é mostrado, e o aviso vai para o log.
   */
  /**
   * O IP de origem do alerta no WAF do cliente (`ipContainment`): já barrado por uma lista de bloqueio, ou numa lista
   * de liberação. Rota à parte do detalhe (o contrato dele é estrito): o painel novo num nó de antes recebe 404 e não
   * mostra o selo.
   */
  async containment(id: string): Promise<IpContainment> {
    const db = this.prisma.scoped();
    const row = await db.finding.findUnique({ where: { id }, select: { sourceIp: true } });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    return ipContainment(db, row.sourceIp);
  }

  async evidence(id: string): Promise<FindingEvidence> {
    const row = await this.prisma.scoped().finding.findUnique({
      where: { id },
      select: { evidence: { select: { data: true, firstSeenAt: true, samplesPurgedAt: true } } },
    });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (row.evidence === null) return { evidence: null, samplesPurgedAt: null };
    // Cada versão pelo schema dela: a do ALB (1) e a do log do WAF lido de passagem (2).
    const data = row.evidence.data as { version?: unknown } | null;
    const parsed =
      data?.version === 2 ? wafEvidenceSchema.safeParse(data) : webEvidenceSchema.safeParse(data);
    if (!parsed.success) {
      this.logger.warn({ findingId: id }, 'evidência fora do formato desta versão');
      return { evidence: null, samplesPurgedAt: null };
    }
    return {
      // A evidência é a da atividade mais recente; a primeira é a do achado.
      evidence: { ...parsed.data, firstSeenAt: row.evidence.firstSeenAt.toISOString() },
      samplesPurgedAt: row.evidence.samplesPurgedAt?.toISOString() ?? null,
    };
  }

  /**
   * O que mudou no evento do alerta, para a seção "O que aconteceu" do detalhe (a explicação em português sai no painel, de
   * `explainFinding`): a alteração gravada na chegada, o estado anterior conhecido do mesmo objeto (o alerta anterior com a
   * mesma chave, `changeSubject`, no mesmo cliente e na mesma conta) e quantos alertas a mesma identidade gerou na mesma
   * regra nos últimos 30 dias (a sugestão de exceção para a automação que repete a mesma coisa).
   *
   * Rota à parte do detalhe, como a evidência: o contrato do detalhe é estrito, e o painel novo num nó de antes recebe 404 e
   * explica pelo evento bruto. O que vem do banco passa pelo schema estrito antes de sair; fora do formato (outra versão do
   * nó), vira `null` e o aviso vai para o log.
   */
  async change(id: string, now = new Date()): Promise<FindingChangeContext> {
    const db = this.prisma.scoped();
    const row = await db.finding.findUnique({
      where: { id },
      select: {
        id: true,
        accountId: true,
        occurredAt: true,
        ruleId: true,
        actorUser: true,
        change: true,
        changeSubject: true,
      },
    });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    const change = this.parseChange(row.id, row.change);
    const since = new Date(now.getTime() - FINDING_CHANGE_REPEAT_DAYS * 24 * 60 * 60 * 1000);
    const [earlier, count] = await Promise.all([
      change === null || row.changeSubject === null
        ? null
        : db.finding.findFirst({
            where: {
              id: { not: row.id },
              accountId: row.accountId,
              changeSubject: row.changeSubject,
              occurredAt: { lt: row.occurredAt },
            },
            orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
            select: { id: true, occurredAt: true, change: true },
          }),
      row.actorUser === null
        ? 0
        : db.finding.count({
            where: { ruleId: row.ruleId, actorUser: row.actorUser, occurredAt: { gte: since } },
          }),
    ]);
    const previousChange = earlier ? this.parseChange(earlier.id, earlier.change) : null;
    return {
      change,
      previous:
        earlier && previousChange
          ? { findingId: earlier.id, occurredAt: earlier.occurredAt.toISOString(), change: previousChange }
          : null,
      repeats: { days: FINDING_CHANGE_REPEAT_DAYS, count },
    };
  }

  private parseChange(findingId: string, value: unknown): FindingChange | null {
    if (value === null || value === undefined) return null;
    const parsed = findingChangeSchema.safeParse(value);
    if (parsed.success) return parsed.data;
    this.logger.warn({ findingId }, 'alteração fora do formato desta versão');
    return null;
  }

  /**
   * A severidade ajustada do alerta, a da regra e os motivos, o motivo do fechamento e a reputação do IP
   * (`GET /v1/findings/:id/assessment`).
   * Rota à parte do detalhe (o contrato dele é estrito): o painel novo num nó de antes recebe 404 e mostra só a severidade.
   * O que vem do banco passa pelo schema antes de sair: o motivo fora do formato (outra versão do nó) fica de fora, e o aviso
   * vai para o log.
   */
  async assessment(id: string): Promise<FindingAssessment> {
    const row = await this.prisma.scoped().finding.findUnique({
      where: { id },
      select: {
        severity: true,
        baseSeverity: true,
        severityReasons: true,
        closeReason: true,
        sourceIp: true,
      },
    });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    const reasons = this.parseReasons(id, row.severityReasons);
    // O que é novo para o cliente (o histórico dele), só quando há: o painel de antes recusa o campo.
    const novelty = noveltyOf(reasons);
    // A reputação do IP de origem, calculada agora (listas embutidas, em memória): nenhum endereço sai do nó.
    const reputation = findingReputation(row.sourceIp, this.logger);
    return {
      severity: row.severity,
      baseSeverity: row.baseSeverity ?? row.severity,
      reasons,
      closeReason: closeReasonOf(row.closeReason),
      ...(novelty !== null && { novelty }),
      ...(reputation !== null && { reputation }),
    };
  }

  private parseReasons(findingId: string, value: unknown): SeverityReason[] {
    if (!Array.isArray(value)) return [];
    const reasons: SeverityReason[] = [];
    for (const item of value.slice(0, MAX_SEVERITY_REASONS)) {
      const parsed = severityReasonSchema.safeParse(item);
      if (parsed.success) reasons.push(parsed.data);
      else this.logger.warn({ findingId }, 'motivo da severidade fora do formato desta versão');
    }
    return reasons;
  }

  /**
   * Muda o status (T5.5). O comentário opcional explica a decisão e entra na mesma transação e auditoria. Fechar o alerta
   * (legítimo ou resolvido) pede o motivo que cabe no status (`CLOSE_REASONS_BY_STATUS`); reabrir ou pôr em análise limpa o
   * motivo.
   */
  async updateStatus(auth: RequestAuth, id: string, input: FindingStatusUpdate): Promise<FindingDetail> {
    const closing = isClosingStatus(input.status);
    if (closing && (input.closeReason === undefined || !closeReasonFits(input.status, input.closeReason))) {
      throw new ApiError(
        HttpStatus.BAD_REQUEST,
        'Escolha o motivo do fechamento que cabe no status.',
        CLOSE_REASON_REQUIRED_CODE,
      );
    }
    const closeReason = closing ? (input.closeReason ?? null) : null;
    const before = await this.find(id);
    const db = this.prisma.scoped();
    // A primeira saída de "novo" marca a triagem (relatório de tempo até a triagem); as seguintes não mudam a data.
    const firstTriage = before.status === 'new' && input.status !== 'new' && before.triagedAt === null;
    await db.finding.update({
      where: { id },
      // A decisão de agora vale no lugar da triagem em massa (desfazer a operação não mexe mais neste alerta) e da exceção
      // ampla que marcou o alerta: a severidade que sobe depois não desfaz o que uma pessoa decidiu.
      data: {
        status: input.status,
        closeReason,
        triageOpId: null,
        scopedExceptionId: null,
        ...(firstTriage && { triagedAt: new Date() }),
      },
      select: { id: true },
    });
    let commentId: string | undefined;
    if (input.comment) {
      commentId = (await this.addComment(auth, id, input.comment)).id;
    }
    this.audit.describe({
      action: 'finding.status',
      resourceType: 'finding',
      resourceId: id,
      before: { status: before.status, closeReason: before.closeReason },
      after: { status: input.status, closeReason, ...(commentId && { commentId }) },
    });
    return this.toDetail(await this.find(id));
  }

  async comment(auth: RequestAuth, id: string, input: FindingCommentCreate): Promise<FindingComment> {
    await this.find(id);
    const comment = await this.addComment(auth, id, input.body);
    this.audit.describe({
      action: 'finding.comment',
      resourceType: 'finding',
      resourceId: id,
      after: { commentId: comment.id },
    });
    return comment;
  }

  private async addComment(auth: RequestAuth, findingId: string, body: string): Promise<FindingComment> {
    const row = await this.prisma.scoped().findingComment.create({
      // O autor vem da sessão; o cliente, do escopo.
      data: { findingId, authorId: auth.userId, body } as Prisma.FindingCommentUncheckedCreateInput,
      select: commentSelect,
    });
    return toComment(row);
  }

  private async find(id: string): Promise<DetailRow> {
    const row = await this.prisma.scoped().finding.findUnique({ where: { id }, select: detailSelect });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    return row;
  }

  private async toDetail(row: DetailRow): Promise<FindingDetail> {
    return {
      ...toFinding(row),
      ruleId: row.ruleId,
      ruleLevel: row.ruleLevel,
      mitreTechniques: row.mitreTechniques,
      comments: row.comments.map(toComment).reverse(),
      rawEvent: storedAlertEvent(row.alertEvent) ?? (await this.readRawEvent(row)),
    };
  }

  /**
   * O evento do alerta do indexer, só no achado gravado antes do `alertEvent` (o evento enxuto e mascarado guardado com o
   * achado, que o detalhe mostra sem consulta nenhuma), e só enquanto o índice o tem (7 dias). Falha do indexer não
   * derruba o detalhe: o achado aparece sem o evento, e o erro vai para o log. Achado sem ID do alerta (GCP) não tem
   * evento guardado.
   */
  private async readRawEvent(row: DetailRow): Promise<Record<string, unknown> | null> {
    if (row.rawEventId === null) return null;
    try {
      return await this.rawEvents.read(row.source, row.rawEventId);
    } catch (error) {
      this.logger.warn({ findingId: row.id, error: (error as Error).name }, 'evento bruto indisponível');
      return null;
    }
  }
}
