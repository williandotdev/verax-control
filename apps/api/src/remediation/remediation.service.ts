import { HttpStatus, Injectable } from '@nestjs/common';
import {
  isRemediationOverdue,
  monthsFrom,
  type Paginated,
  REMEDIATION_HISTORY_MAX,
  REMEDIATION_OPEN_STATUSES,
  REMEDIATION_PLAN_MAX_ACTIONS,
  REMEDIATION_PLAN_MONTHS,
  REMEDIATION_PRIORITIES,
  REMEDIATION_SUMMARY_MAX_ITEMS,
  type RemediationAction,
  type RemediationActionCreateParsed,
  type RemediationActionDetail,
  type RemediationActionListQuery,
  type RemediationActionUpdate,
  type RemediationAssigneeList,
  type RemediationAssigneeUpdate,
  type RemediationChange,
  remediationChangeSchema,
  remediationCurrentMonth,
  type RemediationEvent,
  type RemediationEventKind,
  type RemediationOriginInput,
  type RemediationPlan,
  type RemediationPlanQuery,
  type RemediationStatusUpdate,
  type RemediationSummary,
  type RemediationSummaryQuery,
  remediationToday,
} from '@verax/shared';
import { z } from 'zod';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { toPaginated, toPrismaPage } from '../common/http/pagination.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import {
  addDays,
  changesOf,
  dateOnly,
  endOfDayInBrasilia,
  lastDayOf,
  parsePostureFindingKey,
  remediationAllowed,
  type RemediationIntent,
  startOfMonthInBrasilia,
  toDateColumn,
} from './remediation-rules.js';
import { acceptanceSelect, toRiskAcceptance } from './risk-acceptance-view.js';

export const actionSelect = {
  id: true,
  title: true,
  description: true,
  priority: true,
  originKind: true,
  originId: true,
  originLabel: true,
  assignee: { select: { id: true, name: true } },
  assigneeId: true,
  dueDate: true,
  targetMonth: true,
  status: true,
  completedAt: true,
  createdBy: { select: { id: true, name: true } },
  createdAt: true,
  updatedAt: true,
} as const satisfies Prisma.RemediationActionSelect;

export type ActionRow = Prisma.RemediationActionGetPayload<{ select: typeof actionSelect }>;

/** A ação como a API responde; `today` é a data de hoje em Brasília (o atraso). */
export function toRemediationAction(row: ActionRow, today: string = remediationToday()): RemediationAction {
  const dueDate = dateOnly(row.dueDate);
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    priority: row.priority,
    origin: { kind: row.originKind, id: row.originId, label: row.originLabel },
    assignee: row.assignee,
    dueDate,
    targetMonth: row.targetMonth,
    status: row.status,
    overdue: isRemediationOverdue({ status: row.status, dueDate }, today),
    completedAt: row.completedAt?.toISOString() ?? null,
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

/** Da mais prioritária para a menos, e pelo prazo. */
const PRIORITY_ORDER: Prisma.RemediationActionOrderByWithRelationInput[] = [
  { priority: 'asc' },
  { dueDate: 'asc' },
  { id: 'asc' },
];

const NOT_FOUND = 'Ação de correção não encontrada';
const FORBIDDEN = 'Seu papel não permite esta mudança na ação de correção';

const changesSchema = z.array(remediationChangeSchema);

/** O estado dos campos que o histórico acompanha. */
export function trackedFields(row: ActionRow): Record<RemediationChange['field'], string | null> {
  return {
    title: row.title,
    description: row.description,
    priority: row.priority,
    dueDate: dateOnly(row.dueDate),
    targetMonth: row.targetMonth,
    assignee: row.assignee?.name ?? null,
    status: row.status,
  };
}

const PRIORITY_RANK = new Map(REMEDIATION_PRIORITIES.map((priority, index) => [priority, index]));
const byPriority = (a: RemediationAction, b: RemediationAction) =>
  (PRIORITY_RANK.get(a.priority) ?? 0) - (PRIORITY_RANK.get(b.priority) ?? 0) ||
  a.dueDate.localeCompare(b.dueDate) ||
  a.id.localeCompare(b.id);

/**
 * Plano de correções (08/12/2026): as ações de correção do cliente da sessão, o plano de 12 meses e o resumo do mês.
 * Toda escrita passa pela trilha de auditoria (`AuditContext.describe`) e deixa um evento no histórico da ação. Quem pode
 * o quê: `remediationAllowed`, pela tabela `REMEDIATION_ROLES`.
 */
@Injectable()
export class RemediationService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  async list(
    auth: Pick<RequestAuth, 'userId'>,
    query: RemediationActionListQuery,
    now = new Date(),
  ): Promise<Paginated<RemediationAction>> {
    const today = remediationToday(now);
    const where: Prisma.RemediationActionWhereInput = {
      ...(query.status && { status: query.status }),
      ...(query.overdue === 'true' && {
        status: query.status ?? { in: [...REMEDIATION_OPEN_STATUSES] },
        dueDate: { lt: toDateColumn(today) },
      }),
      ...(query.mine === 'true' && { assigneeId: auth.userId }),
      ...(query.originKind && { originKind: query.originKind }),
      ...(query.originId && { originId: query.originId }),
    };
    if (query.overdue === 'true' && query.status && !REMEDIATION_OPEN_STATUSES.includes(query.status)) {
      return toPaginated([], 0, query);
    }
    const db = this.prisma.scoped();
    const [rows, total] = await Promise.all([
      db.remediationAction.findMany({
        where,
        select: actionSelect,
        orderBy: PRIORITY_ORDER,
        ...toPrismaPage(query),
      }),
      db.remediationAction.count({ where }),
    ]);
    return toPaginated(
      rows.map((row) => toRemediationAction(row, today)),
      total,
      query,
    );
  }

  async get(id: string, now = new Date()): Promise<RemediationActionDetail> {
    const db = this.prisma.scoped();
    const row = await this.find(id);
    const events = await db.remediationEvent.findMany({
      where: { actionId: id },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: REMEDIATION_HISTORY_MAX,
      select: {
        id: true,
        createdAt: true,
        actorId: true,
        actorName: true,
        kind: true,
        changes: true,
        note: true,
      },
    });
    const history: RemediationEvent[] = events.map((event) => ({
      id: event.id,
      at: event.createdAt.toISOString(),
      actor:
        event.actorId === null ? null : { id: event.actorId, name: event.actorName ?? 'Pessoa removida' },
      kind: event.kind as RemediationEventKind,
      changes: changesSchema.catch([]).parse(event.changes),
      note: event.note,
    }));
    return { ...toRemediationAction(row, remediationToday(now)), history };
  }

  /** Quem pode ser responsável: os usuários ativos do cliente, por nome. */
  async assignees(): Promise<RemediationAssigneeList> {
    const users = await this.prisma.scoped().user.findMany({
      where: { status: 'active' },
      select: { id: true, name: true },
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
      take: 500,
    });
    return { items: users };
  }

  /**
   * "Criar ação a partir de {origem}" (só a Verax). O achado da postura e o incidente são conferidos no cliente da sessão
   * (404 se não existem) e dão o nome da origem; o risco do mapa e a revisão de acessos chegam com o nome.
   */
  async create(
    auth: RequestAuth,
    input: RemediationActionCreateParsed,
    now = new Date(),
  ): Promise<RemediationAction> {
    this.authorize(auth, { kind: 'plan' });
    const originLabel = await this.originLabel(input.origin);
    const db = this.prisma.scoped();
    const row = await db.remediationAction.create({
      data: {
        title: input.title,
        description: input.description,
        priority: input.priority,
        originKind: input.origin.kind,
        originId: input.origin.id ?? null,
        originLabel,
        dueDate: toDateColumn(input.dueDate),
        targetMonth: input.targetMonth ?? input.dueDate.slice(0, 7),
        // O autor vem da sessão, nunca do corpo.
        createdById: auth.userId,
      } as Prisma.RemediationActionUncheckedCreateInput,
      select: actionSelect,
    });
    await this.recordEvent(auth, row.id, 'created', changesOf({}, trackedFields(row)), null);
    const action = toRemediationAction(row, remediationToday(now));
    this.audit.describe({
      action: 'remediation_action.create',
      resourceType: 'remediation_action',
      resourceId: row.id,
      after: action,
    });
    return action;
  }

  /** O que a Verax planeja: texto, prioridade, prazo e mês. */
  async update(
    auth: RequestAuth,
    id: string,
    input: RemediationActionUpdate,
    now = new Date(),
  ): Promise<RemediationAction> {
    this.authorize(auth, { kind: 'plan' });
    const before = await this.find(id);
    const row = await this.prisma.scoped().remediationAction.update({
      where: { id },
      data: {
        ...(input.title !== undefined && { title: input.title }),
        ...(input.description !== undefined && { description: input.description }),
        ...(input.priority !== undefined && { priority: input.priority }),
        ...(input.dueDate !== undefined && { dueDate: toDateColumn(input.dueDate) }),
        ...(input.targetMonth !== undefined && { targetMonth: input.targetMonth }),
      },
      select: actionSelect,
    });
    return this.finish(auth, 'remediation_action.update', 'planned', before, row, null, now);
  }

  /** O responsável (administrador do cliente): um usuário ativo do cliente, ou nenhum. */
  async setAssignee(
    auth: RequestAuth,
    id: string,
    input: RemediationAssigneeUpdate,
    now = new Date(),
  ): Promise<RemediationAction> {
    this.authorize(auth, { kind: 'assign' });
    const before = await this.find(id);
    if (input.assigneeId !== null) {
      const user = await this.prisma
        .scoped()
        .user.findFirst({ where: { id: input.assigneeId, status: 'active' }, select: { id: true } });
      if (!user) throw new ApiError(HttpStatus.UNPROCESSABLE_ENTITY, 'Escolha um usuário ativo do cliente');
    }
    const row = await this.prisma.scoped().remediationAction.update({
      where: { id },
      data: { assigneeId: input.assigneeId },
      select: actionSelect,
    });
    return this.finish(auth, 'remediation_action.assign', 'assigned', before, row, null, now);
  }

  /** O status: administrador do cliente (qualquer), analista (as dele) e a Verax (cancelar ou reabrir a cancelada). */
  async setStatus(
    auth: RequestAuth,
    id: string,
    input: RemediationStatusUpdate,
    now = new Date(),
  ): Promise<RemediationAction> {
    const before = await this.find(id);
    this.authorize(auth, {
      kind: 'status',
      from: before.status,
      to: input.status,
      assigneeId: before.assigneeId,
    });
    if (before.status === input.status) {
      throw new ApiError(HttpStatus.CONFLICT, 'A ação já está com este status');
    }
    const row = await this.prisma.scoped().remediationAction.update({
      where: { id },
      data: { status: input.status, completedAt: input.status === 'done' ? now : null },
      select: actionSelect,
    });
    return this.finish(auth, 'remediation_action.status', 'status', before, row, input.note ?? null, now);
  }

  /**
   * O plano de 12 meses a partir de `from` (o mês atual, se não pedido): as ações de cada mês, menos as canceladas, e as
   * ainda abertas de meses anteriores (atrasaram), no topo.
   */
  async plan(query: RemediationPlanQuery, now = new Date()): Promise<RemediationPlan> {
    const today = remediationToday(now);
    const from = query.from ?? remediationCurrentMonth(now);
    const months = monthsFrom(from, REMEDIATION_PLAN_MONTHS);
    const last = months[months.length - 1] ?? from;
    const db = this.prisma.scoped();
    const [inPlan, carried] = await Promise.all([
      db.remediationAction.findMany({
        where: { targetMonth: { gte: from, lte: last }, status: { not: 'cancelled' } },
        select: actionSelect,
        orderBy: PRIORITY_ORDER,
        take: REMEDIATION_PLAN_MAX_ACTIONS,
      }),
      db.remediationAction.findMany({
        where: { targetMonth: { lt: from }, status: { in: [...REMEDIATION_OPEN_STATUSES] } },
        select: actionSelect,
        orderBy: PRIORITY_ORDER,
        take: REMEDIATION_PLAN_MAX_ACTIONS,
      }),
    ]);
    const actions = inPlan.map((row) => toRemediationAction(row, today));
    return {
      from,
      months: months.map((month) => ({
        month,
        actions: actions.filter((action) => action.targetMonth === month),
      })),
      carriedOver: carried.map((row) => toRemediationAction(row, today)),
    };
  }

  /**
   * "Resumo do mês" (relatório executivo): feitas no mês, atrasadas na data de referência (o fim do mês, ou hoje no mês
   * corrente), próximas (abertas com prazo nos 30 dias seguintes) e os aceites de risco em vigor na referência.
   */
  async summary(query: RemediationSummaryQuery, now = new Date()): Promise<RemediationSummary> {
    const today = remediationToday(now);
    const month = query.month ?? remediationCurrentMonth(now);
    const monthEnd = lastDayOf(month);
    const asOf = monthEnd < today ? monthEnd : today;
    const reference = asOf === today ? now : endOfDayInBrasilia(asOf);
    const open = { in: [...REMEDIATION_OPEN_STATUSES] };
    const db = this.prisma.scoped();
    const doneWhere: Prisma.RemediationActionWhereInput = {
      status: 'done',
      completedAt: { gte: startOfMonthInBrasilia(month), lt: endOfDayInBrasilia(monthEnd) },
    };
    const overdueWhere: Prisma.RemediationActionWhereInput = {
      status: open,
      dueDate: { lt: toDateColumn(asOf) },
    };
    const upcomingWhere: Prisma.RemediationActionWhereInput = {
      status: open,
      dueDate: { gte: toDateColumn(asOf), lte: toDateColumn(addDays(asOf, 30)) },
    };
    const acceptanceWhere: Prisma.RiskAcceptanceWhereInput = {
      acceptedAt: { lte: reference },
      expiresAt: { gt: reference },
      OR: [{ revokedAt: null }, { revokedAt: { gt: reference } }],
    };
    const page = { select: actionSelect, orderBy: PRIORITY_ORDER, take: REMEDIATION_SUMMARY_MAX_ITEMS };
    const [
      openCount,
      done,
      doneCount,
      overdue,
      overdueCount,
      upcoming,
      upcomingCount,
      accepted,
      acceptedCount,
    ] = await Promise.all([
      db.remediationAction.count({ where: { status: open } }),
      db.remediationAction.findMany({ where: doneWhere, ...page }),
      db.remediationAction.count({ where: doneWhere }),
      db.remediationAction.findMany({ where: overdueWhere, ...page }),
      db.remediationAction.count({ where: overdueWhere }),
      db.remediationAction.findMany({ where: upcomingWhere, ...page }),
      db.remediationAction.count({ where: upcomingWhere }),
      db.riskAcceptance.findMany({
        where: acceptanceWhere,
        select: acceptanceSelect,
        orderBy: [{ expiresAt: 'asc' }, { id: 'asc' }],
        take: REMEDIATION_SUMMARY_MAX_ITEMS,
      }),
      db.riskAcceptance.count({ where: acceptanceWhere }),
    ]);
    const view = (rows: ActionRow[]) => rows.map((row) => toRemediationAction(row, today)).sort(byPriority);
    return {
      month,
      asOf,
      open: openCount,
      done: { count: doneCount, items: view(done) },
      overdue: {
        count: overdueCount,
        // Atrasada na referência: o prazo antes dela, mesmo que hoje o atraso conte de outro jeito.
        items: overdue.map((row) => ({ ...toRemediationAction(row, today), overdue: true })).sort(byPriority),
      },
      upcoming: { count: upcomingCount, items: view(upcoming) },
      acceptances: { count: acceptedCount, items: accepted.map((row) => toRiskAcceptance(row, now)) },
    };
  }

  private authorize(auth: Pick<RequestAuth, 'role' | 'userId'>, intent: RemediationIntent): void {
    if (!remediationAllowed(auth.role, auth.userId, intent)) {
      throw new ApiError(HttpStatus.FORBIDDEN, FORBIDDEN);
    }
  }

  private async find(id: string): Promise<ActionRow> {
    const row = await this.prisma
      .scoped()
      .remediationAction.findUnique({ where: { id }, select: actionSelect });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    return row;
  }

  /** O nome da origem: o que a API conhece do achado ou do incidente do cliente; nas outras, o que veio. */
  private async originLabel(origin: RemediationOriginInput): Promise<string | null> {
    const db = this.prisma.scoped();
    switch (origin.kind) {
      case 'manual':
        return origin.label ?? null;
      case 'posture_finding': {
        const key = parsePostureFindingKey(origin.id ?? '');
        const failure =
          key &&
          (await db.postureFailure.findFirst({
            where: {
              checkId: key.checkId,
              region: key.region,
              resource: key.resource,
              scan: { accountId: key.accountId },
            },
            orderBy: { scan: { scannedAt: 'desc' } },
            select: { title: true },
          }));
        if (!failure) throw new ApiError(HttpStatus.NOT_FOUND, 'Achado da postura não encontrado');
        return failure.title;
      }
      case 'incident': {
        const id = z.uuid().safeParse(origin.id);
        const incident =
          id.success && (await db.incident.findUnique({ where: { id: id.data }, select: { id: true } }));
        if (!incident) throw new ApiError(HttpStatus.NOT_FOUND, 'Incidente não encontrado');
        return origin.label ?? `Incidente ${incident.id.slice(0, 8)}`;
      }
      case 'risk': {
        // O risco do mapa de riscos do cliente (escopo da sessão): o nome é o título que a API conhece.
        const id = z.uuid().safeParse(origin.id);
        const risk =
          id.success && (await db.risk.findUnique({ where: { id: id.data }, select: { title: true } }));
        if (!risk) throw new ApiError(HttpStatus.NOT_FOUND, 'Risco não encontrado');
        return risk.title;
      }
      case 'access_review':
        return origin.label ?? null;
    }
  }

  private async recordEvent(
    auth: Pick<RequestAuth, 'userId'>,
    actionId: string,
    kind: RemediationEventKind,
    changes: RemediationChange[],
    note: string | null,
  ): Promise<void> {
    // O nome de quem agiu (a própria sessão). A equipe da Verax não é do cliente: a leitura é fora do escopo, só dela.
    const actor = await this.prisma
      .db()
      .user.findUnique({ where: { id: auth.userId }, select: { name: true } });
    const json: Prisma.InputJsonValue = changes;
    await this.prisma.scoped().remediationEvent.create({
      data: {
        actionId,
        actorId: auth.userId,
        actorName: actor?.name ?? null,
        kind,
        changes: json,
        note,
      } as Prisma.RemediationEventUncheckedCreateInput,
    });
  }

  private async finish(
    auth: RequestAuth,
    action: string,
    kind: RemediationEventKind,
    before: ActionRow,
    after: ActionRow,
    note: string | null,
    now: Date,
  ): Promise<RemediationAction> {
    const changes = changesOf(trackedFields(before), trackedFields(after));
    await this.recordEvent(auth, after.id, kind, changes, note);
    const today = remediationToday(now);
    const result = toRemediationAction(after, today);
    this.audit.describe({
      action,
      resourceType: 'remediation_action',
      resourceId: after.id,
      before: toRemediationAction(before, today),
      after: result,
    });
    return result;
  }
}
