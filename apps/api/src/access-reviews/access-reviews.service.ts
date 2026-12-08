import { HttpStatus, Injectable } from '@nestjs/common';
import {
  ACCESS_IDENTITY_KINDS,
  ACCESS_REASONS,
  ACCESS_REVIEW_GRANT_DAYS,
  ACCESS_REVIEW_ROOT_USE_DAYS,
  type AccessDecision,
  type AccessIdentityKind,
  type AccessReason,
  type AccessReview,
  type AccessReviewDecisionInput,
  type AccessReviewItem,
  type AccessReviewList,
  type AccessReviewStatusView,
  type AccessReviewSummary,
  accessReviewDueAt,
  accessReviewGapValue,
  accessReviewState,
  MAX_ACCESS_REVIEW_HISTORY,
  parseAccessReviewGap,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { Prisma } from '../generated/prisma/client.js';
import {
  ADMIN_GRANT_EVENTS,
  CLOUDFLARE_ADMIN_GRANT_RULE,
  privilegedIdentities,
  type PrivilegedSources,
} from './privileged-identities.js';
import { createRemovalActions } from './removal-actions.js';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Teto de alertas lidos por fonte na foto (as concessões e o uso da root são raros). */
const MAX_SOURCE_FINDINGS = 2000;

const NOT_FOUND = 'Revisão não encontrada';
const ITEM_NOT_FOUND = 'Identidade não encontrada nesta revisão';
const ONLY_CUSTOMER_ADMIN = 'Só o administrador do cliente decide a revisão de acessos';

const reviewSelect = {
  id: true,
  status: true,
  startedAt: true,
  startedById: true,
  startedByName: true,
  completedAt: true,
  completedById: true,
  completedByName: true,
  gaps: true,
} as const satisfies Prisma.AccessReviewSelect;

const itemSelect = {
  id: true,
  kind: true,
  accountId: true,
  identifier: true,
  label: true,
  reasons: true,
  decision: true,
  justification: true,
  decidedAt: true,
  decidedById: true,
  decidedByName: true,
} as const satisfies Prisma.AccessReviewItemSelect;

type ReviewRow = Prisma.AccessReviewGetPayload<{ select: typeof reviewSelect }>;
type ItemRow = Prisma.AccessReviewItemGetPayload<{ select: typeof itemSelect }>;

interface Counts {
  total: number;
  decided: number;
  keep: number;
  remove: number;
}

const isKind = (value: string): value is AccessIdentityKind =>
  (ACCESS_IDENTITY_KINDS as readonly string[]).includes(value);
const isReason = (value: string): value is AccessReason =>
  (ACCESS_REASONS as readonly string[]).includes(value);
const isDecision = (value: string | null): value is AccessDecision => value === 'keep' || value === 'remove';

const person = (id: string | null, name: string | null) => (name === null ? null : { id, name });

export function toItem(row: ItemRow): AccessReviewItem {
  return {
    id: row.id,
    kind: isKind(row.kind) ? row.kind : 'iam_user',
    accountId: row.accountId,
    identifier: row.identifier,
    label: row.label,
    reasons: row.reasons.filter(isReason),
    decision: isDecision(row.decision) ? row.decision : null,
    justification: row.justification,
    decidedAt: row.decidedAt?.toISOString() ?? null,
    decidedBy: person(row.decidedById, row.decidedByName),
  };
}

function toSummary(row: ReviewRow, counts: Counts): AccessReviewSummary {
  return {
    id: row.id,
    status: row.status === 'completed' ? 'completed' : 'in_progress',
    startedAt: row.startedAt.toISOString(),
    startedBy: person(row.startedById, row.startedByName),
    completedAt: row.completedAt?.toISOString() ?? null,
    completedBy: person(row.completedById, row.completedByName),
    ...counts,
  };
}

function countsOf(items: readonly Pick<ItemRow, 'decision'>[]): Counts {
  const keep = items.filter((item) => item.decision === 'keep').length;
  const remove = items.filter((item) => item.decision === 'remove').length;
  return { total: items.length, decided: keep + remove, keep, remove };
}

/** As contagens de várias revisões numa consulta só. */
async function countsByReview(
  db: Prisma.TransactionClient,
  reviewIds: readonly string[],
): Promise<Map<string, Counts>> {
  const counts = new Map<string, Counts>(
    reviewIds.map((id) => [id, { total: 0, decided: 0, keep: 0, remove: 0 }]),
  );
  if (reviewIds.length === 0) return counts;
  const rows = await db.accessReviewItem.groupBy({
    by: ['reviewId', 'decision'],
    where: { reviewId: { in: [...reviewIds] } },
    _count: { _all: true },
  });
  for (const row of rows) {
    const entry = counts.get(row.reviewId);
    if (entry === undefined) continue;
    const count = row._count._all;
    entry.total += count;
    if (row.decision === 'keep') entry.keep += count;
    if (row.decision === 'remove') entry.remove += count;
    if (isDecision(row.decision)) entry.decided += count;
  }
  return counts;
}

/**
 * A situação da revisão de acessos de um cliente, para a tela e para o relatório executivo mensal: a última concluída
 * (quando, quem, quantas identidades e quantas para remover), o vencimento (90 dias depois) e a em andamento. Recebe o
 * cliente do banco já no escopo (`prisma.scoped()` numa requisição, `prisma.forTenant(id)` num job).
 */
export async function accessReviewStatus(
  db: Prisma.TransactionClient,
  now: Date = new Date(),
): Promise<AccessReviewStatusView> {
  const [last, open] = await Promise.all([
    db.accessReview.findFirst({
      where: { status: 'completed' },
      orderBy: [{ completedAt: 'desc' }, { id: 'desc' }],
      select: reviewSelect,
    }),
    db.accessReview.findFirst({ where: { status: 'in_progress' }, select: reviewSelect }),
  ]);
  const counts = await countsByReview(
    db,
    [last?.id, open?.id].filter((id): id is string => id !== undefined),
  );
  const lastCounts = last ? counts.get(last.id) : undefined;
  const completedAt = last?.completedAt ?? null;
  return {
    state: accessReviewState(completedAt, now),
    lastCompletedAt: completedAt?.toISOString() ?? null,
    lastCompletedBy: last ? person(last.completedById, last.completedByName) : null,
    dueAt: completedAt === null ? null : accessReviewDueAt(completedAt).toISOString(),
    identities: lastCounts?.total ?? 0,
    toRemove: lastCounts?.remove ?? 0,
    inProgress: open ? toSummary(open, counts.get(open.id) ?? countsOf([])) : null,
  };
}

/**
 * Revisão trimestral dos acessos privilegiados do cliente da sessão. Ler: quem administra (a Verax acompanha). Iniciar,
 * decidir e concluir: só o administrador do cliente (`admin_cliente`). Toda escrita vai para a trilha de auditoria.
 */
@Injectable()
export class AccessReviewsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  status(now: Date = new Date()): Promise<AccessReviewStatusView> {
    return accessReviewStatus(this.prisma.scoped(), now);
  }

  /** Para o relatório executivo mensal (job, sem sessão): a situação de um cliente. */
  statusForTenant(tenantId: string, now: Date = new Date()): Promise<AccessReviewStatusView> {
    return accessReviewStatus(this.prisma.forTenant(tenantId), now);
  }

  async list(): Promise<AccessReviewList> {
    const db = this.prisma.scoped();
    const rows = await db.accessReview.findMany({
      select: reviewSelect,
      orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
      take: MAX_ACCESS_REVIEW_HISTORY,
    });
    const counts = await countsByReview(
      db,
      rows.map((row) => row.id),
    );
    return { items: rows.map((row) => toSummary(row, counts.get(row.id) ?? countsOf([]))) };
  }

  async get(id: string): Promise<AccessReview> {
    const db = this.prisma.scoped();
    const row = await db.accessReview.findUnique({ where: { id }, select: reviewSelect });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    return this.withItems(row);
  }

  /** Inicia a revisão: a foto das identidades privilegiadas de agora. Uma em andamento por vez (409). */
  async start(auth: RequestAuth, now: Date = new Date()): Promise<AccessReview> {
    const actor = await this.customerAdmin(auth);
    const db = this.prisma.scoped();
    const open = await db.accessReview.findFirst({ where: { status: 'in_progress' }, select: { id: true } });
    if (open) throw new ApiError(HttpStatus.CONFLICT, 'Já existe uma revisão em andamento');
    const { items, gaps } = privilegedIdentities(await this.sources(now));
    let row: ReviewRow;
    try {
      row = await db.accessReview.create({
        data: {
          status: 'in_progress',
          startedAt: now,
          startedById: actor.id,
          startedByName: actor.name,
          gaps: gaps.map(accessReviewGapValue),
        } as Prisma.AccessReviewUncheckedCreateInput,
        select: reviewSelect,
      });
    } catch (error) {
      // Duas abas iniciando ao mesmo tempo: o índice parcial único deixa só uma.
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        throw new ApiError(HttpStatus.CONFLICT, 'Já existe uma revisão em andamento');
      }
      throw error;
    }
    if (items.length > 0) {
      await db.accessReviewItem.createMany({
        data: items.map((item) => ({
          ...item,
          reviewId: row.id,
        })) as Prisma.AccessReviewItemCreateManyInput[],
      });
    }
    const review = await this.withItems(row);
    this.audit.describe({
      action: 'access_review.start',
      resourceType: 'access_review',
      resourceId: review.id,
      after: { id: review.id, status: review.status, total: review.total, gaps: review.gaps },
    });
    return review;
  }

  /** A decisão de uma identidade, enquanto a revisão está em andamento (pode ser trocada). */
  async decide(
    auth: RequestAuth,
    reviewId: string,
    itemId: string,
    input: AccessReviewDecisionInput,
    now: Date = new Date(),
  ): Promise<AccessReviewItem> {
    const actor = await this.customerAdmin(auth);
    const db = this.prisma.scoped();
    const review = await db.accessReview.findUnique({ where: { id: reviewId }, select: { status: true } });
    if (!review) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (review.status !== 'in_progress') {
      throw new ApiError(HttpStatus.CONFLICT, 'Esta revisão já foi concluída');
    }
    const current = await db.accessReviewItem.findFirst({
      where: { id: itemId, reviewId },
      select: itemSelect,
    });
    if (!current) throw new ApiError(HttpStatus.NOT_FOUND, ITEM_NOT_FOUND);
    const justification = input.justification?.trim() ?? '';
    const after = toItem(
      await db.accessReviewItem.update({
        where: { id: itemId },
        data: {
          decision: input.decision,
          justification: justification === '' ? null : justification,
          decidedAt: now,
          decidedById: actor.id,
          decidedByName: actor.name,
        },
        select: itemSelect,
      }),
    );
    this.audit.describe({
      action: 'access_review.decide',
      resourceType: 'access_review_item',
      resourceId: itemId,
      before: toItem(current),
      after,
    });
    return after;
  }

  /**
   * Conclui: todas as identidades decididas. Registra quem concluiu e quando; a próxima vence em 90 dias. Cada identidade
   * marcada "remover" vira uma ação de correção (origem `access_review`), com o evento de criação e o registro na trilha.
   */
  async complete(auth: RequestAuth, reviewId: string, now: Date = new Date()): Promise<AccessReview> {
    const actor = await this.customerAdmin(auth);
    const db = this.prisma.scoped();
    const row = await db.accessReview.findUnique({ where: { id: reviewId }, select: reviewSelect });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (row.status !== 'in_progress')
      throw new ApiError(HttpStatus.CONFLICT, 'Esta revisão já foi concluída');
    const pending = await db.accessReviewItem.count({ where: { reviewId, decision: null } });
    if (pending > 0) {
      throw new ApiError(
        HttpStatus.CONFLICT,
        pending === 1 ? 'Falta decidir 1 identidade' : `Falta decidir ${pending} identidades`,
      );
    }
    const updated = await db.accessReview.updateMany({
      where: { id: reviewId, status: 'in_progress' },
      data: { status: 'completed', completedAt: now, completedById: actor.id, completedByName: actor.name },
    });
    if (updated.count === 0) throw new ApiError(HttpStatus.CONFLICT, 'Esta revisão já foi concluída');
    // Cada identidade marcada "remover" vira uma ação no plano de correções, na mesma transação da conclusão.
    const removals = await db.accessReviewItem.findMany({
      where: { reviewId, decision: 'remove' },
      select: itemSelect,
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    const actions = await createRemovalActions(db, actor, removals.map(toItem), now);
    const review = await this.get(reviewId);
    this.audit.describe({
      action: 'access_review.complete',
      resourceType: 'access_review',
      resourceId: reviewId,
      before: { status: 'in_progress' },
      after: {
        status: review.status,
        completedAt: review.completedAt,
        total: review.total,
        keep: review.keep,
        remove: review.remove,
        nextDueAt: accessReviewDueAt(now).toISOString(),
        remediationActionIds: actions.map((action) => action.id),
      },
    });
    for (const action of actions) {
      this.audit.also({
        action: 'remediation_action.create',
        resourceType: 'remediation_action',
        resourceId: action.id,
        after: action,
      });
    }
    return review;
  }

  /** Só o administrador do cliente escreve; a equipe da Verax acompanha (403). O nome vem do cadastro, nunca do corpo. */
  private async customerAdmin(auth: RequestAuth): Promise<{ id: string; name: string }> {
    if (auth.role !== 'admin_cliente' || auth.staffAsCustomer === true) {
      throw new ApiError(HttpStatus.FORBIDDEN, ONLY_CUSTOMER_ADMIN);
    }
    const user = await this.prisma
      .scoped()
      .user.findUnique({ where: { id: auth.userId }, select: { name: true } });
    return { id: auth.userId, name: user?.name ?? auth.email };
  }

  private async withItems(row: ReviewRow): Promise<AccessReview> {
    const rows = await this.prisma.scoped().accessReviewItem.findMany({
      where: { reviewId: row.id },
      select: itemSelect,
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    const items = rows.map(toItem);
    return {
      ...toSummary(row, countsOf(rows)),
      gaps: row.gaps.flatMap((value) => {
        const gap = parseAccessReviewGap(value);
        return gap === null ? [] : [gap];
      }),
      items,
    };
  }

  /** O que o produto já leu do cliente da sessão: o inventário, os alertas e o cadastro do painel. */
  private async sources(now: Date): Promise<PrivilegedSources> {
    const db = this.prisma.scoped();
    const rootSince = new Date(now.getTime() - ACCESS_REVIEW_ROOT_USE_DAYS * DAY_MS);
    const grantSince = new Date(now.getTime() - ACCESS_REVIEW_GRANT_DAYS * DAY_MS);
    const [accounts, rootUses, adminGrants, cloudflareGrants, panelAdmins] = await Promise.all([
      db.cloudAccount.findMany({
        where: { status: 'active' },
        select: { accountId: true, provider: true },
        orderBy: { accountId: 'asc' },
      }),
      db.finding.findMany({
        where: { logSource: 'cloudtrail', actorType: 'Root', occurredAt: { gte: rootSince } },
        select: { accountId: true },
        distinct: ['accountId'],
        take: MAX_SOURCE_FINDINGS,
      }),
      db.finding.findMany({
        where: {
          logSource: 'cloudtrail',
          eventName: { in: [...ADMIN_GRANT_EVENTS] },
          occurredAt: { gte: grantSince },
          change: { not: Prisma.AnyNull },
        },
        select: { accountId: true, change: true },
        orderBy: { occurredAt: 'desc' },
        take: MAX_SOURCE_FINDINGS,
      }),
      db.finding.findMany({
        where: { source: 'cloudflare', ruleId: CLOUDFLARE_ADMIN_GRANT_RULE, occurredAt: { gte: grantSince } },
        select: { accountId: true, resource: true },
        orderBy: { occurredAt: 'desc' },
        take: MAX_SOURCE_FINDINGS,
      }),
      db.user.findMany({
        where: { role: 'admin_cliente', status: 'active' },
        select: { name: true, email: true, twoFactorEnabled: true },
        orderBy: { email: 'asc' },
      }),
    ]);
    const awsAccounts = await Promise.all(
      accounts
        .filter((account) => account.provider === 'aws')
        .map(async ({ accountId }) => ({
          accountId,
          snapshot: await db.inventorySnapshot.findFirst({
            where: { accountId },
            select: { root: true, items: true, errors: true, truncated: true },
            orderBy: [{ collectedAt: 'desc' }, { id: 'desc' }],
          }),
        })),
    );
    return {
      awsAccounts,
      rootUsedIn: new Set(rootUses.map((finding) => finding.accountId)),
      adminGrants,
      cloudflareAccounts: accounts.filter((account) => account.provider === 'cloudflare').length,
      cloudflareGrants,
      panelAdmins,
    };
  }
}
