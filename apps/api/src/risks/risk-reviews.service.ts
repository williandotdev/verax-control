import { Injectable } from '@nestjs/common';
import {
  type RiskReview,
  type RiskReviewChange,
  type RiskReviewCreate,
  type RiskReviewList,
  type RiskReviewStatus,
  type RiskSnapshot,
  RISK_LIMIT,
  RISK_REVIEW_HISTORY_LIMIT,
  riskReviewChanges,
  riskReviewChangeSchema,
  riskReviewStatus,
  riskSnapshotSchema,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { jsonValue } from './json-value.js';

const reviewSelect = {
  id: true,
  reviewedAt: true,
  note: true,
  riskCount: true,
  changes: true,
  reviewedBy: { select: { name: true } },
} as const satisfies Prisma.RiskReviewSelect;

type ReviewRow = Prisma.RiskReviewGetPayload<{ select: typeof reviewSelect }>;

/** O JSON gravado, conferido de novo pelo contrato: o item fora do formato fica de fora. */
function parsedList<T>(value: Prisma.JsonValue, parse: (item: unknown) => T | null): T[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    const parsed = parse(item);
    return parsed === null ? [] : [parsed];
  });
}

const changesOf = (value: Prisma.JsonValue): RiskReviewChange[] =>
  parsedList(value, (item) => riskReviewChangeSchema.safeParse(item).data ?? null).slice(0, RISK_LIMIT * 2);

const snapshotOf = (value: Prisma.JsonValue): RiskSnapshot[] =>
  parsedList(value, (item) => riskSnapshotSchema.safeParse(item).data ?? null);

function toReview(row: ReviewRow): RiskReview {
  return {
    id: row.id,
    reviewedAt: row.reviewedAt.toISOString(),
    reviewedBy: row.reviewedBy.name,
    note: row.note,
    riskCount: row.riskCount,
    changes: changesOf(row.changes),
  };
}

/**
 * A revisão trimestral do mapa de riscos ("a cada trimestre, revisão do mapa de riscos"). A equipe da Verax registra a
 * revisão: a data, quem revisou, uma observação e o que mudou desde a revisão anterior, calculado do retrato do mapa
 * guardado em cada uma. Passados 90 dias da última (ou do primeiro risco, sem revisão), a revisão vence.
 */
@Injectable()
export class RiskReviewsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  async list(now = new Date()): Promise<RiskReviewList> {
    const rows = await this.prisma.scoped().riskReview.findMany({
      select: reviewSelect,
      orderBy: [{ reviewedAt: 'desc' }, { id: 'desc' }],
      take: RISK_REVIEW_HISTORY_LIMIT,
    });
    return { items: rows.map(toReview), status: await this.status(now) };
  }

  /** A situação da revisão do cliente da sessão (o aviso de "revisão vencida" e o relatório executivo). */
  async status(now = new Date()): Promise<RiskReviewStatus> {
    const db = this.prisma.scoped();
    const [last, first] = await Promise.all([
      db.riskReview.findFirst({
        select: { reviewedAt: true },
        orderBy: [{ reviewedAt: 'desc' }, { id: 'desc' }],
      }),
      db.risk.findFirst({ select: { createdAt: true }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] }),
    ]);
    return riskReviewStatus(last?.reviewedAt ?? null, first?.createdAt ?? null, now);
  }

  async create(auth: RequestAuth, input: RiskReviewCreate): Promise<RiskReview> {
    const db = this.prisma.scoped();
    const [risks, previous] = await Promise.all([
      db.risk.findMany({
        select: {
          id: true,
          title: true,
          probability: true,
          impact: true,
          owner: true,
          treatment: true,
          status: true,
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: RISK_LIMIT,
      }),
      db.riskReview.findFirst({
        select: { snapshot: true },
        orderBy: [{ reviewedAt: 'desc' }, { id: 'desc' }],
      }),
    ]);
    const snapshot = snapshotOf(risks);
    const changes = riskReviewChanges(previous ? snapshotOf(previous.snapshot) : [], snapshot);
    const row = await db.riskReview.create({
      data: {
        // Quem revisou vem da sessão, nunca do corpo.
        reviewedById: auth.userId,
        note: input.note?.trim() ? input.note.trim() : null,
        riskCount: snapshot.length,
        changes: jsonValue(changes),
        snapshot: jsonValue(snapshot),
      } as Prisma.RiskReviewUncheckedCreateInput,
      select: reviewSelect,
    });
    const review = toReview(row);
    this.audit.describe({
      action: 'risk_review.create',
      resourceType: 'risk',
      resourceId: review.id,
      after: { reviewId: review.id, note: review.note, riskCount: review.riskCount, changes: changes.length },
    });
    return review;
  }
}
