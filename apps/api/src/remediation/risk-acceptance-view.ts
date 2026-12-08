import { type RiskAcceptance, riskAcceptanceState, type RiskSubjectKind } from '@verax/shared';
import type { Prisma } from '../generated/prisma/client.js';

export const acceptanceSelect = {
  id: true,
  subjectKind: true,
  subjectId: true,
  subjectLabel: true,
  justification: true,
  acceptedBy: { select: { id: true, name: true } },
  acceptedAt: true,
  expiresAt: true,
  revokedAt: true,
  revokedBy: { select: { id: true, name: true } },
} as const satisfies Prisma.RiskAcceptanceSelect;

export type AcceptanceRow = Prisma.RiskAcceptanceGetPayload<{ select: typeof acceptanceSelect }>;

export function toRiskAcceptance(row: AcceptanceRow, now: Date = new Date()): RiskAcceptance {
  return {
    id: row.id,
    subject: { kind: row.subjectKind, id: row.subjectId, label: row.subjectLabel },
    justification: row.justification,
    acceptedBy: row.acceptedBy,
    acceptedAt: row.acceptedAt.toISOString(),
    expiresAt: row.expiresAt.toISOString(),
    revokedAt: row.revokedAt?.toISOString() ?? null,
    revokedBy: row.revokedBy,
    state: riskAcceptanceState(row, now),
  };
}

/** O filtro dos aceites em vigor num instante: já aceitos, não vencidos e não revogados. */
export function activeAcceptanceWhere(now: Date): Prisma.RiskAcceptanceWhereInput {
  return { acceptedAt: { lte: now }, expiresAt: { gt: now }, revokedAt: null };
}

/**
 * Os aceites em vigor de um tipo de assunto, por id do assunto (para o mapa de riscos e a postura tirarem os aceitos da
 * contagem de pendências). `db` é o escopo do cliente: `prisma.scoped()` numa requisição, `prisma.forTenant(id)` num job.
 */
export async function activeRiskAcceptances(
  db: Prisma.TransactionClient,
  kind: RiskSubjectKind,
  now: Date = new Date(),
): Promise<Map<string, RiskAcceptance>> {
  const rows = await db.riskAcceptance.findMany({
    where: { subjectKind: kind, ...activeAcceptanceWhere(now) },
    select: acceptanceSelect,
    orderBy: [{ expiresAt: 'desc' }, { id: 'asc' }],
    take: 5_000,
  });
  const active = new Map<string, RiskAcceptance>();
  for (const row of rows) {
    if (!active.has(row.subjectId)) active.set(row.subjectId, toRiskAcceptance(row, now));
  }
  return active;
}
