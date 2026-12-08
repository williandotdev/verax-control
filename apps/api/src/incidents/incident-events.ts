import {
  type IncidentChange,
  incidentChangeSchema,
  type IncidentEvent,
  type StoredIncidentEventKind,
} from '@verax/shared';
import { z } from 'zod';
import type { Prisma } from '../generated/prisma/client.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';

/**
 * Gravação do histórico do incidente (08/12/2026, `IncidentEvent`; o contrato em `@verax/shared`,
 * `incident-history.ts`). Quem muda o incidente grava o evento na mesma transação: a pessoa pelo escopo da sessão
 * (`IncidentsService`, `IncidentHistoryService`) e a triagem em massa pelo escopo do cliente da operação
 * (`cases/triage-engine.ts`). Só acrescenta: nenhum caminho edita ou apaga evento, fora a soma dos lotes de uma operação.
 */

/** As colunas que o histórico lê. */
export const incidentEventSelect = {
  id: true,
  kind: true,
  createdAt: true,
  actorId: true,
  actorName: true,
  changes: true,
  note: true,
  findingCount: true,
  triageOpId: true,
} as const satisfies Prisma.IncidentEventSelect;

export type IncidentEventRow = Prisma.IncidentEventGetPayload<{ select: typeof incidentEventSelect }>;

const changesSchema = z.array(incidentChangeSchema).max(2);

/** O evento gravado como a rota devolve (o tipo, o CHECK da tabela garante; as mudanças fora do contrato saem vazias). */
export function toIncidentEvent(row: IncidentEventRow): IncidentEvent {
  return {
    id: row.id,
    kind: row.kind as StoredIncidentEventKind,
    at: row.createdAt.toISOString(),
    actor: row.actorId === null ? null : { id: row.actorId, name: row.actorName ?? 'Pessoa removida' },
    changes: changesSchema.catch([]).parse(row.changes),
    note: row.note,
    findingCount: row.findingCount,
    bulk: row.triageOpId !== null,
    derived: false,
  };
}

export interface NewIncidentEvent {
  incidentId: string;
  kind: StoredIncidentEventKind;
  /** Quem fez (a sessão, ou quem pediu a triagem em massa); `null`: o sistema. */
  actorId: string | null;
  changes?: IncidentChange[];
  note?: string | null;
  findingCount?: number | null;
  triageOpId?: string | null;
}

/**
 * O nome de quem agiu, gravado com o evento. A leitura é fora do escopo do cliente: a equipe da Verax não é pessoa do
 * cliente (`db` é o cliente base ou a transação da requisição, nunca o escopo).
 */
async function actorName(db: Prisma.TransactionClient, actorId: string | null): Promise<string | null> {
  if (actorId === null) return null;
  const user = await db.user.findUnique({ where: { id: actorId }, select: { name: true } });
  return user?.name ?? null;
}

/**
 * Grava um evento no histórico do incidente. `scoped` é o escopo do cliente do incidente (o `tenantId` vem dele); `db`, o
 * cliente sem escopo da mesma transação, só para o nome de quem agiu.
 */
export async function recordIncidentEvent(
  scoped: Prisma.TransactionClient,
  db: Prisma.TransactionClient,
  event: NewIncidentEvent,
): Promise<IncidentEventRow> {
  const changes: Prisma.InputJsonValue = event.changes ?? [];
  return scoped.incidentEvent.create({
    data: {
      incidentId: event.incidentId,
      kind: event.kind,
      actorId: event.actorId,
      actorName: await actorName(db, event.actorId),
      changes,
      note: event.note ?? null,
      findingCount: event.findingCount ?? null,
      triageOpId: event.triageOpId ?? null,
    } as Prisma.IncidentEventUncheckedCreateInput,
    select: incidentEventSelect,
  });
}

/**
 * Os alertas que um lote da triagem em massa pôs no incidente ou tirou dele: um evento por operação e tipo, com os lotes
 * somados (o lote tem o lock da operação, então dois lotes da mesma operação nunca somam ao mesmo tempo). Quem fez é
 * quem pediu a operação.
 */
export async function recordBulkFindings(
  tx: Prisma.TransactionClient,
  input: {
    tenantId: string;
    incidentId: string;
    operationId: string;
    actorId: string | null;
    kind: 'findings_added' | 'findings_removed';
    count: number;
  },
): Promise<void> {
  if (input.count <= 0) return;
  const scoped = scopeToTenant(tx, input.tenantId);
  const summed = await scoped.incidentEvent.updateMany({
    where: { triageOpId: input.operationId, kind: input.kind, incidentId: input.incidentId },
    data: { findingCount: { increment: input.count } },
  });
  if (summed.count > 0) return;
  await recordIncidentEvent(scoped, tx, {
    incidentId: input.incidentId,
    kind: input.kind,
    actorId: input.actorId,
    findingCount: input.count,
    triageOpId: input.operationId,
  });
}
