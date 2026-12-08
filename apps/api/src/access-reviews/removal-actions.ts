import {
  ACCESS_IDENTITY_KIND_LABELS,
  type AccessReason,
  type AccessReviewItem,
  REMEDIATION_DESCRIPTION_MAX,
  REMEDIATION_LABEL_MAX,
  REMEDIATION_TITLE_MAX,
  type RemediationAction,
  type RemediationPriority,
  remediationToday,
} from '@verax/shared';
import type { Prisma } from '../generated/prisma/client.js';
import { addDays, changesOf, toDateColumn } from '../remediation/remediation-rules.js';
import { actionSelect, toRemediationAction, trackedFields } from '../remediation/remediation.service.js';

/** Prazo da ação "Remover acesso", em dias depois da conclusão da revisão (o mesmo do formulário de ação nova). */
export const ACCESS_REMOVAL_DUE_DAYS = 30;

/** Concessões de administrador: a remoção é prioridade alta, como a da root. */
const HIGH_PRIORITY_REASONS: ReadonlySet<AccessReason> = new Set(['admin_granted', 'iam_full_granted']);

/** O que a ação precisa da identidade marcada para remover. */
export type RemovalItem = Pick<
  AccessReviewItem,
  'id' | 'kind' | 'accountId' | 'identifier' | 'label' | 'reasons' | 'justification'
>;

/** Os campos da ação de correção de uma identidade, antes de gravar. `dueDate` em `AAAA-MM-DD` (Brasília). */
export interface RemovalActionData {
  title: string;
  description: string;
  priority: RemediationPriority;
  originKind: 'access_review';
  originId: string;
  originLabel: string;
  dueDate: string;
  targetMonth: string;
}

/** Quem concluiu a revisão (o administrador do cliente): o autor da ação e do primeiro evento do histórico. */
export interface RemovalActor {
  id: string;
  name: string;
}

function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/** A root da AWS e quem recebeu administrador ou IAM total: alta. As demais: média. */
export function removalPriority(item: Pick<RemovalItem, 'kind' | 'reasons'>): RemediationPriority {
  return item.kind === 'aws_root' || item.reasons.some((reason) => HIGH_PRIORITY_REASONS.has(reason))
    ? 'high'
    : 'medium';
}

/**
 * A ação de correção de uma identidade marcada "remover": título "Remover acesso: …", a origem na revisão de acessos
 * (o id da identidade), prazo de {@link ACCESS_REMOVAL_DUE_DAYS} dias a partir de hoje em Brasília e o mês do prazo.
 */
export function removalActionData(item: RemovalItem, now: Date): RemovalActionData {
  const kind = ACCESS_IDENTITY_KIND_LABELS[item.kind];
  const account = item.accountId ? ` (conta ${item.accountId})` : '';
  const note = item.justification ? ` Nota: ${item.justification}` : '';
  const dueDate = addDays(remediationToday(now), ACCESS_REMOVAL_DUE_DAYS);
  return {
    title: clip(`Remover acesso: ${item.label}`, REMEDIATION_TITLE_MAX),
    description: clip(
      `${kind} ${item.identifier}${account}, marcado para remover na revisão de acessos.${note}`,
      REMEDIATION_DESCRIPTION_MAX,
    ),
    priority: removalPriority(item),
    originKind: 'access_review',
    originId: item.id,
    originLabel: clip(`${kind}: ${item.label}`, REMEDIATION_LABEL_MAX),
    dueDate,
    targetMonth: dueDate.slice(0, 7),
  };
}

/**
 * Grava uma ação de correção (com o evento `created` no histórico) para cada identidade marcada "remover". Recebe o
 * cliente do banco já no escopo; na conclusão da revisão é a transação da requisição, junto com a auditoria: ou tudo é
 * gravado, ou nada. Uma por vez, na ordem das identidades (a transação usa uma conexão só).
 */
export async function createRemovalActions(
  db: Prisma.TransactionClient,
  actor: RemovalActor,
  items: readonly RemovalItem[],
  now: Date,
): Promise<RemediationAction[]> {
  const today = remediationToday(now);
  const actions: RemediationAction[] = [];
  for (const item of items) {
    const data = removalActionData(item, now);
    const row = await db.remediationAction.create({
      data: {
        ...data,
        dueDate: toDateColumn(data.dueDate),
        createdById: actor.id,
      } as Prisma.RemediationActionUncheckedCreateInput,
      select: actionSelect,
    });
    const changes: Prisma.InputJsonValue = changesOf({}, trackedFields(row));
    await db.remediationEvent.create({
      data: {
        actionId: row.id,
        actorId: actor.id,
        actorName: actor.name,
        kind: 'created',
        changes,
        note: null,
      } as Prisma.RemediationEventUncheckedCreateInput,
    });
    actions.push(toRemediationAction(row, today));
  }
  return actions;
}
