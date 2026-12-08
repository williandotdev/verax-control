import {
  canRemediation,
  type Me,
  REMEDIATION_STATUSES,
  type RemediationAction,
  type RemediationStatus,
} from '@verax/shared';

/** Os status que a sessão pode escolher nesta ação (o atual sempre aparece, para o seletor mostrar onde está). */
export function statusOptions(
  me: Pick<Me, 'role' | 'userId'>,
  action: RemediationAction,
): RemediationStatus[] {
  if (canRemediation(me.role, 'status')) return [...REMEDIATION_STATUSES];
  if (canRemediation(me.role, 'plan')) {
    return action.status === 'cancelled' ? ['cancelled', 'todo'] : [action.status, 'cancelled'];
  }
  if (
    canRemediation(me.role, 'ownStatus') &&
    action.assignee?.id === me.userId &&
    action.status !== 'cancelled'
  ) {
    return ['todo', 'in_progress', 'done'];
  }
  return [];
}
