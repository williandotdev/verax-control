import type { RemediationAction, RemediationPriority } from '@verax/shared';
import { ToneBadge } from '@/components/ui/status';
import { cn } from '@/lib/cn';
import { formatDueDate, PRIORITY_LABELS, STATUS_LABELS, STATUS_TONES } from './labels';

export function PriorityBadge({ priority }: { priority: RemediationPriority }) {
  return <ToneBadge tone={priority}>{PRIORITY_LABELS[priority]}</ToneBadge>;
}

export function StatusBadge({ action }: { action: Pick<RemediationAction, 'status' | 'overdue'> }) {
  if (action.overdue) return <ToneBadge tone="critical">Atrasada</ToneBadge>;
  return <ToneBadge tone={STATUS_TONES[action.status]}>{STATUS_LABELS[action.status]}</ToneBadge>;
}

/** O prazo, destacado quando a ação está atrasada (o texto diz, a cor só reforça). */
export function DueDate({ action }: { action: Pick<RemediationAction, 'dueDate' | 'overdue'> }) {
  return (
    <span
      className={cn('whitespace-nowrap tabular-nums', action.overdue && 'font-semibold text-critical-text')}
    >
      {formatDueDate(action.dueDate)}
    </span>
  );
}
