import { canRemediation, type Me, type RemediationAction, type RemediationStatus } from '@verax/shared';
import { useState } from 'react';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { SelectField } from '@/components/ui/select-field';
import { Notice } from '@/components/ui/status';
import { errorMessage } from '@/lib/errors';
import { formatTimestamp } from '@/lib/format';
import {
  CHANGE_FIELD_LABELS,
  describeChangeValue,
  formatMonth,
  ORIGIN_LABELS,
  STATUS_LABELS,
} from './labels';
import {
  useAssignRemediationAction,
  useRemediationAction,
  useRemediationAssignees,
  useRemediationStatus,
} from './remediation-api';
import { DueDate, PriorityBadge, StatusBadge } from './remediation-badges';
import { RemediationEditForm } from './remediation-form';
import { statusOptions } from './status-options';

/** O detalhe de uma ação: os dados, o que a sessão pode mudar e o histórico. */
export function RemediationDetail({ id, me }: { id: string; me: Me }) {
  const detail = useRemediationAction(id);
  const [editing, setEditing] = useState(false);
  if (detail.isError) return <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />;
  if (!detail.data) return <LoadingState rows={4} label="Carregando a correção" />;
  const action = detail.data;
  if (editing) return <RemediationEditForm action={action} onDone={() => setEditing(false)} />;
  return (
    <div className="space-y-5">
      <p className="text-base font-semibold break-words">{action.title}</p>
      <div className="flex flex-wrap items-center gap-3">
        <PriorityBadge priority={action.priority} />
        <StatusBadge action={action} />
      </div>
      {action.description && <p className="text-sm">{action.description}</p>}
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
        <dt className="text-muted-foreground">Prazo</dt>
        <dd>
          <DueDate action={action} />
        </dd>
        <dt className="text-muted-foreground">Mês do plano</dt>
        <dd>{formatMonth(action.targetMonth)}</dd>
        <dt className="text-muted-foreground">Origem</dt>
        <dd className="break-words">
          {ORIGIN_LABELS[action.origin.kind]}
          {action.origin.label && `: ${action.origin.label}`}
        </dd>
        <dt className="text-muted-foreground">Responsável</dt>
        <dd>{action.assignee?.name ?? 'Sem responsável'}</dd>
        {action.completedAt && (
          <>
            <dt className="text-muted-foreground">Feita em</dt>
            <dd>{formatTimestamp(action.completedAt)}</dd>
          </>
        )}
      </dl>
      <Controls me={me} action={action} onEdit={() => setEditing(true)} />
      <section aria-labelledby="correcao-historico" className="space-y-2">
        <h3 id="correcao-historico" className="text-sm font-semibold">
          Histórico
        </h3>
        <ol className="space-y-2 text-sm">
          {action.history.map((event) => (
            <li key={event.id} className="rounded-md border p-2">
              <p className="text-xs text-muted-foreground">
                {formatTimestamp(event.at)} · {event.actor?.name ?? 'Sistema'}
              </p>
              {event.kind === 'created' ? (
                <p>Criou a correção.</p>
              ) : (
                <ul className="list-disc pl-5">
                  {event.changes.map((change) => (
                    <li key={change.field} className="break-words">
                      {CHANGE_FIELD_LABELS[change.field]}: {describeChangeValue(change.field, change.from)} →{' '}
                      {describeChangeValue(change.field, change.to)}
                    </li>
                  ))}
                </ul>
              )}
              {event.note && <p className="mt-1 break-words italic">{event.note}</p>}
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}

function Controls({ me, action, onEdit }: { me: Me; action: RemediationAction; onEdit: () => void }) {
  const canAssign = canRemediation(me.role, 'assign');
  const canPlan = canRemediation(me.role, 'plan');
  const statuses = statusOptions(me, action);
  const assignees = useRemediationAssignees(canAssign);
  const assign = useAssignRemediationAction(action.id);
  const status = useRemediationStatus(action.id);
  const error = assign.error ?? status.error;
  if (!canAssign && !canPlan && statuses.length === 0) return null;
  return (
    <section aria-label="Atualizar" className="space-y-3 rounded-md border p-3">
      {canAssign && (
        <SelectField
          label="Responsável"
          value={action.assignee?.id ?? ''}
          onChange={(value) => assign.mutate(value === '' ? null : value)}
          options={[
            { value: '', label: 'Sem responsável' },
            ...(assignees.data?.items ?? (action.assignee ? [action.assignee] : [])).map((user) => ({
              value: user.id,
              label: user.name,
            })),
          ]}
        />
      )}
      {statuses.length > 0 && (
        <SelectField
          label="Status"
          value={action.status}
          onChange={(value) => {
            if (value !== action.status) status.mutate({ status: value as RemediationStatus });
          }}
          options={[...new Set<RemediationStatus>([action.status, ...statuses])].map((value) => ({
            value,
            label: STATUS_LABELS[value],
          }))}
        />
      )}
      {canPlan && (
        <Button variant="secondary" size="sm" onClick={onEdit}>
          Editar prioridade e prazo
        </Button>
      )}
      {error && (
        <Notice tone="critical" role="alert">
          {errorMessage(error)}
        </Notice>
      )}
    </section>
  );
}
