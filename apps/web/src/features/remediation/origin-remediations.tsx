import { canRemediation, type Me, type RemediationOriginInput } from '@verax/shared';
import { useState } from 'react';
import { Link } from 'react-router';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/status';
import { useRemediationActions } from './remediation-api';
import { DueDate, StatusBadge } from './remediation-badges';
import { RemediationCreateForm } from './remediation-form';

/**
 * As correções de uma origem (o achado da postura, o incidente), no detalhe dela: as que já existem, com o status e o
 * prazo, e o "Criar correção" para a Verax, já com a origem ligada. Num nó de antes (404), a seção não aparece.
 */
export function OriginRemediations({
  me,
  origin,
  defaultTitle,
}: {
  me: Me;
  origin: Required<Pick<RemediationOriginInput, 'kind' | 'id'>> & Pick<RemediationOriginInput, 'label'>;
  defaultTitle: string;
}) {
  const canCreate = canRemediation(me.role, 'plan');
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const actions = useRemediationActions(
    { originKind: origin.kind, originId: origin.id, pageSize: 10 },
    me.scopeTenantId !== null,
  );
  if (actions.data === null) return null;
  const items = actions.data?.items ?? [];
  if (items.length === 0 && !canCreate) return null;
  return (
    <section aria-labelledby="origem-correcoes" className="space-y-2">
      <h3 id="origem-correcoes" className="text-sm font-semibold">
        Correções
      </h3>
      {items.length > 0 && (
        <ul className="space-y-1 text-sm">
          {items.map((action) => (
            <li key={action.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <Link to={`/correcoes?correcao=${action.id}`} className="font-medium underline">
                {action.title}
              </Link>
              <StatusBadge action={action} />
              <span className="text-xs text-muted-foreground">
                até <DueDate action={action} />
              </span>
            </li>
          ))}
        </ul>
      )}
      {created && (
        <Notice tone="ok" role="status">
          Correção criada. Ela aparece em Correções.
        </Notice>
      )}
      {canCreate &&
        (creating ? (
          <div className="rounded-md border p-3">
            <RemediationCreateForm
              origin={origin}
              defaultTitle={defaultTitle}
              onDone={(action) => {
                setCreated(action.id);
                setCreating(false);
              }}
            />
          </div>
        ) : (
          <Button variant="secondary" size="sm" className="max-sm:min-h-11" onClick={() => setCreating(true)}>
            Criar correção
          </Button>
        ))}
    </section>
  );
}
