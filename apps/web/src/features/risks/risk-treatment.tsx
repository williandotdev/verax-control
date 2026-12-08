import {
  canRemediation,
  type Me,
  type Risk,
  RISK_ACCEPTANCE_DEFAULT_MONTHS,
  RISK_ACCEPTANCE_MAX_MONTHS,
  RISK_JUSTIFICATION_MAX,
} from '@verax/shared';
import { type FormEvent, useId, useState } from 'react';
import { Link } from 'react-router';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { Notice, ToneBadge } from '@/components/ui/status';
import { formatDueDate } from '@/features/remediation/labels';
import {
  useAcceptRisk,
  useRemediationActions,
  useRiskAcceptances,
} from '@/features/remediation/remediation-api';
import { DueDate, StatusBadge } from '@/features/remediation/remediation-badges';
import { RemediationCreateForm } from '@/features/remediation/remediation-form';
import { useMe } from '@/features/session/session';
import { errorMessage } from '@/lib/errors';

const MONTH_OPTIONS = Array.from({ length: RISK_ACCEPTANCE_MAX_MONTHS }, (_, index) => ({
  value: String(index + 1),
  label: index === 0 ? '1 mês' : `${index + 1} meses`,
}));

/**
 * O tratamento do risco ligado ao plano de correções. "Mitigar": as correções do risco e o "Criar correção" (a Verax),
 * com o risco como origem. "Aceitar": o aceite do risco (`kind` = `risk`), que o administrador do cliente decide. Num
 * nó sem o plano de correções (404), a seção não aparece.
 */
export function RiskTreatmentLink({ risk }: { risk: Risk }) {
  const { data: me } = useMe();
  if (!me || me.scopeTenantId === null) return null;
  if (risk.treatment === 'mitigate') return <RiskRemediations me={me} risk={risk} />;
  if (risk.treatment === 'accept') return <RiskAcceptance me={me} risk={risk} />;
  return null;
}

function RiskRemediations({ me, risk }: { me: Me; risk: Risk }) {
  const canCreate = canRemediation(me.role, 'plan');
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState(false);
  const actions = useRemediationActions({ originKind: 'risk', originId: risk.id, pageSize: 10 });
  if (actions.isPending || actions.data === null) return null;
  const items = actions.data?.items ?? [];
  if (items.length === 0 && !canCreate) return null;
  const headingId = `correcoes-${risk.id}`;
  return (
    <section aria-labelledby={headingId} className="space-y-2">
      <h3 id={headingId} className="text-sm font-semibold">
        Correções
      </h3>
      {items.length > 0 && (
        <ul className="space-y-1 text-sm">
          {items.map((action) => (
            <li key={action.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <Link to={`/correcoes?correcao=${action.id}`} className="font-medium break-words underline">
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
              origin={{ kind: 'risk', id: risk.id, label: risk.title }}
              defaultTitle={risk.title}
              onDone={() => {
                setCreated(true);
                setCreating(false);
              }}
            />
          </div>
        ) : (
          <Button
            variant="secondary"
            size="sm"
            className="max-sm:min-h-11"
            onClick={() => {
              setCreated(false);
              setCreating(true);
            }}
          >
            Criar correção
          </Button>
        ))}
    </section>
  );
}

function RiskAcceptance({ me, risk }: { me: Me; risk: Risk }) {
  const canAccept = canRemediation(me.role, 'acceptRisk');
  const acceptances = useRiskAcceptances({ kind: 'risk', subjectId: risk.id, state: 'active', pageSize: 1 });
  const accept = useAcceptRisk();
  const [open, setOpen] = useState(false);
  const [justification, setJustification] = useState('');
  const [months, setMonths] = useState(String(RISK_ACCEPTANCE_DEFAULT_MONTHS));
  const justificationId = useId();
  if (acceptances.isPending || acceptances.data === null) return null;
  const current = acceptances.data?.items[0] ?? null;
  if (!current && !canAccept) return null;
  const headingId = `aceite-${risk.id}`;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    accept.mutate(
      {
        subject: { kind: 'risk', id: risk.id, label: risk.title },
        justification,
        validityMonths: Number(months),
      },
      { onSuccess: () => setOpen(false) },
    );
  };
  return (
    <section aria-labelledby={headingId} className="space-y-2">
      <h3 id={headingId} className="text-sm font-semibold">
        Aceite de risco
      </h3>
      {current ? (
        <div className="space-y-1 text-sm">
          <ToneBadge tone="medium">Aceito até {formatDueDate(current.expiresAt.slice(0, 10))}</ToneBadge>
          <p className="break-words">{current.justification}</p>
          <p className="text-xs text-muted-foreground">
            Por {current.acceptedBy?.name ?? '—'}. A revogação fica em{' '}
            <Link to="/correcoes" className="underline">
              Correções
            </Link>
            .
          </p>
        </div>
      ) : open ? (
        <form className="space-y-3 rounded-md border p-3" onSubmit={submit}>
          <div className="space-y-1">
            <label htmlFor={justificationId} className="text-sm font-medium">
              Justificativa
            </label>
            <Textarea
              id={justificationId}
              required
              maxLength={RISK_JUSTIFICATION_MAX}
              value={justification}
              onChange={(event) => setJustification(event.target.value.replace(/\s*\n\s*/g, ' '))}
            />
          </div>
          <SelectField label="Validade" value={months} onChange={setMonths} options={MONTH_OPTIONS} />
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={accept.isPending || justification.trim() === ''}>
              {accept.isPending ? 'Aceitando…' : 'Aceitar o risco'}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              Voltar
            </Button>
          </div>
        </form>
      ) : (
        <Button variant="secondary" size="sm" className="max-sm:min-h-11" onClick={() => setOpen(true)}>
          Aceitar risco
        </Button>
      )}
      {accept.error && (
        <Notice tone="critical" role="alert">
          {errorMessage(accept.error)}
        </Notice>
      )}
    </section>
  );
}
