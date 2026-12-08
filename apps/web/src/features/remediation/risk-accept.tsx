import {
  canRemediation,
  type Me,
  RISK_ACCEPTANCE_DEFAULT_MONTHS,
  RISK_ACCEPTANCE_MAX_MONTHS,
  RISK_JUSTIFICATION_MAX,
  type RiskAcceptance,
  type RiskSubject,
} from '@verax/shared';
import { type FormEvent, useId, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { Notice, ToneBadge } from '@/components/ui/status';
import { errorMessage } from '@/lib/errors';
import { formatDueDate } from './labels';
import { useAcceptRisk, useRevokeRiskAcceptance } from './remediation-api';

/** "Aceito até 08/06/2027". */
function acceptedUntil(acceptance: Pick<RiskAcceptance, 'expiresAt'>): string {
  return `Aceito até ${formatDueDate(acceptance.expiresAt.slice(0, 10))}`;
}

export function AcceptedBadge({ acceptance }: { acceptance: Pick<RiskAcceptance, 'expiresAt'> }) {
  return <ToneBadge tone="medium">{acceptedUntil(acceptance)}</ToneBadge>;
}

/**
 * O aceite de risco no detalhe do risco: aceito (até quando, por quem e por quê, com "Revogar" para o administrador do
 * cliente) ou o "Aceitar risco" (só o administrador do cliente: o cliente decide), com a justificativa e a validade.
 */
export function RiskAcceptPanel({
  me,
  subject,
  acceptance,
}: {
  me: Me;
  subject: RiskSubject;
  acceptance: RiskAcceptance | null;
}) {
  const canAccept = canRemediation(me.role, 'acceptRisk');
  const accept = useAcceptRisk();
  const revoke = useRevokeRiskAcceptance();
  const [open, setOpen] = useState(false);
  const [justification, setJustification] = useState('');
  const [months, setMonths] = useState(String(RISK_ACCEPTANCE_DEFAULT_MONTHS));
  const justificationId = useId();
  if (!acceptance && !canAccept) return null;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    accept.mutate(
      { subject, justification, validityMonths: Number(months) },
      { onSuccess: () => setOpen(false) },
    );
  };
  const error = accept.error ?? revoke.error;
  return (
    <section aria-labelledby="risco-aceite" className="space-y-2">
      <h3 id="risco-aceite" className="text-sm font-semibold">
        Aceite de risco
      </h3>
      {acceptance ? (
        <div className="space-y-1 text-sm">
          <AcceptedBadge acceptance={acceptance} />
          <p className="break-words">{acceptance.justification}</p>
          <p className="text-xs text-muted-foreground">Por {acceptance.acceptedBy?.name ?? '—'}</p>
          {canAccept && (
            <Button
              variant="secondary"
              size="sm"
              className="max-sm:min-h-11"
              disabled={revoke.isPending}
              onClick={() => revoke.mutate(acceptance.id)}
            >
              Revogar o aceite
            </Button>
          )}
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
          <SelectField
            label="Validade"
            value={months}
            onChange={setMonths}
            options={Array.from({ length: RISK_ACCEPTANCE_MAX_MONTHS }, (_, index) => ({
              value: String(index + 1),
              label: index === 0 ? '1 mês' : `${index + 1} meses`,
            }))}
          />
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
      {error && (
        <Notice tone="critical" role="alert">
          {errorMessage(error)}
        </Notice>
      )}
    </section>
  );
}
