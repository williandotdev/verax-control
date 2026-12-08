import type { WafBlockPreview } from '@verax/shared';
import { CircleCheck, CircleX, ShieldBan } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice } from '@/components/ui/status';
import { errorMessage } from '@/lib/errors';
import { formatRelative } from '@/lib/format';
import { WAF_GUARD_LABELS, WAF_STEP_LABELS } from './labels';
import { useCreateWafBlock, useWafBlockPreview } from './waf-blocking-api';

function durationText(minutes: number): string {
  if (minutes < 60) return `${minutes} minutos`;
  if (minutes < 24 * 60) return `${minutes / 60} hora${minutes === 60 ? '' : 's'}`;
  return `${minutes / (24 * 60)} dia${minutes === 24 * 60 ? '' : 's'}`;
}

function GuardList({ preview }: { preview: WafBlockPreview }) {
  return (
    <ul className="space-y-1 text-sm" aria-label="Travas do bloqueio">
      {preview.guards.map((guard) => (
        <li key={guard.guard} className="flex items-start gap-2">
          {guard.ok ? (
            <CircleCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-ok" />
          ) : (
            <CircleX aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" />
          )}
          <span>
            <span className="sr-only">{guard.ok ? 'Passou: ' : 'Falhou: '}</span>
            {WAF_GUARD_LABELS[guard.guard]}
            {guard.detail && <span className="block text-xs text-muted-foreground">{guard.detail}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * "Bloquear IP" no detalhe do alerta (degraus 1 e 2): mostra o degrau, o prazo e as travas, e pede a confirmação. Só
 * aparece com o recurso ligado no servidor e um IP único no alerta; o IP que já está numa lista do cliente mostra a
 * lista e não age. Quem aprova é o administrador (do cliente ou da Verax); a API confere de novo.
 */
export function WafBlockAction({ findingId, ip }: { findingId: string; ip: string | null }) {
  const preview = useWafBlockPreview(findingId, ip !== null);
  const create = useCreateWafBlock(findingId);
  const [open, setOpen] = useState(false);
  const [confirmShared, setConfirmShared] = useState(false);
  const data = preview.data;
  if (ip === null || data === null || data === undefined || !data.available) return null;
  if (data.alreadyBlockedBy !== null) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="bloqueio-waf">
        Já bloqueado por {data.alreadyBlockedBy.listName} desde {formatRelative(data.alreadyBlockedBy.since)}:
        a Verax não age.
      </p>
    );
  }
  if (data.veraxBlockId !== null) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="bloqueio-waf">
        Já está na lista da Verax.{' '}
        <Link className="underline" to="/bloqueios?verax=1">
          Ver em Bloqueios
        </Link>
      </p>
    );
  }
  const steps = data.rules.filter((rule) => rule.mode === 'block');
  const failing = data.guards.filter((guard) => !guard.ok && guard.guard !== 'not_shared');
  const ready = failing.length === 0 && (!data.shared.suspected || confirmShared);
  return (
    <div data-testid="bloqueio-waf">
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)} disabled={!data.canApprove}>
        <ShieldBan aria-hidden />
        Bloquear IP
      </Button>
      {!data.canApprove && (
        <p className="mt-1 text-xs text-muted-foreground">Só o administrador aprova um bloqueio.</p>
      )}
      <ConfirmDialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) setConfirmShared(false);
        }}
        title={`Bloquear ${data.ip ?? ip} no WAF`}
        description={`A Verax põe o IP na lista dela por ${durationText(data.durationMinutes)}${data.previousBlocks > 0 ? ` (${data.previousBlocks + 1}ª vez em 30 dias)` : ''} e tira sozinha no fim do prazo. Dá para desfazer a qualquer momento em Bloqueios.`}
        confirmLabel="Aprovar o bloqueio"
        busyLabel="Aprovando…"
        busy={create.isPending}
        error={create.error ? errorMessage(create.error) : null}
        onConfirm={() =>
          create.mutate(
            { confirmShared },
            {
              onSuccess: () => setOpen(false),
            },
          )
        }
        confirmDisabled={!ready}
      >
        <div className="space-y-3">
          {steps.length === 0 ? (
            <Notice tone="medium" title="Nenhuma regra usa a lista da Verax">
              <p>
                Crie a regra na Web ACL (em Bloqueios, "Como ligar"). Sem ela, o IP não seria contado nem
                barrado.
              </p>
            </Notice>
          ) : (
            steps.map((rule) => (
              <Notice
                key={`${rule.webAclName}-${rule.ruleName}`}
                tone={rule.allowRulesAfter.length > 0 ? 'high' : 'low'}
                title={`Degrau atual na ${rule.webAclName}: ${rule.step ? WAF_STEP_LABELS[rule.step] : 'sem ação'}`}
              >
                {rule.allowRulesAfter.length > 0 && (
                  <p>
                    A regra {rule.ruleName} vem antes da liberação {rule.allowRulesAfter.join(', ')}: mova-a
                    para depois dela, ou um IP liberado seria barrado.
                  </p>
                )}
              </Notice>
            ))
          )}
          <GuardList preview={data} />
          {data.shared.suspected && (
            <label className="flex items-start gap-2 rounded-field border p-2 text-sm">
              <input
                type="checkbox"
                className="mt-1"
                checked={confirmShared}
                onChange={(event) => setConfirmShared(event.target.checked)}
              />
              <span>
                Este IP parece compartilhado ({data.shared.reasons.join('; ')}). Confirmo o bloqueio por 15
                minutos, sabendo que outras pessoas atrás dele também ficam de fora.
              </span>
            </label>
          )}
        </div>
      </ConfirmDialog>
    </div>
  );
}
