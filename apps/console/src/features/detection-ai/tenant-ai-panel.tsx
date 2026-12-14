import { useMutation, useQueryClient } from '@tanstack/react-query';
import { type FormEvent, useId, useState } from 'react';
import { Link } from 'react-router';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { errorMessage } from '@/lib/errors';
import { detectionAiApi, formatUsd, type TenantAiView, useTenantAi } from './api';

const INPUT =
  'h-9 w-32 rounded-field border border-border-strong bg-surface-raised px-3 text-sm aria-invalid:border-critical';

function LimitForm({ tenantId, view }: { tenantId: string; view: TenantAiView }) {
  const client = useQueryClient();
  const enabledId = useId();
  const limitId = useId();
  const [enabled, setEnabled] = useState(view.enabled);
  const [limit, setLimit] = useState(String(view.monthlyLimitUsd));
  const save = useMutation({
    mutationFn: () =>
      detectionAiApi.setTenant(tenantId, { enabled, monthlyLimitUsd: Number(limit.replace(',', '.')) }),
    onSuccess: (next) => client.setQueryData(['detection-ai', 'tenant', tenantId], next),
  });
  const parsed = Number(limit.replace(',', '.'));
  const invalid = !Number.isFinite(parsed) || parsed < 1 || parsed > 5000;
  const changed = enabled !== view.enabled || parsed !== view.monthlyLimitUsd;

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!invalid) save.mutate();
  }

  return (
    <form className="space-y-2" onSubmit={submit}>
      <div className="flex flex-wrap items-center gap-4">
        <label htmlFor={enabledId} className="flex items-center gap-2 text-sm">
          <input
            id={enabledId}
            type="checkbox"
            checked={enabled}
            onChange={(event) => setEnabled(event.target.checked)}
          />
          Ligada para este cliente
        </label>
        <label htmlFor={limitId} className="flex items-center gap-2 text-sm">
          Limite do mês (US$)
          <input
            id={limitId}
            className={INPUT}
            inputMode="decimal"
            value={limit}
            onChange={(event) => setLimit(event.target.value)}
            aria-invalid={invalid}
          />
        </label>
        <Button type="submit" size="sm" disabled={invalid || !changed || save.isPending}>
          Salvar
        </Button>
      </div>
      {invalid && <p className="text-xs text-critical">De US$ 1 a US$ 5.000, com até dois decimais.</p>}
      {save.isError && (
        <p role="alert" className="text-sm text-critical">
          {errorMessage(save.error)}
        </p>
      )}
    </form>
  );
}

/**
 * A IA nos casos de uso e na triagem deste cliente: desligada por padrão. Ligada, o servidor do cliente recebe na próxima
 * sincronização (até uns 5 minutos) o acesso à conversa, e o plano de controle recusa a próxima conversa quando o gasto
 * do mês passa do limite.
 */
export function TenantAiPanel({ tenantId }: { tenantId: string }) {
  const query = useTenantAi(tenantId);
  if (query.isPending) return <LoadingState />;
  if (query.isError) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  const view = query.data;
  return (
    <div className="space-y-3">
      <p className="text-sm">
        Gasto em {view.month}: <strong>{formatUsd(view.spentUsd)}</strong> de{' '}
        {formatUsd(view.monthlyLimitUsd)} ({view.responses} {view.responses === 1 ? 'resposta' : 'respostas'})
        {view.limitReached && <span className="ml-2 text-critical">limite atingido</span>}
      </p>
      {!view.keyConfigured && (
        <p className="text-sm text-warning">
          Nenhuma chave da API cadastrada: a IA não responde para ninguém. <Link to="/ia">Cadastrar</Link>
        </p>
      )}
      <LimitForm
        key={`${String(view.enabled)}-${String(view.monthlyLimitUsd)}`}
        tenantId={tenantId}
        view={view}
      />
      <p className="text-xs text-muted-foreground">
        Antes de ligar, confira se o DPA do cliente já lista a Anthropic como suboperadora.
      </p>
    </div>
  );
}
