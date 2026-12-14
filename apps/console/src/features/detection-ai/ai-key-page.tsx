import { useMutation, useQueryClient } from '@tanstack/react-query';
import { type FormEvent, useId, useState } from 'react';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { errorMessage } from '@/lib/errors';
import { formatDateTime } from '@/lib/format';
import { detectionAiApi, useAiKey } from './api';

const INPUT =
  'h-9 w-full rounded-field border border-border-strong bg-surface-raised px-3 font-mono text-sm placeholder:text-subtle-foreground aria-invalid:border-critical';

/**
 * `/ia`: a chave da API da Anthropic da conversa nos casos de uso. Cadastrada aqui, ela vai cifrada ao plano de controle
 * e não volta mais: a tela só mostra os últimos 4 caracteres. Trocar ou remover vale para todos os clientes na hora.
 */
export function AiKeyPage() {
  const query = useAiKey();
  const client = useQueryClient();
  const inputId = useId();
  const [value, setValue] = useState('');
  const [confirmRemove, setConfirmRemove] = useState(false);
  const save = useMutation({
    mutationFn: (apiKey: string) => detectionAiApi.setKey(apiKey),
    onSuccess: (view) => {
      setValue('');
      client.setQueryData(['detection-ai', 'key'], view);
      void client.invalidateQueries({ queryKey: ['detection-ai', 'tenant'] });
    },
  });
  const remove = useMutation({
    mutationFn: () => detectionAiApi.removeKey(),
    onSuccess: () => {
      setConfirmRemove(false);
      void client.invalidateQueries({ queryKey: ['detection-ai'] });
    },
  });

  if (query.isPending) return <LoadingState />;
  if (query.isError) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  const view = query.data;

  function submit(event: FormEvent) {
    event.preventDefault();
    const typed = value.trim();
    if (typed.length > 0) save.mutate(typed);
  }

  return (
    <div className="space-y-4">
      <header className="max-w-3xl space-y-1">
        <h1 className="text-page">IA nos casos de uso e na triagem</h1>
        <p className="text-sm text-muted-foreground">
          A chave da API da Anthropic. Só o plano de controle a usa; o servidor e o painel do cliente nunca a
          recebem.
        </p>
      </header>

      <section aria-labelledby="ia-chave" className="max-w-3xl space-y-3 glass rounded-panel p-5">
        <h2 id="ia-chave" className="text-base font-semibold">
          Chave da API
        </h2>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">Modelo</dt>
          <dd className="font-mono">{view.model}</dd>
          <dt className="text-muted-foreground">Cadastrada</dt>
          <dd>
            {view.key === null ? (
              'nenhuma'
            ) : (
              <>
                <span className="font-mono">…{view.key.hint}</span> em {formatDateTime(view.key.updatedAt)}
              </>
            )}
          </dd>
        </dl>
        {!view.vaultReady && (
          <p role="alert" className="text-sm text-critical">
            O cofre da IA não está configurado no plano de controle (AI_KEY_VAULT_PUBLIC_KEY): não dá para
            cadastrar.
          </p>
        )}
        <form className="space-y-2" onSubmit={submit}>
          <label htmlFor={inputId} className="text-sm font-medium">
            {view.key === null ? 'Cadastrar a chave' : 'Trocar a chave'}
          </label>
          <input
            id={inputId}
            className={INPUT}
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="sk-ant-…"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            aria-invalid={save.isError}
            disabled={!view.vaultReady}
          />
          {save.isError && (
            <p role="alert" className="text-sm text-critical">
              {errorMessage(save.error)}
            </p>
          )}
          <div className="flex gap-2">
            <Button type="submit" disabled={!view.vaultReady || save.isPending || value.trim() === ''}>
              Salvar
            </Button>
            {view.key !== null &&
              (confirmRemove ? (
                <>
                  <Button variant="danger" onClick={() => remove.mutate()} disabled={remove.isPending}>
                    Remover de vez
                  </Button>
                  <Button variant="ghost" onClick={() => setConfirmRemove(false)}>
                    Cancelar
                  </Button>
                </>
              ) : (
                <Button variant="secondary" onClick={() => setConfirmRemove(true)}>
                  Remover
                </Button>
              ))}
          </div>
          {remove.isError && (
            <p role="alert" className="text-sm text-critical">
              {errorMessage(remove.error)}
            </p>
          )}
        </form>
        <p className="text-xs text-muted-foreground">
          Antes de ligar para um cliente, confira se o DPA dele já lista a Anthropic como suboperadora.
        </p>
      </section>
    </div>
  );
}
