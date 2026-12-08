import type { ComponentProps, ReactNode } from 'react';
import { useId, useState } from 'react';
import { EmptyState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Explainer } from '@/components/ui/explainer';
import { Textarea } from '@/components/ui/field';
import { useMe } from '@/features/session/session';
import { errorMessage } from '@/lib/errors';

/**
 * Moldura das telas de cadastro: título, uma linha curta e o botão principal. O que explica mais vai para "Como funciona",
 * fechado ao lado da linha.
 */
export function AdminShell({
  title,
  description,
  details,
  action,
  needsTenant = true,
  children,
}: {
  title: string;
  description: string;
  /** A explicação longa, em "Como funciona" (fechado). */
  details?: ReactNode;
  action?: ReactNode;
  /** Os cadastros do cliente pedem o cliente da sessão; o de clientes, não. */
  needsTenant?: boolean;
  children: ReactNode;
}) {
  const { data: me } = useMe();
  const missingTenant = needsTenant && me !== undefined && me.scopeTenantId === null;
  return (
    <section className="space-y-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-page">{title}</h1>
          <p className="max-w-3xl text-sm text-muted-foreground">{description}</p>
          {details !== undefined && <Explainer about={title}>{details}</Explainer>}
        </div>
        {!missingTenant && action}
      </header>
      {missingTenant ? (
        <EmptyState
          title="Escolha um cliente"
          description="Este cadastro é de um cliente por vez. Escolha um no seletor do topo."
        />
      ) : (
        children
      )}
    </section>
  );
}

/** Seletor nativo com rótulo e erro ligados ao campo. */
export function SelectInput({
  label,
  error,
  options,
  className,
  ...props
}: Omit<ComponentProps<'select'>, 'id'> & {
  label: string;
  error?: string;
  /** `disabled`: a opção aparece, mas não pode ser escolhida (por exemplo, já usada em outra linha). */
  options: readonly { value: string; label: string; disabled?: boolean }[];
}) {
  const id = useId();
  return (
    <div className={className ? `space-y-1 ${className}` : 'space-y-1'}>
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <select
        id={id}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-erro` : undefined}
        className="h-10 w-full rounded-field border border-border-strong bg-surface-raised px-3 text-sm aria-invalid:border-critical"
        {...props}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value} disabled={option.disabled}>
            {option.label}
          </option>
        ))}
      </select>
      {error && (
        <p id={`${id}-erro`} className="text-xs text-critical-text">
          {error}
        </p>
      )}
    </div>
  );
}

/** Área de texto com rótulo e erro ligados ao campo. */
export function TextAreaField({
  label,
  error,
  hint,
  ...props
}: Omit<ComponentProps<'textarea'>, 'id'> & { label: string; error?: string; hint?: string }) {
  const id = useId();
  const described = [hint ? `${id}-dica` : undefined, error ? `${id}-erro` : undefined]
    .filter(Boolean)
    .join(' ');
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <Textarea
        id={id}
        aria-invalid={error ? true : undefined}
        aria-describedby={described || undefined}
        {...props}
      />
      {hint && (
        <p id={`${id}-dica`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${id}-erro`} className="text-xs text-critical-text">
          {error}
        </p>
      )}
    </div>
  );
}

/**
 * Ação destrutiva em dois passos: o primeiro clique pede a confirmação, sem janela do navegador. O aviso, quando há,
 * diz junto dos botões o que a confirmação desfaz.
 */
export function ConfirmButton({
  label,
  confirmLabel,
  onConfirm,
  busy = false,
  warning,
  ariaLabel,
  size,
}: {
  label: string;
  confirmLabel: string;
  onConfirm: () => void;
  busy?: boolean;
  warning?: ReactNode;
  /** O nome do botão para o leitor de tela, quando o rótulo se repete na tela (um por linha de uma tabela). */
  ariaLabel?: string;
  size?: 'sm' | 'md';
}) {
  const [asking, setAsking] = useState(false);
  const warningId = useId();
  if (!asking) {
    return (
      <Button
        type="button"
        variant="secondary"
        size={size}
        aria-label={ariaLabel}
        onClick={() => setAsking(true)}
      >
        {label}
      </Button>
    );
  }
  const buttons = (
    <>
      <Button type="button" variant="danger" disabled={busy} onClick={onConfirm}>
        {confirmLabel}
      </Button>
      <Button type="button" variant="ghost" onClick={() => setAsking(false)}>
        Cancelar
      </Button>
    </>
  );
  if (!warning) {
    return (
      <span className="flex flex-wrap items-center gap-2" role="group" aria-label="Confirmação">
        {buttons}
      </span>
    );
  }
  return (
    <div
      className="space-y-3 rounded-field border border-critical/40 bg-critical/5 p-3"
      role="group"
      aria-label="Confirmação"
      aria-describedby={warningId}
    >
      <p id={warningId} className="text-sm">
        {warning}
      </p>
      <div className="flex flex-wrap items-center gap-2">{buttons}</div>
    </div>
  );
}

/** Erro da API num formulário, anunciado para leitor de tela. */
export function FormError({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="text-sm text-critical-text">
      {errorMessage(error)}
    </p>
  );
}
