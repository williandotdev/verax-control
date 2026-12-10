import { Globe, Shuffle } from 'lucide-react';
import { useId, useState } from 'react';
import { ErrorState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { ApiError, tenantsApi } from '@/lib/api';
import type { PublicSubdomainRecorded, TenantDetail } from '@/lib/api-types';
import { formatDateTime } from '@/lib/format';
import { ConfirmBySlug } from './confirm-by-slug';
import { CopyValue } from './copy-value';
import { useInvalidateTenants } from './queries';

/**
 * A regra do subdomínio (a mesma do plano de controle e do `isTenantSlug` do painel): de 3 a 16 caracteres, letra no
 * começo, minúsculas, dígitos e hífen (nunca no fim) e sem `--` nas posições 3 e 4. Caractere a caractere, sem regex
 * sobre o que foi digitado.
 */
function isSubdomain(value: string): boolean {
  if (value.length < 3 || value.length > 16) return false;
  if (value.slice(2, 4) === '--') return false;
  const last = value.length - 1;
  for (let index = 0; index <= last; index += 1) {
    const char = value.charAt(index);
    if (char >= 'a' && char <= 'z') continue;
    if (index === 0) return false;
    if (char >= '0' && char <= '9') continue;
    if (char === '-' && index !== last) continue;
    return false;
  }
  return true;
}

function subdomainProblem(value: string, current: string): string | undefined {
  if (value === '') return 'Digite o subdomínio público novo.';
  if (!isSubdomain(value)) {
    return 'De 3 a 16 caracteres: letras minúsculas, números e hífen, começando por letra e sem hífen no fim.';
  }
  if (value === current) return 'Este já é o subdomínio público do cliente.';
  return undefined;
}

/**
 * O endereço público do cliente: o subdomínio do painel e da API (separado do slug, o id interno), os dois endereços
 * para copiar, os anteriores e o registro de um subdomínio novo. O registro só grava no plano de controle: o DNS, o
 * túnel, a pasta do painel e a configuração do nó já têm de atender o endereço novo (o runbook
 * docs/runbooks/subdominio-publico.md); daí em diante o "Entrar", os e-mails e a frota usam o novo. O "Gerar" sorteia
 * um livre (o mesmo do cadastro), para preparar a infraestrutura com ele antes de registrar.
 */
export function PublicAddressPanel({ tenant }: { tenant: TenantDetail }) {
  const ids = useId();
  const invalidate = useInvalidateTenants();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState('');
  const [touched, setTouched] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>();
  const [done, setDone] = useState<PublicSubdomainRecorded>();
  const [generating, setGenerating] = useState(false);
  const problem = subdomainProblem(value, tenant.publicSubdomain);
  const sameAsSlug = tenant.publicSubdomain === tenant.slug;

  function close(): void {
    setOpen(false);
    setConfirming(false);
    setValue('');
    setTouched(false);
    setError(undefined);
  }

  async function generate(): Promise<void> {
    setGenerating(true);
    setError(undefined);
    try {
      const { subdomain } = await tenantsApi.suggestPublicSubdomain();
      setValue(subdomain);
      setTouched(true);
    } catch (caught) {
      setError(caught);
    } finally {
      setGenerating(false);
    }
  }

  async function record(confirmSlug: string): Promise<void> {
    setSaving(true);
    setError(undefined);
    try {
      const result = await tenantsApi.recordPublicSubdomain(tenant.id, { subdomain: value, confirmSlug });
      setDone(result);
      close();
      await invalidate(tenant.id);
    } catch (caught) {
      setError(caught);
      setConfirming(false);
    } finally {
      setSaving(false);
    }
  }

  const fieldError =
    error instanceof ApiError ? error.issues.find((issue) => issue.path === 'subdomain')?.message : undefined;

  return (
    <section aria-labelledby={`${ids}-titulo`} className="space-y-3 glass rounded-panel p-5">
      <h2 id={`${ids}-titulo`} className="flex items-center gap-2 text-base font-semibold">
        <Globe aria-hidden className="size-4" />
        Endereço público
      </h2>
      <dl className="grid gap-3 sm:grid-cols-3">
        <div>
          <dt className="text-xs text-muted-foreground">Subdomínio público</dt>
          <dd className="text-sm">
            <CopyValue value={tenant.publicSubdomain} label="o subdomínio público" />
          </dd>
        </div>
        {tenant.urls !== undefined && (
          <div>
            <dt className="text-xs text-muted-foreground">Painel</dt>
            <dd className="text-sm">
              <CopyValue value={tenant.urls.panelUrl} label="o endereço do painel" />
            </dd>
          </div>
        )}
        {tenant.urls !== undefined && (
          <div>
            <dt className="text-xs text-muted-foreground">API</dt>
            <dd className="text-sm">
              <CopyValue value={tenant.urls.apiUrl} label="o endereço da API" />
            </dd>
          </div>
        )}
      </dl>
      <p className="text-xs text-muted-foreground">
        {sameAsSlug
          ? 'O endereço usa o slug do cliente (o id interno). Um subdomínio público próprio esconde o nome do cliente no endereço.'
          : `O slug (o id interno, ${tenant.slug}) fica nos nomes dos recursos e nas confirmações; o endereço usa o subdomínio público.`}
      </p>
      {tenant.previousPublicSubdomains.length > 0 && (
        <div className="space-y-1">
          <p className="text-xs font-medium text-muted-foreground">Endereços anteriores</p>
          <ul aria-label="Subdomínios públicos anteriores" className="space-y-0.5 text-sm">
            {tenant.previousPublicSubdomains.map((entry) => (
              <li key={`${entry.subdomain}-${entry.until}`}>
                <span className="font-mono">{entry.subdomain}</span>{' '}
                <span className="text-xs text-muted-foreground">
                  até {formatDateTime(entry.until)}, por {entry.by}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {done !== undefined && (
        <p role="status" className="text-sm font-medium">
          {done.changed
            ? `Subdomínio público registrado: ${done.publicSubdomain} (antes: ${done.previousSubdomain}).`
            : `Nada mudou: ${done.publicSubdomain} já era o subdomínio público.`}
        </p>
      )}
      {tenant.actions.publicSubdomain && !open && (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            setDone(undefined);
            setOpen(true);
          }}
        >
          Registrar subdomínio público…
        </Button>
      )}
      {open && (
        <div className="space-y-3 rounded-field border border-border-strong p-3">
          <div className="flex max-w-sm flex-col gap-1">
            <label htmlFor={`${ids}-novo`} className="text-sm font-medium">
              Novo subdomínio público
            </label>
            <div className="flex gap-2">
              <input
                id={`${ids}-novo`}
                className="h-9 w-full rounded-field border border-border-strong bg-surface-raised px-3 font-mono text-sm"
                type="text"
                autoComplete="off"
                spellCheck={false}
                maxLength={16}
                value={value}
                disabled={confirming || saving}
                aria-invalid={(touched && problem !== undefined) || fieldError !== undefined}
                aria-describedby={`${ids}-novo-dica`}
                onChange={(event) => {
                  setValue(event.target.value.trim().toLowerCase());
                  setError(undefined);
                }}
                onBlur={() => setTouched(true)}
              />
              <Button
                type="button"
                variant="secondary"
                onClick={() => void generate()}
                disabled={confirming || saving || generating}
              >
                <Shuffle aria-hidden />
                {generating ? 'Gerando…' : 'Gerar'}
              </Button>
            </div>
            <p id={`${ids}-novo-dica`} className="text-xs text-muted-foreground">
              {fieldError ??
                (touched && problem !== undefined ? problem : 'Ex.: k7q2m9xa (sem o nome do cliente).')}
            </p>
          </div>
          <div role="note" className="space-y-2 rounded-field border border-high/60 bg-high/10 p-3 text-sm">
            <p className="font-medium">
              Só registra no plano de controle: nada muda no DNS, no túnel nem no nó.
            </p>
            <p>Antes de registrar, o endereço novo já tem de funcionar:</p>
            <ul className="list-disc space-y-0.5 pl-5">
              <li>o DNS do painel e a entrada da API no túnel do Cloudflare;</li>
              <li>a pasta do painel no bucket (a publicação do painel com o subdomínio novo);</li>
              <li>
                o WEB_ORIGIN, o API_ORIGIN e o MAIL_FROM do nó (no SSM e no node.conf), com o nó
                reconfigurado;
              </li>
              <li>o retorno da entrada única (SSO_REDIRECT_URIS do console) com a API nova.</li>
            </ul>
            <p>
              Depois do registro, o “Entrar”, os e-mails, a frota e o retorno do Cloudflare passam para o
              endereço novo. O endereço antigo deixa de funcionar quando o DNS dele sair: avise o cliente. O
              passo a passo está em docs/runbooks/subdominio-publico.md.
            </p>
          </div>
          {error !== undefined && fieldError === undefined && <ErrorState error={error} />}
          {confirming ? (
            <ConfirmBySlug
              slug={tenant.slug}
              actionLabel="Registrar subdomínio"
              busyLabel="Registrando…"
              busy={saving}
              onConfirm={(typed) => void record(typed)}
              onCancel={() => setConfirming(false)}
            >
              <p>
                O endereço do cliente passa de <span className="font-mono">{tenant.publicSubdomain}</span>{' '}
                para <span className="font-mono">{value}</span>.
              </p>
            </ConfirmBySlug>
          ) : (
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                onClick={() => {
                  setTouched(true);
                  if (problem === undefined) setConfirming(true);
                }}
              >
                Continuar
              </Button>
              <Button variant="secondary" size="sm" onClick={close}>
                Cancelar
              </Button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
