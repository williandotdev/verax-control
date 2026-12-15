import { LogIn, UserPlus } from 'lucide-react';
import { useId, useState } from 'react';
import { Link } from 'react-router';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { PagedTable } from '@/components/table-frame';
import { buttonVariants } from '@/components/ui/button-variants';
import { Explainer } from '@/components/ui/explainer';
import type { TenantListItem } from '@/lib/api-types';
import { cn } from '@/lib/cn';
import { formatDateTime, PLAN_LABELS, plural } from '@/lib/format';
import { CopyValue } from './copy-value';
import { stepLabel } from './labels';
import { useTenants } from './queries';
import { BillingBadge, HostingBadge, TenantStateBadge } from './tenant-badges';

/**
 * Os clientes (os mais novos primeiro): o "Entrar como Admin master" de cada um, o endereço público (o subdomínio, o
 * painel e a API, para copiar), o estado, como paga, o passo do provisionamento e, se parou, o código. A busca acha pelo
 * nome, pelo slug ou pelo subdomínio público.
 * O cadastro de um cliente de contrato direto começa aqui.
 */
export function TenantListPage() {
  const tenants = useTenants();
  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl space-y-1">
          <h1 className="text-page">Clientes</h1>
          <p className="text-sm text-muted-foreground">
            Os ambientes dos clientes, do site e de contrato direto.
          </p>
          <Explainer about="Clientes">
            <p>O provisionamento é o mesmo para os dois; o detalhe mostra cada passo.</p>
          </Explainer>
        </div>
        <Link to="/clientes/novo" className={buttonVariants()}>
          <UserPlus aria-hidden />
          Novo cliente (contrato direto)
        </Link>
      </header>

      {tenants.isPending && <LoadingState label="Carregando os clientes" />}
      {tenants.isError && <ErrorState error={tenants.error} onRetry={() => void tenants.refetch()} />}
      {tenants.data !== undefined && tenants.data.unreadable > 0 && (
        <p role="status" className="text-sm text-critical-text">
          {plural(tenants.data.unreadable, 'cliente ficou', 'clientes ficaram')} fora da lista: o documento no
          Firestore está fora do formato (o log do cp-admin tem o id, em admin_tenant_unreadable).
        </p>
      )}
      {tenants.data?.tenants.length === 0 && (
        <EmptyState
          title="Nenhum cliente ainda"
          description="Os clientes do site aparecem aqui depois do pagamento. Um contrato negociado direto com a Verax começa no botão acima."
        />
      )}
      {tenants.data !== undefined && tenants.data.tenants.length > 0 && (
        <SearchableTenants tenants={tenants.data.tenants} />
      )}
    </div>
  );
}

/** O texto da busca casa com o nome, o slug ou o subdomínio público (sem diferença de maiúsculas). */
function matches(tenant: TenantListItem, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === '') return true;
  return [tenant.companyName, tenant.slug, tenant.publicSubdomain].some((value) =>
    value.toLowerCase().includes(needle),
  );
}

function SearchableTenants({ tenants }: { tenants: readonly TenantListItem[] }) {
  const id = useId();
  const [query, setQuery] = useState('');
  const shown = tenants.filter((tenant) => matches(tenant, query));
  return (
    <div className="space-y-3">
      <div className="flex max-w-sm flex-col gap-1">
        <label htmlFor={id} className="text-sm font-medium">
          Buscar cliente
        </label>
        <input
          id={id}
          type="search"
          className="h-9 w-full rounded-field border border-border-strong bg-surface-raised px-3 text-sm"
          placeholder="Nome, slug ou subdomínio público"
          autoComplete="off"
          spellCheck={false}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>
      {shown.length === 0 ? (
        <p role="status" className="text-sm text-muted-foreground">
          Nenhum cliente com esse nome, slug ou subdomínio.
        </p>
      ) : (
        <TenantTable tenants={shown} />
      )}
    </div>
  );
}

/**
 * O botão "Entrar como Admin master" de cada cliente: a entrada única no painel dele, numa aba nova. O nó do cliente
 * começa o login e volta ao console, que emite o código com a sessão do responsável (com o MFA dela); quem entra é o
 * suporte da Verax daquele nó, e o cliente vê o acesso na auditoria. Quando o console não aceita o retorno do cliente
 * (fora do SSO_REDIRECT_URIS), o botão fica desligado, com o motivo.
 */
function AdminMasterEntry({ tenant }: { tenant: TenantListItem }) {
  const label = 'Entrar como Admin master';
  const name = `${label} em ${tenant.companyName}`;
  const hintId = `entrada-${tenant.id}`;
  // Numa linha só: o botão tem altura fixa, e o texto quebrado estourava a borda na coluna estreita.
  const className = cn(buttonVariants({ variant: 'secondary', size: 'sm' }), 'whitespace-nowrap');
  return (
    <span className="mt-2 flex flex-col items-start gap-0.5 font-normal">
      {tenant.ssoStartUrl === undefined ? (
        <>
          <button type="button" disabled className={className} aria-label={name} aria-describedby={hintId}>
            <LogIn aria-hidden />
            {label}
          </button>
          <span id={hintId} className="text-xs text-muted-foreground">
            Entrada única não ligada neste cliente.
          </span>
        </>
      ) : (
        <a
          href={tenant.ssoStartUrl}
          target="_blank"
          rel="noopener noreferrer"
          className={className}
          aria-label={name}
        >
          <LogIn aria-hidden />
          {label}
        </a>
      )}
    </span>
  );
}

/** A tabela dos clientes, no quadro que rola por dentro, em páginas. */
function TenantTable({ tenants }: { tenants: readonly TenantListItem[] }) {
  return (
    <PagedTable label="Tabela: Clientes" rows={tenants}>
      {(rows) => (
        <table className="w-full text-sm">
          <caption className="sr-only">Clientes, dos mais novos para os mais antigos</caption>
          <thead className="bg-foreground/[0.03] text-left text-xs text-muted-foreground">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">
                Cliente
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Endereço público
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Estado
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Cobrança
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Onde roda
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Provisionamento
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Criado em
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((tenant) => (
              <tr key={tenant.id} className="border-t">
                <th scope="row" className="px-3 py-2 text-left font-medium">
                  <Link
                    to={`/clientes/${tenant.id}`}
                    className="text-primary underline-offset-2 hover:underline"
                  >
                    {tenant.companyName}
                  </Link>
                  <span className="block font-mono text-xs font-normal text-muted-foreground">
                    {tenant.slug} · {tenant.plan === undefined ? 'modelo anterior' : PLAN_LABELS[tenant.plan]}{' '}
                    · porte {tenant.size}
                  </span>
                  <AdminMasterEntry tenant={tenant} />
                </th>
                <td className="px-3 py-2 text-xs">
                  <CopyValue
                    value={tenant.publicSubdomain}
                    label={`o subdomínio público de ${tenant.companyName}`}
                    className="font-medium"
                  />
                  <CopyValue
                    value={tenant.urls.panelUrl}
                    label={`o endereço do painel de ${tenant.companyName}`}
                    className="flex text-muted-foreground"
                  />
                  <CopyValue
                    value={tenant.urls.apiUrl}
                    label={`o endereço da API de ${tenant.companyName}`}
                    className="flex text-muted-foreground"
                  />
                </td>
                <td className="px-3 py-2">
                  <TenantStateBadge state={tenant.state} />
                </td>
                <td className="px-3 py-2">
                  <BillingBadge mode={tenant.billingMode} />
                </td>
                <td className="px-3 py-2">
                  <HostingBadge hosting={tenant.hosting} />
                </td>
                <td className="px-3 py-2">
                  {tenant.step === undefined ? '—' : stepLabel(tenant.step)}
                  {tenant.lastErrorCode !== undefined && (
                    <span className="block font-mono text-xs text-critical-text">{tenant.lastErrorCode}</span>
                  )}
                </td>
                <td className="px-3 py-2 tabular-nums">{formatDateTime(tenant.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </PagedTable>
  );
}
