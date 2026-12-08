import {
  WAF_ENTRY_KINDS,
  WAF_ENTRY_STATES,
  WAF_LIST_ORIGINS,
  WAF_LIST_USAGES,
  type WafAccountRead,
  type WafBlockEntry,
  type WafBlocksQuery,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Explainer } from '@/components/ui/explainer';
import { Field } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { Notice, Tag } from '@/components/ui/status';
import {
  WAF_KIND_LABELS,
  WAF_ORIGIN_LABELS,
  WAF_READ_STATE_LABELS,
  WAF_USAGE_LABELS,
} from '@/features/waf-blocks/labels';
import { VeraxBlocksSection } from '@/features/waf-blocks/verax-blocks-section';
import { useWafBlocks, useWafOverview } from '@/features/waf-blocks/waf-blocks-api';
import { formatRelative, formatTimestamp } from '@/lib/format';

const PAGE_SIZE = 25;
/** O que a API aceita na busca: o começo de um endereço ou de uma impressão digital. */
const SEARCH = /^[0-9A-Za-z_.:/]{1,64}$/;

const pick = <T extends string>(values: readonly T[], value: string | null): T | undefined =>
  values.find((candidate) => candidate === value);

const STATE_LABELS = { active: 'Na lista agora', removed: 'Saíram da lista' } as const;

function AccountNotice({ account }: { account: WafAccountRead }) {
  if (account.state === 'permission_missing') {
    return (
      <Notice tone="medium" title={`Conta ${account.accountId}: atualize a pilha para ver os bloqueios`}>
        <p>
          O papel de leitura desta conta é de um modelo anterior ao 5 e não lê as regras do WAF
          {account.deniedAction ? ` (${account.deniedAction} recusado)` : ''}. Atualize a pilha{' '}
          <code>verax-control-reader</code> com o template novo, em{' '}
          <Link className="underline" to="/cadastros/contas">
            Fontes
          </Link>
          . Só leitura: a pilha nova continua negando qualquer alteração no WAF.
        </p>
      </Notice>
    );
  }
  if (account.state === 'failed') {
    return (
      <Notice tone="low" title={`Conta ${account.accountId}: a última leitura do WAF falhou`}>
        <p>
          {account.readAt
            ? `A tela mostra a leitura de ${formatTimestamp(account.readAt)}. A próxima tentativa é automática.`
            : 'Ainda não há leitura. A próxima tentativa é automática.'}
        </p>
      </Notice>
    );
  }
  if (account.state === 'pending') {
    return (
      <Notice tone="idle" title={`Conta ${account.accountId}: ainda não lida`}>
        <p>O WAF de cada conta conectada é lido a cada 10 minutos.</p>
      </Notice>
    );
  }
  return null;
}

/**
 * Bloqueios: o que o WAF do cliente já barra, lido pelo papel de leitura (só leitura). Os IPs e as impressões digitais
 * de TLS (JA4/JA3) das listas que as regras Block usam, de quem é cada lista e desde quando cada valor está nela. As
 * listas de liberação, desafio e contagem também aparecem, pelo filtro de uso. A Verax nunca altera as regras nem as
 * listas do cliente.
 */
export function WafBlocksPage() {
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  const searchParam = params.get('q') ?? '';
  const [search, setSearch] = useState(searchParam);
  const query: WafBlocksQuery = {
    usage: pick(WAF_LIST_USAGES, params.get('uso')) ?? 'block',
    kind: pick(WAF_ENTRY_KINDS, params.get('tipo')),
    origin: pick(WAF_LIST_ORIGINS, params.get('origem')),
    state: pick(WAF_ENTRY_STATES, params.get('situacao')) ?? 'active',
    q: SEARCH.test(searchParam) ? searchParam : undefined,
    page,
    pageSize: PAGE_SIZE,
  };
  const entries = useWafBlocks(query);
  const overview = useWafOverview();

  const update = (changes: Record<string, string | null>, { keepPage = false } = {}) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      if (!keepPage) next.delete('pagina');
      return next;
    });
  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    const value = search.trim();
    update({ q: SEARCH.test(value) ? value : null });
  };
  const hasFilters =
    params.has('uso') ||
    params.has('tipo') ||
    params.has('origem') ||
    params.has('situacao') ||
    query.q !== undefined;

  // O nó de antes da tela responde 404 nas duas rotas.
  if (entries.data === null || overview.data === null) {
    return (
      <section className="space-y-4">
        <h1 className="text-page">Bloqueios</h1>
        <EmptyState
          title="Esta tela chega com a próxima versão do servidor"
          description="O servidor deste cliente ainda não lê o WAF. Depois da atualização, os bloqueios aparecem aqui sozinhos."
        />
      </section>
    );
  }

  const accounts = overview.data?.accounts ?? [];
  const noAccounts = overview.data !== undefined && accounts.length === 0;
  const allOutdated =
    accounts.length > 0 && accounts.every((account) => account.state === 'permission_missing');
  const removed = query.state === 'removed';

  const columns: Column<WafBlockEntry>[] = [
    {
      key: 'valor',
      card: 'title',
      header: query.kind === 'ip' ? 'IP ou faixa' : 'IP, faixa ou impressão digital',
      cell: (row) => (
        <span className="break-all font-mono text-xs">
          {row.value}
          {row.kind !== 'ip' && (
            <span className="ml-1 font-sans">
              <Tag>{WAF_KIND_LABELS[row.kind]}</Tag>
            </span>
          )}
        </span>
      ),
    },
    {
      key: 'lista',
      header: 'Lista ou regra',
      cell: (row) => (
        <span>
          <span className="font-medium">{row.listName}</span>
          {row.usedBy.length > 0 && (
            <span className="block text-xs text-muted-foreground">{row.usedBy.join(', ')}</span>
          )}
        </span>
      ),
    },
    {
      key: 'origem',
      card: 'status',
      header: 'Origem',
      cell: (row) => WAF_ORIGIN_LABELS[row.origin],
    },
    {
      key: 'desde',
      header: 'Na lista desde',
      className: 'whitespace-nowrap',
      cell: (row) => (
        <time dateTime={row.since} title={formatTimestamp(row.since)}>
          {formatRelative(row.since)}
        </time>
      ),
    },
    ...(removed
      ? [
          {
            key: 'saiu',
            header: 'Saiu em',
            className: 'whitespace-nowrap',
            cell: (row: WafBlockEntry) =>
              row.removedAt === null ? (
                '—'
              ) : (
                <time dateTime={row.removedAt} title={formatTimestamp(row.removedAt)}>
                  {formatRelative(row.removedAt)}
                </time>
              ),
          },
        ]
      : []),
    {
      key: 'barradas',
      header: 'Requisições barradas',
      cell: (row) =>
        row.blockedRequests === null ? (
          <span title="A contagem por IP pelo log do WAF ainda não é feita" className="text-muted-foreground">
            —
          </span>
        ) : (
          row.blockedRequests.toLocaleString('pt-BR')
        ),
    },
    {
      key: 'conta',
      header: 'Conta',
      cell: (row) => (
        <span className="text-xs text-muted-foreground">
          {row.accountId} · {row.region}
        </span>
      ),
    },
  ];

  return (
    <section className="space-y-4">
      <header className="space-y-1">
        <h1 className="text-page">Bloqueios</h1>
        <p className="text-sm text-muted-foreground">
          O que o WAF da sua conta AWS já barra. Só leitura: a Verax não altera as suas regras nem as suas
          listas.
        </p>
        <Explainer about="Bloqueios">
          <p>
            Os IPs e as impressões digitais de TLS (JA4/JA3) das listas usadas por regras de bloqueio, de onde
            cada lista vem e desde quando cada valor está nela.
          </p>
        </Explainer>
      </header>
      {accounts.map((account) => (
        <AccountNotice key={account.accountId} account={account} />
      ))}
      <VeraxBlocksSection />
      <DataTable
        caption="Valores das listas do WAF"
        columns={columns}
        rows={entries.data?.items}
        rowKey={(row) => row.id}
        page={page}
        pageSize={PAGE_SIZE}
        total={entries.data?.total ?? 0}
        onPageChange={(next) => update({ pagina: String(next) }, { keepPage: true })}
        loading={entries.isPending}
        error={entries.error}
        onRetry={() => void entries.refetch()}
        emptyTitle={
          noAccounts
            ? 'Nenhuma conta AWS conectada'
            : allOutdated
              ? 'A pilha precisa ser atualizada'
              : hasFilters
                ? 'Nada com esses filtros'
                : removed
                  ? 'Nada saiu das listas ainda'
                  : 'Nenhum bloqueio no WAF'
        }
        emptyDescription={
          noAccounts
            ? 'Conecte uma conta AWS em Fontes para ver o que o WAF dela barra.'
            : allOutdated
              ? 'O papel de leitura das contas é anterior ao modelo 5 e não lê as regras do WAF. Atualize a pilha verax-control-reader com o template novo.'
              : hasFilters
                ? 'Ajuste ou limpe os filtros.'
                : 'Nenhuma lista usada por uma regra de bloqueio tem valores, ou as contas ainda não têm Web ACL.'
        }
        filters={
          <>
            <SelectField
              label="Uso"
              value={query.usage}
              onChange={(value) => update({ uso: value === 'block' ? null : value })}
              options={WAF_LIST_USAGES.filter((usage) => usage !== 'unused').map((usage) => ({
                value: usage,
                label: WAF_USAGE_LABELS[usage],
              }))}
            />
            <SelectField
              label="Tipo"
              value={query.kind ?? ''}
              onChange={(value) => update({ tipo: value || null })}
              options={[
                { value: '', label: 'Todos' },
                ...WAF_ENTRY_KINDS.map((kind) => ({ value: kind, label: WAF_KIND_LABELS[kind] })),
              ]}
            />
            <SelectField
              label="Origem"
              value={query.origin ?? ''}
              onChange={(value) => update({ origem: value || null })}
              options={[
                { value: '', label: 'Todas' },
                ...WAF_LIST_ORIGINS.map((origin) => ({ value: origin, label: WAF_ORIGIN_LABELS[origin] })),
              ]}
            />
            <SelectField
              label="Situação"
              value={query.state}
              onChange={(value) => update({ situacao: value === 'active' ? null : value })}
              options={WAF_ENTRY_STATES.map((state) => ({ value: state, label: STATE_LABELS[state] }))}
            />
            <form onSubmit={submitSearch} className="flex items-end gap-2">
              <Field
                label="IP ou impressão digital"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="203.0.113."
                maxLength={64}
                className="w-48"
              />
              <Button type="submit" variant="secondary" size="sm">
                Buscar
              </Button>
            </form>
            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearch('');
                  update({ uso: null, tipo: null, origem: null, situacao: null, q: null });
                }}
              >
                Limpar filtros
              </Button>
            )}
          </>
        }
      />
      {overview.data !== undefined && overview.data.lists.length > 0 && (
        <details className="rounded-field border p-3 text-sm">
          <summary className="cursor-pointer font-medium">
            Listas e regras lidas ({overview.data.lists.length})
          </summary>
          <ul className="mt-2 space-y-2">
            {overview.data.lists.map((list) => (
              <li key={list.id} className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{list.name}</span>
                <Tag>{WAF_USAGE_LABELS[list.usage]}</Tag>
                <Tag>{WAF_ORIGIN_LABELS[list.origin]}</Tag>
                {list.protected && <Tag>Não bloquear automaticamente</Tag>}
                <span className="text-muted-foreground">
                  {list.entryCount.toLocaleString('pt-BR')} {list.entryCount === 1 ? 'valor' : 'valores'}
                  {list.usedBy.length > 0 && ` · ${list.usedBy.join(', ')}`}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted-foreground">
            {accounts
              .filter((account) => account.readAt !== null)
              .map(
                (account) =>
                  `Conta ${account.accountId}: ${WAF_READ_STATE_LABELS[account.state].toLowerCase()} ${formatRelative(account.readAt ?? '')}`,
              )
              .join(' · ')}
          </p>
        </details>
      )}
    </section>
  );
}
