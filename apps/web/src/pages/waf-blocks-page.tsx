import type { WafAccountRead, WafBlockEntry, WafBlocksQuery, WafListSummary } from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { z } from 'zod';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Explainer } from '@/components/ui/explainer';
import { Field } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { Notice, Tag } from '@/components/ui/status';
import { BlockLocation, BlockMotive, BlockOperator, DbIpCredit } from '@/features/waf-blocks/block-motive';
import { WAF_KIND_LABELS, WAF_READ_STATE_LABELS } from '@/features/waf-blocks/labels';
import { useWafBlocks, useWafOverview } from '@/features/waf-blocks/waf-blocks-api';
import { ApiRequestError } from '@/lib/api-client';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { PAGE_SIZE_PARAM, pageSizeFrom } from '@/lib/use-client-page';

const PAGE_SIZE = 25;
/** O que a API aceita na busca: o começo de um endereço ou de uma impressão digital. */
const SEARCH = /^[0-9A-Za-z_.:/]{1,64}$/;
const LIST_ID = z.uuid();

function AccountNotice({ account }: { account: WafAccountRead }) {
  if (account.state === 'permission_missing') {
    return (
      <Notice tone="medium" title={`Conta ${account.accountId}: atualize a pilha para ver os bloqueios`}>
        <p>
          O papel de leitura é anterior ao modelo 5 e não lê o WAF
          {account.deniedAction ? ` (${account.deniedAction} recusado)` : ''}. Atualize a pilha{' '}
          <code>verax-control-reader</code> em{' '}
          <Link className="underline" to="/cadastros/contas">
            Fontes
          </Link>
          . Continua só leitura.
        </p>
      </Notice>
    );
  }
  if (account.state === 'failed') {
    return (
      <Notice tone="low" title={`Conta ${account.accountId}: a última leitura do WAF falhou`}>
        <p>
          {account.readAt
            ? `Vale a leitura de ${formatTimestamp(account.readAt)}. A próxima tentativa é automática.`
            : 'A próxima tentativa é automática.'}
        </p>
      </Notice>
    );
  }
  if (account.state === 'pending') {
    return <Notice tone="idle" title={`Conta ${account.accountId}: WAF ainda não lido`} />;
  }
  return null;
}

/** O nome da lista no filtro; a conta e a região só quando há mais de uma conta ou nomes repetidos. */
function listLabel(list: WafListSummary, lists: readonly WafListSummary[], manyAccounts: boolean): string {
  const repeated = lists.some((other) => other.id !== list.id && other.name === list.name);
  const where = [manyAccounts ? list.accountId : undefined, repeated ? list.region : undefined]
    .filter(Boolean)
    .join(' · ');
  return `${list.name}${where ? ` · ${where}` : ''} (${list.entryCount.toLocaleString('pt-BR')})`;
}

/**
 * Bloqueios: as listas de bloqueio que já existem no WAF do cliente, lidas pelo papel de leitura (só leitura). Os IPs e
 * as impressões digitais de TLS (JA4/JA3) das listas e regras que as regras Block das Web ACLs usam, desde quando cada
 * valor está nela e, desde 10/12/2026, o local, a operadora e o motivo de cada IP (a lista e a regra, o último alerta da
 * Verax e as requisições barradas pelo log do WAF). Num nó de antes, o que ele não manda fica como traço. A Verax nunca
 * altera as regras nem as listas do cliente.
 */
export function WafBlocksPage() {
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  const searchParam = params.get('q') ?? '';
  const listParam = params.get('lista');
  const [search, setSearch] = useState(searchParam);
  const listId = LIST_ID.safeParse(listParam).success ? (listParam ?? undefined) : undefined;
  const query: WafBlocksQuery = {
    usage: 'block',
    state: 'active',
    q: SEARCH.test(searchParam) ? searchParam : undefined,
    listId,
    page,
    pageSize: pageSizeFrom(params, PAGE_SIZE),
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
  const hasFilters = listId !== undefined || query.q !== undefined;

  // O nó de antes da tela responde 404 nas duas rotas.
  if (entries.data === null || overview.data === null) {
    return (
      <section className="space-y-4">
        <h1 className="text-page">Bloqueios</h1>
        <EmptyState
          title="Esta tela chega com a próxima versão do servidor"
          description="Depois da atualização, os bloqueios do WAF aparecem aqui sozinhos."
        />
      </section>
    );
  }

  const accounts = overview.data?.accounts ?? [];
  const lists = (overview.data?.lists ?? []).filter((list) => list.usage === 'block');
  const manyAccounts = accounts.length > 1;
  const noAccounts = overview.data !== undefined && accounts.length === 0;
  const allOutdated =
    accounts.length > 0 && accounts.every((account) => account.state === 'permission_missing');
  // O nó de antes (08/12/2026) não conhece o filtro por lista e responde 400.
  const listUnsupported =
    listId !== undefined && entries.error instanceof ApiRequestError && entries.error.status === 400;
  const readLine = accounts
    .filter((account) => account.readAt !== null)
    .map(
      (account) =>
        `Conta ${account.accountId}: ${WAF_READ_STATE_LABELS[account.state].toLowerCase()} ${formatRelative(account.readAt ?? '')}`,
    )
    .join(' · ');

  const columns: Column<WafBlockEntry>[] = [
    {
      key: 'valor',
      card: 'title',
      header: 'IP',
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
      key: 'local',
      header: 'Local',
      cell: (row) => <BlockLocation row={row} />,
    },
    {
      key: 'operadora',
      header: 'Operadora',
      cell: (row) => <BlockOperator row={row} />,
    },
    {
      key: 'motivo',
      header: 'Motivo',
      cell: (row) => <BlockMotive row={row} />,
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
    ...(manyAccounts
      ? [
          {
            key: 'conta',
            header: 'Conta',
            cell: (row: WafBlockEntry) => (
              <span className="text-xs text-muted-foreground">
                {row.accountId} · {row.region}
              </span>
            ),
          },
        ]
      : []),
  ];
  // A licença da base de cidades (CC BY 4.0) pede o crédito na página que mostra a cidade ou o estado.
  const showsPlace = (entries.data?.items ?? []).some(
    (row) => (row.location?.city ?? null) !== null || (row.location?.state ?? null) !== null,
  );

  return (
    <section className="space-y-4">
      <header className="space-y-1">
        <h1 className="text-page">Bloqueios</h1>
        <p className="text-sm text-muted-foreground">
          As listas de bloqueio do WAF das suas contas AWS. Só leitura.
        </p>
        <Explainer about="Bloqueios">
          <p>
            Os IPs e as impressões digitais de TLS (JA4/JA3) que as regras de bloqueio das suas Web ACLs usam,
            lidos a cada 10 minutos. A Verax não altera as suas regras nem as suas listas.
          </p>
          <p>
            Local e operadora vêm de bases públicas guardadas no servidor: nenhum IP sai dele. O motivo junta
            a lista e a regra, o último alerta da Verax com o IP e, com o log do WAF lido, as requisições
            barradas nos últimos 7 dias.
          </p>
        </Explainer>
      </header>
      {accounts.map((account) => (
        <AccountNotice key={account.accountId} account={account} />
      ))}
      <DataTable
        caption="Valores das listas do WAF"
        columns={columns}
        rows={listUnsupported ? [] : entries.data?.items}
        rowKey={(row) => row.id}
        page={page}
        pageSize={query.pageSize}
        total={listUnsupported ? 0 : (entries.data?.total ?? 0)}
        onPageChange={(next) => update({ pagina: String(next) }, { keepPage: true })}
        onPageSizeChange={(size) => update({ [PAGE_SIZE_PARAM]: String(size) })}
        loading={entries.isPending}
        error={listUnsupported ? null : entries.error}
        onRetry={() => void entries.refetch()}
        emptyTitle={
          listUnsupported
            ? 'O filtro por lista chega com a próxima versão do servidor'
            : noAccounts
              ? 'Nenhuma conta AWS conectada'
              : allOutdated
                ? 'A pilha precisa ser atualizada'
                : hasFilters
                  ? 'Nada com esses filtros'
                  : 'Nenhum bloqueio no WAF'
        }
        emptyDescription={
          listUnsupported
            ? 'Limpe o filtro para ver todas as listas.'
            : noAccounts
              ? 'Conecte uma conta AWS em Fontes.'
              : allOutdated
                ? 'Atualize a pilha verax-control-reader em Fontes.'
                : hasFilters
                  ? 'Ajuste ou limpe os filtros.'
                  : 'Nenhuma regra de bloqueio das suas Web ACLs usa uma lista com valores.'
        }
        filters={
          <>
            {lists.length > 1 && (
              <SelectField
                label="Lista"
                value={listId ?? ''}
                onChange={(value) => update({ lista: value || null })}
                options={[
                  { value: '', label: 'Todas' },
                  ...lists.map((list) => ({ value: list.id, label: listLabel(list, lists, manyAccounts) })),
                ]}
              />
            )}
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
                  update({ lista: null, q: null });
                }}
              >
                Limpar filtros
              </Button>
            )}
          </>
        }
      />
      {(readLine || showsPlace) && (
        <p className="text-xs text-muted-foreground">
          {readLine}
          {readLine && showsPlace && ' · '}
          {showsPlace && <DbIpCredit />}
        </p>
      )}
    </section>
  );
}
