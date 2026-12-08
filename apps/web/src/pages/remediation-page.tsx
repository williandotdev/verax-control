import {
  canRemediation,
  type Me,
  REMEDIATION_STATUSES,
  type RemediationAction,
  type RemediationStatus,
  type RiskAcceptance,
} from '@verax/shared';
import { Plus } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Explainer } from '@/components/ui/explainer';
import { SelectField } from '@/components/ui/select-field';
import { Sheet } from '@/components/ui/sheet';
import { Notice, ToneBadge } from '@/components/ui/status';
import {
  ACCEPTANCE_STATE_LABELS,
  formatDueDate,
  formatMonth,
  ORIGIN_LABELS,
  STATUS_LABELS,
} from '@/features/remediation/labels';
import {
  useRemediationActions,
  useRemediationPlan,
  useRevokeRiskAcceptance,
  useRiskAcceptances,
} from '@/features/remediation/remediation-api';
import { DueDate, PriorityBadge, StatusBadge } from '@/features/remediation/remediation-badges';
import { RemediationDetail } from '@/features/remediation/remediation-detail';
import { RemediationCreateForm } from '@/features/remediation/remediation-form';
import { useMe } from '@/features/session/session';
import { cn } from '@/lib/cn';
import { errorMessage } from '@/lib/errors';
import { plural } from '@/lib/format';
import { PAGE_SIZE_PARAM, pageSizeFrom } from '@/lib/use-client-page';

const PAGE_SIZE = 20;

const VIEWS = [
  { value: 'lista', label: 'Lista' },
  { value: 'meses', label: '12 meses' },
] as const;

/**
 * Correções (08/12/2026): o plano de correções do cliente, com responsável e prazo, em lista ou nos próximos 12 meses,
 * e os riscos que o cliente aceitou. A Verax cria e planeja; o administrador do cliente define o responsável e o status;
 * o analista atualiza as dele. A atrasada aparece destacada.
 */
export function RemediationPage() {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const [params, setParams] = useSearchParams();
  const view = params.get('visao') === 'meses' ? 'meses' : 'lista';
  const openId = params.get('correcao');
  const creating = params.get('nova') === '1';

  const update = (changes: Record<string, string | null>) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      return next;
    });

  if (!me) return <LoadingState rows={6} label="Carregando as correções" />;
  if (scope === null) {
    return (
      <Shell me={me} onCreate={null}>
        <EmptyState
          title="Escolha um cliente"
          description="O plano de correções é de um cliente por vez. Escolha um no seletor do topo."
        />
      </Shell>
    );
  }
  return (
    <Shell me={me} onCreate={canRemediation(me.role, 'plan') ? () => update({ nova: '1' }) : null}>
      <nav aria-label="Visão" className="flex gap-1 border-b">
        {VIEWS.map((item) => (
          <Link
            key={item.value}
            to={`?visao=${item.value}`}
            aria-current={view === item.value ? 'page' : undefined}
            className={cn(
              '-mb-px inline-flex items-center border-b-2 px-3 py-2 text-sm max-md:min-h-11',
              'focus-visible:outline-2 focus-visible:outline-ring',
              view === item.value
                ? 'border-foreground font-medium text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            {item.label}
          </Link>
        ))}
      </nav>
      {view === 'lista' ? (
        <ListView me={me} params={params} update={update} />
      ) : (
        <MonthsView onOpen={(id) => update({ correcao: id })} />
      )}
      <AcceptancesSection me={me} />
      <Sheet
        open={openId !== null}
        onOpenChange={(open) => {
          if (!open) update({ correcao: null });
        }}
        title="Correção"
      >
        {openId && <RemediationDetail id={openId} me={me} />}
      </Sheet>
      <Sheet
        open={creating && canRemediation(me.role, 'plan')}
        onOpenChange={(open) => {
          if (!open) update({ nova: null });
        }}
        title="Nova correção"
      >
        <RemediationCreateForm
          origin={{ kind: 'manual' }}
          onDone={(action) => update({ nova: null, correcao: action.id })}
        />
      </Sheet>
    </Shell>
  );
}

function ListView({
  me,
  params,
  update,
}: {
  me: Me;
  params: URLSearchParams;
  update: (changes: Record<string, string | null>) => void;
}) {
  const status = REMEDIATION_STATUSES.find((value) => value === params.get('status'));
  const overdue = params.get('prazo') === 'atrasadas';
  const mine = params.get('responsavel') === 'minhas';
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  const pageSize = pageSizeFrom(params, PAGE_SIZE);
  const actions = useRemediationActions({
    status,
    overdue: overdue ? 'true' : undefined,
    mine: mine ? 'true' : undefined,
    page,
    pageSize,
  });
  const isClient = me.role !== 'admin_verax';
  const columns: Column<RemediationAction>[] = [
    {
      key: 'prioridade',
      header: 'Prioridade',
      card: 'status',
      cell: (row) => <PriorityBadge priority={row.priority} />,
    },
    {
      key: 'correcao',
      header: 'Correção',
      card: 'title',
      className: 'min-w-64',
      cell: (row) => (
        <button
          type="button"
          className="text-left font-medium hover:underline"
          onClick={(event) => {
            event.stopPropagation();
            update({ correcao: row.id });
          }}
        >
          {row.title}
          <span className="block text-xs font-normal text-muted-foreground">
            {ORIGIN_LABELS[row.origin.kind]}
            {row.origin.label && `: ${row.origin.label}`}
          </span>
        </button>
      ),
    },
    { key: 'responsavel', header: 'Responsável', cell: (row) => row.assignee?.name ?? '—' },
    { key: 'prazo', header: 'Prazo', cell: (row) => <DueDate action={row} /> },
    { key: 'status', header: 'Status', cell: (row) => <StatusBadge action={row} /> },
  ];
  if (actions.data === null) return <OldNode />;
  return (
    <DataTable
      caption="Correções"
      columns={columns}
      rows={actions.data?.items}
      rowKey={(row) => row.id}
      page={page}
      pageSize={pageSize}
      total={actions.data?.total ?? 0}
      onPageChange={(next) => update({ pagina: String(next) })}
      onPageSizeChange={(size) => update({ [PAGE_SIZE_PARAM]: String(size), pagina: null })}
      loading={actions.isPending}
      error={actions.error}
      onRetry={() => void actions.refetch()}
      onRowClick={(row) => update({ correcao: row.id })}
      emptyTitle={status || overdue || mine ? 'Nenhuma correção com esses filtros' : 'Nenhuma correção ainda'}
      emptyDescription={
        status || overdue || mine
          ? undefined
          : 'A Verax prioriza as correções e as registra aqui, com o prazo.'
      }
      filters={
        <>
          <SelectField
            label="Status"
            value={status ?? ''}
            onChange={(value) => update({ status: value || null, pagina: null })}
            options={[
              { value: '', label: 'Todos' },
              ...REMEDIATION_STATUSES.map((value: RemediationStatus) => ({
                value,
                label: STATUS_LABELS[value],
              })),
            ]}
          />
          <SelectField
            label="Prazo"
            value={overdue ? 'atrasadas' : ''}
            onChange={(value) => update({ prazo: value || null, pagina: null })}
            options={[
              { value: '', label: 'Todos' },
              { value: 'atrasadas', label: 'Só atrasadas' },
            ]}
          />
          {isClient && (
            <SelectField
              label="Responsável"
              value={mine ? 'minhas' : ''}
              onChange={(value) => update({ responsavel: value || null, pagina: null })}
              options={[
                { value: '', label: 'Todos' },
                { value: 'minhas', label: 'Só as minhas' },
              ]}
            />
          )}
        </>
      }
    />
  );
}

function MonthsView({ onOpen }: { onOpen: (id: string) => void }) {
  const plan = useRemediationPlan();
  if (plan.isError) return <ErrorState error={plan.error} onRetry={() => void plan.refetch()} />;
  if (plan.data === undefined) return <LoadingState rows={6} label="Carregando o plano" />;
  if (plan.data === null) return <OldNode />;
  const { months, carriedOver } = plan.data;
  return (
    <div className="space-y-4">
      {carriedOver.length > 0 && (
        <MonthCard title="De meses anteriores" actions={carriedOver} onOpen={onOpen} highlight />
      )}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {months.map((item) => (
          <MonthCard
            key={item.month}
            title={formatMonth(item.month)}
            actions={item.actions}
            onOpen={onOpen}
          />
        ))}
      </div>
    </div>
  );
}

function MonthCard({
  title,
  actions,
  onOpen,
  highlight = false,
}: {
  title: string;
  actions: RemediationAction[];
  onOpen: (id: string) => void;
  highlight?: boolean;
}) {
  const done = actions.filter((action) => action.status === 'done').length;
  const late = actions.filter((action) => action.overdue).length;
  return (
    <Card className={cn(highlight && 'border-critical/50')}>
      <CardHeader>
        <CardTitle className="first-letter:uppercase">{title}</CardTitle>
        <span className="text-xs text-muted-foreground">
          {actions.length === 0
            ? 'Nada previsto'
            : `${done} de ${plural(actions.length, 'feita', 'feitas')}${late > 0 ? ` · ${plural(late, 'atrasada', 'atrasadas')}` : ''}`}
        </span>
      </CardHeader>
      {actions.length > 0 && (
        <ul className="space-y-2">
          {actions.map((action) => (
            <li key={action.id}>
              <button
                type="button"
                onClick={() => onOpen(action.id)}
                className={cn(
                  'w-full rounded-md border p-2 text-left text-sm hover:bg-foreground/5 focus-visible:outline-2 focus-visible:outline-ring',
                  action.overdue && 'border-critical/50',
                )}
              >
                <span className={cn('block font-medium', action.status === 'done' && 'line-through')}>
                  {action.title}
                </span>
                <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                  <PriorityBadge priority={action.priority} />
                  <StatusBadge action={action} />
                  <span className="text-muted-foreground">
                    até <DueDate action={action} />
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** Os riscos aceitos pelo cliente (em vigor, por padrão): quem aceitou, até quando e por quê. */
function AcceptancesSection({ me }: { me: Me }) {
  const [params, setParams] = useSearchParams();
  const state = params.get('aceites') === 'todos' ? undefined : 'active';
  // Paginada na API (a rota sempre aceitou `page` e `pageSize`): antes vinham só os 50 primeiros. Trocar a situação
  // volta à primeira página.
  const [paging, setPaging] = useState({ state, page: 1, pageSize: 25 });
  const page = paging.state === state ? paging.page : 1;
  const acceptances = useRiskAcceptances({ state, page, pageSize: paging.pageSize });
  const revoke = useRevokeRiskAcceptance();
  const canRevoke = canRemediation(me.role, 'acceptRisk');
  if (acceptances.data === null) return null;
  const columns: Column<RiskAcceptance>[] = [
    {
      key: 'risco',
      header: 'Risco',
      card: 'title',
      className: 'min-w-64',
      cell: (row) => (
        <span className="break-words">
          <span className="font-medium">{row.subject.label}</span>
          <span className="block text-xs text-muted-foreground">{row.justification}</span>
        </span>
      ),
    },
    {
      key: 'situacao',
      header: 'Situação',
      card: 'status',
      cell: (row) => (
        <ToneBadge tone={row.state === 'active' ? 'medium' : 'idle'}>
          {row.state === 'active'
            ? `Aceito até ${formatDueDate(row.expiresAt.slice(0, 10))}`
            : ACCEPTANCE_STATE_LABELS[row.state]}
        </ToneBadge>
      ),
    },
    { key: 'quem', header: 'Aceito por', cell: (row) => row.acceptedBy?.name ?? '—' },
    ...(canRevoke
      ? [
          {
            key: 'acao',
            header: 'Ação',
            cell: (row: RiskAcceptance) =>
              row.state === 'active' ? (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={revoke.isPending}
                  onClick={(event) => {
                    event.stopPropagation();
                    revoke.mutate(row.id);
                  }}
                >
                  Revogar
                </Button>
              ) : null,
          },
        ]
      : []),
  ];
  return (
    <section aria-labelledby="riscos-aceitos" className="space-y-3">
      <h2 id="riscos-aceitos" className="text-lg font-semibold">
        Riscos aceitos
      </h2>
      {revoke.isError && (
        <Notice tone="critical" role="alert">
          {errorMessage(revoke.error)}
        </Notice>
      )}
      <DataTable
        caption="Riscos aceitos"
        columns={columns}
        rows={acceptances.data?.items}
        rowKey={(row) => row.id}
        page={page}
        pageSize={paging.pageSize}
        total={acceptances.data?.total ?? 0}
        onPageChange={(next) => setPaging({ state, page: next, pageSize: paging.pageSize })}
        onPageSizeChange={(size) => setPaging({ state, page: 1, pageSize: size })}
        loading={acceptances.isPending}
        error={acceptances.error}
        onRetry={() => void acceptances.refetch()}
        emptyTitle={state ? 'Nenhum risco aceito em vigor' : 'Nenhum risco aceito'}
        filters={
          <SelectField
            label="Situação"
            value={state ? '' : 'todos'}
            onChange={(value) =>
              setParams((previous) => {
                const next = new URLSearchParams(previous);
                if (value) next.set('aceites', value);
                else next.delete('aceites');
                return next;
              })
            }
            options={[
              { value: '', label: 'Em vigor' },
              { value: 'todos', label: 'Todos' },
            ]}
          />
        }
      />
    </section>
  );
}

function OldNode() {
  return (
    <EmptyState
      title="Chega com a versão nova"
      description="O plano de correções aparece aqui quando o servidor deste cliente for atualizado."
    />
  );
}

function Shell({ me, onCreate, children }: { me: Me; onCreate: (() => void) | null; children: ReactNode }) {
  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold">Correções</h1>
          <p className="text-sm text-muted-foreground">O plano de correções, com responsável e prazo.</p>
          <Explainer about="Correções">
            <p>
              A Verax prioriza as correções e define o prazo.{' '}
              {me.role === 'admin_verax' ? 'O cliente' : 'Sua equipe'} escolhe o responsável, aplica a
              correção e atualiza o status. A correção aberta depois do prazo aparece como atrasada.
            </p>
            <p>
              Um risco aceito sai das pendências até a data de validade (6 meses, no máximo 12). Vencido ou
              revogado, ele volta a ficar aberto. Só o administrador do cliente aceita um risco.
            </p>
          </Explainer>
        </div>
        {onCreate && (
          <Button onClick={onCreate}>
            <Plus aria-hidden />
            Nova correção
          </Button>
        )}
      </header>
      {children}
    </section>
  );
}
