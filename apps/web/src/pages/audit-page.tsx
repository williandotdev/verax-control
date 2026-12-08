import {
  AUDIT_OUTCOMES,
  AUDIT_PERIODS,
  AUDIT_RESOURCE_TYPES,
  type AuditEntry,
  type AuditListQuery,
} from '@verax/shared';
import { X } from 'lucide-react';
import { useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { Button } from '@/components/ui/button';
import { Explainer } from '@/components/ui/explainer';
import { SelectField } from '@/components/ui/select-field';
import { AuditActorName } from '@/features/audit/audit-actor';
import { useAuditEntries } from '@/features/audit/audit-api';
import { AuditOutcomeBadge } from '@/features/audit/audit-outcome-badge';
import { AuditPanel } from '@/features/audit/audit-panel';
import { useCaseMode } from '@/features/cases/cases-api';
import { usePeriodFilter } from '@/features/plan/plan-history';
import {
  actionLabel,
  AUDIT_OUTCOME_LABELS,
  AUDIT_PERIOD_LABELS,
  AUDIT_RESOURCE_LABELS,
  CASE_AUDIT_AREAS,
  resourceLabel,
} from '@/features/audit/labels';
import { useMe } from '@/features/session/session';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { PAGE_SIZE_PARAM, pageSizeFrom } from '@/lib/use-client-page';

const PAGE_SIZE = 25;

const pick = <T extends string>(values: readonly T[], value: string | null): T | undefined =>
  values.find((candidate) => candidate === value);

/**
 * Auditoria: a trilha de quem fez o quê, quando e de onde. Os administradores leem; ninguém altera nem apaga. Os
 * filtros e o registro aberto ficam na URL, para um link levar à mesma visão.
 */
export function AuditPage() {
  const { data: me } = useMe();
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  // Parâmetro vazio (`?pessoa=`) conta como ausente: a API recusaria a pessoa vazia.
  const actorId = params.get('pessoa') || undefined;
  // O período só vai para a API se couber no histórico do plano; o seletor só oferece os que cabem.
  const periods = usePeriodFilter(AUDIT_PERIODS, params.get('periodo'));
  const cases = useCaseMode(me?.scopeTenantId ?? null, me?.permissions.includes('findings:read') === true);
  const area = pick(AUDIT_RESOURCE_TYPES, params.get('area'));
  // Um nó de antes dos casos recusaria a área deles (400): um link guardado para ela mostra a auditoria inteira.
  const caseArea = area !== undefined && CASE_AUDIT_AREAS.includes(area);
  const filters = {
    period: periods.period,
    resourceType: caseArea && cases.mode === 'off' ? undefined : area,
    outcome: pick(AUDIT_OUTCOMES, params.get('resultado')),
  };
  const areas = AUDIT_RESOURCE_TYPES.filter(
    (type) => cases.mode !== 'off' || !CASE_AUDIT_AREAS.includes(type),
  );
  const pageSize = pageSizeFrom(params, PAGE_SIZE);
  const query: AuditListQuery = { ...filters, actorId, page, pageSize };
  const entries = useAuditEntries(query, !periods.waiting && !(caseArea && cases.loading));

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
  const hasFilters = Object.values(filters).some((value) => value !== undefined) || actorId !== undefined;
  const veraxTrail = me?.role === 'admin_verax' && me.scopeTenantId === null;
  const actorName = entries.data?.items.find((entry) => entry.actor.id === actorId)?.actor.name;

  const columns: Column<AuditEntry>[] = [
    {
      key: 'quando',
      header: 'Quando',
      className: 'whitespace-nowrap',
      cell: (row) => (
        <time dateTime={row.occurredAt} title={formatTimestamp(row.occurredAt)}>
          {formatRelative(row.occurredAt)}
        </time>
      ),
    },
    {
      key: 'quem',
      header: 'Quem',
      cell: (row) =>
        row.actor.id === null ? (
          <AuditActorName actor={row.actor} />
        ) : (
          <button
            type="button"
            className="text-left hover:underline"
            title="Ver só as ações desta pessoa"
            onClick={(event) => {
              event.stopPropagation();
              update({ pessoa: row.actor.id });
            }}
          >
            <AuditActorName actor={row.actor} />
          </button>
        ),
    },
    {
      key: 'acao',
      card: 'title',
      header: 'Ação',
      className: 'min-w-56',
      cell: (row) => (
        <button
          type="button"
          className="text-left font-medium hover:underline"
          onClick={(event) => {
            event.stopPropagation();
            update({ registro: row.id }, { keepPage: true });
          }}
        >
          {actionLabel(row.action)}
          {row.resourceType && (
            <span className="block text-xs font-normal text-muted-foreground">
              {resourceLabel(row.resourceType)}
            </span>
          )}
        </button>
      ),
    },
    {
      key: 'resultado',
      card: 'status',
      header: 'Resultado',
      cell: (row) => <AuditOutcomeBadge outcome={row.outcome} />,
    },
    {
      key: 'origem',
      header: 'Origem',
      cell: (row) => <span className="break-all font-mono text-xs">{row.ip ?? '—'}</span>,
    },
  ];

  return (
    <section className="space-y-4">
      <header className="space-y-1">
        <h1 className="text-page">Auditoria</h1>
        <p className="text-sm text-muted-foreground">
          {veraxTrail
            ? 'Trilha da Verax: o que a equipe da Verax faz fora de um cliente.'
            : 'Quem fez o quê no painel deste cliente, quando e de onde.'}
        </p>
        <Explainer about="Auditoria">
          {veraxTrail ? (
            <p>
              Logins da equipe da Verax, o que ela faz sem tocar dados de um cliente (como cuidar dos usuários
              da Verax) e tentativas de login de quem não chegou a se identificar. O que a Verax faz num
              cliente, inclusive o cadastro dele, fica na trilha do cliente: escolha-o no seletor do topo.
            </p>
          ) : (
            <p>Os registros não podem ser alterados nem apagados.</p>
          )}
        </Explainer>
      </header>
      {actorId !== undefined && (
        <p className="flex flex-wrap items-center gap-2 text-sm">
          Só as ações de <strong>{actorName ?? 'uma pessoa'}</strong>
          <Button variant="ghost" size="sm" onClick={() => update({ pessoa: null })}>
            <X aria-hidden />
            Ver de todos
          </Button>
        </p>
      )}
      <DataTable
        caption="Trilha de auditoria"
        columns={columns}
        rows={entries.data?.items}
        rowKey={(row) => row.id}
        page={page}
        pageSize={pageSize}
        total={entries.data?.total ?? 0}
        onPageChange={(next) => update({ pagina: String(next) }, { keepPage: true })}
        onPageSizeChange={(size) => update({ [PAGE_SIZE_PARAM]: String(size) })}
        loading={entries.isPending}
        error={entries.error}
        onRetry={() => void entries.refetch()}
        onRowClick={(row) => update({ registro: row.id }, { keepPage: true })}
        emptyTitle={hasFilters ? 'Nenhum registro com esses filtros' : 'Nenhum registro ainda'}
        emptyDescription={
          hasFilters ? 'Ajuste ou limpe os filtros.' : 'Cada login e cada alteração no painel aparecem aqui.'
        }
        filters={
          <>
            <SelectField
              label="Período"
              value={filters.period ?? ''}
              onChange={(value) => update({ periodo: value || null })}
              options={[
                { value: '', label: 'Todo o histórico' },
                ...periods.options.map((period) => ({ value: period, label: AUDIT_PERIOD_LABELS[period] })),
              ]}
            />
            <SelectField
              label="Área"
              value={filters.resourceType ?? ''}
              onChange={(value) => update({ area: value || null })}
              options={[
                { value: '', label: 'Todas' },
                ...areas.map((type) => ({ value: type, label: AUDIT_RESOURCE_LABELS[type] })),
              ]}
            />
            <SelectField
              label="Resultado"
              value={filters.outcome ?? ''}
              onChange={(value) => update({ resultado: value || null })}
              options={[
                { value: '', label: 'Todos' },
                ...AUDIT_OUTCOMES.map((outcome) => ({
                  value: outcome,
                  label: AUDIT_OUTCOME_LABELS[outcome].label,
                })),
              ]}
            />
            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => update({ periodo: null, area: null, resultado: null, pessoa: null })}
              >
                Limpar filtros
              </Button>
            )}
          </>
        }
      />
      <AuditPanel
        id={params.get('registro')}
        onClose={() => update({ registro: null }, { keepPage: true })}
      />
    </section>
  );
}
