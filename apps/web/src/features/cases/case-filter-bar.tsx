import {
  CASE_SORTS,
  CASE_STATES,
  type CaseState,
  FINDING_SEVERITIES,
  FINDING_SOURCES,
  type FindingPeriod,
} from '@verax/shared';
import { SelectField } from '@/components/ui/select-field';
import { SEVERITY_STYLES } from '@/design/severity';
import {
  AccountField,
  type Changes,
  FilterRow,
  MoreFilters,
  PeriodField,
  SearchField,
  TacticField,
  TechniqueField,
} from '@/features/detections/filter-bar';
import {
  CASE_FILTER_KEYS,
  caseQueueSlug,
  type CasesQueue,
  caseSortSlug,
  caseStateSlug,
  countParams,
  type CaseUrlState,
  DETECTION_PARAMS,
  type DetectionState,
  groupingSlug,
  readCaseState,
  readDetectionState,
  VULNERABILITY_GROUPINGS,
  type VulnerabilityGrouping,
} from '@/features/detections/url-state';
import { useCloudAccounts } from '@/features/findings/findings-api';
import { FINDING_SOURCE_LABELS } from '@/features/findings/labels';
import {
  CASE_SORT_LABELS,
  CASE_STATE_LABELS,
  GROUPING_LABELS,
  QUEUE_LABELS,
  severityApplies,
} from './labels';

type ParamKey = keyof typeof DETECTION_PARAMS;

const CASE_QUEUES_SHOWN: readonly CasesQueue[] = ['detection', 'posture'];
/** A fila agrupada só tem os casos com pendência: é o que a API conta. */
const GROUPED_STATES: readonly CaseState[] = ['pending', 'investigating'];

/** O que o "Mais filtros" mostra em cada lista: o contador do botão conta os que estão na URL. */
const MORE_KEYS_LIST: readonly ParamKey[] = [
  'caseState',
  'severity',
  'sort',
  'source',
  'accountId',
  'tactic',
  'technique',
];
const MORE_KEYS_GROUPED: readonly ParamKey[] = ['groupBy', 'caseState', 'severity', 'accountId'];

/**
 * Os filtros dos casos e da fila de vulnerabilidades, na mesma URL e no mesmo desenho das outras listas: a busca, o
 * período e "Mais filtros" (a fila ou o agrupamento, a situação, a severidade, a ordem, a fonte, a conta e o MITRE).
 * Agrupada, a fila de vulnerabilidades só tem a busca (no valor do grupo), o agrupamento, o estado, a severidade e a
 * conta, que é o que a API agrupa: sem o período.
 */
export function CaseFilterBar({
  view,
  state,
  cases,
  params,
  periodOptions,
  onChange,
}: {
  view: 'cases' | 'vulnerabilities';
  state: DetectionState;
  cases: CaseUrlState;
  params: URLSearchParams;
  /** Os períodos que cabem no histórico do plano. */
  periodOptions: readonly FindingPeriod[];
  onChange: (changes: Changes) => void;
}) {
  const accounts = useCloudAccounts(true);
  const { filters } = state;
  const grouped = view === 'vulnerabilities' && cases.grouping !== 'none';
  const hasFilters = CASE_FILTER_KEYS.some((key) => params.get(DETECTION_PARAMS[key]));
  const moreKeys: readonly ParamKey[] = grouped
    ? MORE_KEYS_GROUPED
    : [view === 'cases' ? 'queue' : 'groupBy', ...MORE_KEYS_LIST];

  return (
    <FilterRow
      search={
        <SearchField
          key={filters.q ?? ''}
          value={filters.q ?? ''}
          placeholder={
            grouped ? `Nome do grupo (${GROUPING_LABELS[cases.grouping].toLowerCase()})` : undefined
          }
          onSearch={(q) => onChange({ q })}
        />
      }
      period={!grouped && <PeriodField state={state} periodOptions={periodOptions} onChange={onChange} />}
      more={
        <MoreFilters params={params} count={countParams(params, moreKeys)} onApply={onChange}>
          {(draft, change) => (
            <CaseFields
              view={view}
              state={readDetectionState(draft)}
              cases={readCaseState(draft)}
              technique={draft.get(DETECTION_PARAMS.technique) ?? ''}
              accounts={accounts.data}
              onChange={change}
            />
          )}
        </MoreFilters>
      }
      onClear={
        hasFilters
          ? () => onChange(Object.fromEntries(CASE_FILTER_KEYS.map((key) => [key, null])))
          : undefined
      }
    />
  );
}

/** Os campos do "Mais filtros" dos casos, sobre o rascunho da janela. */
function CaseFields({
  view,
  state,
  cases,
  technique,
  accounts,
  onChange,
}: {
  view: 'cases' | 'vulnerabilities';
  state: DetectionState;
  cases: CaseUrlState;
  /** A técnica como foi digitada (a de `state` só existe no formato certo). */
  technique: string;
  accounts: readonly { accountId: string }[] | undefined;
  onChange: (changes: Changes) => void;
}) {
  const { filters } = state;
  const grouped = view === 'vulnerabilities' && cases.grouping !== 'none';
  const shownState = grouped && !GROUPED_STATES.includes(cases.state) ? 'pending' : cases.state;
  return (
    <>
      {view === 'cases' ? (
        <SelectField
          label="Fila"
          value={cases.queue}
          onChange={(value) => onChange({ queue: caseQueueSlug(value as CasesQueue) })}
          options={CASE_QUEUES_SHOWN.map((value) => ({ value, label: QUEUE_LABELS[value] }))}
        />
      ) : (
        <SelectField
          label="Agrupar por"
          value={cases.grouping}
          onChange={(value) => onChange({ groupBy: groupingSlug(value as VulnerabilityGrouping), q: null })}
          options={VULNERABILITY_GROUPINGS.map((value) => ({ value, label: GROUPING_LABELS[value] }))}
        />
      )}
      <SelectField
        label="Situação"
        value={shownState}
        onChange={(value) => {
          const next = value as CaseState;
          onChange({ caseState: caseStateSlug(next), ...(!severityApplies(next) && { severity: null }) });
        }}
        options={(grouped ? GROUPED_STATES : CASE_STATES).map((value) => ({
          value,
          label: CASE_STATE_LABELS[value],
        }))}
      />
      {severityApplies(shownState) && (
        <SelectField
          label="Severidade"
          value={filters.severity ?? ''}
          onChange={(value) => onChange({ severity: value || null })}
          options={[
            { value: '', label: 'Todas' },
            ...FINDING_SEVERITIES.map((value) => ({ value, label: SEVERITY_STYLES[value].label })),
          ]}
        />
      )}
      {!grouped && (
        <>
          <SelectField
            label="Ordem"
            value={cases.sort}
            onChange={(value) =>
              onChange({ sort: caseSortSlug(CASE_SORTS.find((sort) => sort === value) ?? 'priority') })
            }
            options={CASE_SORTS.map((value) => ({ value, label: CASE_SORT_LABELS[value] }))}
          />
          <SelectField
            label="Fonte"
            value={filters.source ?? ''}
            onChange={(value) => onChange({ source: value || null })}
            options={[
              { value: '', label: 'Todas' },
              ...FINDING_SOURCES.map((value) => ({ value, label: FINDING_SOURCE_LABELS[value] })),
            ]}
          />
        </>
      )}
      <AccountField
        accounts={accounts}
        value={filters.accountId ?? ''}
        onChange={(value) => onChange({ accountId: value || null })}
      />
      {!grouped && (
        <>
          <TacticField value={filters.tactic ?? ''} onChange={(tactic) => onChange({ tactic })} />
          <TechniqueField value={technique} onChange={(next) => onChange({ technique: next })} />
        </>
      )}
    </>
  );
}
