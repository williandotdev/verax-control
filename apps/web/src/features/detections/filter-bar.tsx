import {
  FINDING_PERIODS,
  FINDING_SEVERITIES,
  FINDING_SOURCES,
  FINDING_STATUSES,
  FINDING_TYPES,
  type FindingPeriod,
  MITRE_TACTICS,
} from '@verax/shared';
import { Search, SlidersHorizontal } from 'lucide-react';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { SEVERITY_STYLES } from '@/design/severity';
import { Modal } from '@/features/cases/modal';
import { useCloudAccounts } from '@/features/findings/findings-api';
import {
  FINDING_SOURCE_LABELS,
  FINDING_STATUS_LABELS,
  FINDING_TYPE_LABELS,
} from '@/features/findings/labels';
import { TACTIC_LABELS } from '@/features/reports/labels';
import { plural } from '@/lib/format';
import {
  countParams,
  CUSTOM_PERIOD,
  type DetectionState,
  DETECTION_PARAMS,
  FILTER_KEYS,
  findingTypeSlug,
  NO_ASSIGNEE,
  PERIOD_CHOICE_LABELS,
  readDetectionState,
  withChanges,
} from './url-state';

export type Changes = Partial<Record<keyof typeof DETECTION_PARAMS, string | null>>;

/** O status na visão de incidentes: "novo" é o aberto, e "legítimo" é só de alerta (não aparece). */
const STATUS_LABELS_INCIDENTS: Readonly<Partial<Record<(typeof FINDING_STATUSES)[number], string>>> = {
  new: 'Aberto',
  investigating: 'Em análise',
  resolved: 'Resolvido',
};

/** Por que a vulnerabilidade não está na lista sem tipo (decisão de 27/11/2026). */
const VULNERABILITY_HINT =
  'Vulnerabilidade (CVE, falha no código) é risco mapeado, não ataque: só aparece com este tipo.';

type ParamKey = keyof typeof DETECTION_PARAMS;
/** O que o "Mais filtros" de cada lista mostra: o contador do botão conta os que estão na URL. */
const MORE_KEYS_COMMON: readonly ParamKey[] = [
  'severity',
  'status',
  'source',
  'accountId',
  'tactic',
  'technique',
];
const MORE_KEYS: Readonly<Record<'alerts' | 'incidents', readonly ParamKey[]>> = {
  alerts: [...MORE_KEYS_COMMON, 'sort', 'type'],
  incidents: [...MORE_KEYS_COMMON, 'unassigned', 'sort'],
};

/**
 * Os filtros das listas de alertas e de incidentes e das análises, numa linha: a busca, o período e "Mais filtros" (a
 * severidade, o status, a fonte, a conta, o MITRE, o tipo, o responsável e a ordem, numa janela que só vale no "Aplicar").
 * Fora da linha, discreto, o "Limpar filtros". Tudo fica na URL. Nas análises (MITRE e cobertura), só o período vale.
 */
export function FilterBar({
  state,
  params,
  periodOptions,
  onChange,
  analysis,
  types = false,
}: {
  state: DetectionState;
  /**
   * Com os casos (ligados ou em medição), o filtro "Tipo" (E-06) tem os três tipos: detecção e postura vêm do caso do
   * alerta. Sem eles, só "Vulnerabilidade", que vem da regra do alerta e não precisa de caso.
   */
  types?: boolean;
  params: URLSearchParams;
  /** Os períodos que cabem no histórico do plano. */
  periodOptions: readonly FindingPeriod[];
  onChange: (changes: Changes) => void;
  analysis: boolean;
}) {
  const accounts = useCloudAccounts(true);
  const { filters, view } = state;
  const hasFilters = FILTER_KEYS.some((key) => params.get(DETECTION_PARAMS[key]));
  const listView = view === 'incidents' ? 'incidents' : 'alerts';

  return (
    <FilterRow
      search={
        !analysis && (
          <SearchField key={filters.q ?? ''} value={filters.q ?? ''} onSearch={(q) => onChange({ q })} />
        )
      }
      period={
        <PeriodField state={state} periodOptions={periodOptions} onChange={onChange} allHistory={!analysis} />
      }
      more={
        !analysis && (
          <MoreFilters params={params} count={countParams(params, MORE_KEYS[listView])} onApply={onChange}>
            {(draft, change) => {
              const {
                filters: draftFilters,
                sort: draftSort,
                findingType: draftType,
              } = readDetectionState(draft);
              return (
                <>
                  <SelectField
                    label="Severidade"
                    value={draftFilters.severity ?? ''}
                    onChange={(value) => change({ severity: value || null })}
                    options={[
                      { value: '', label: 'Todas' },
                      ...FINDING_SEVERITIES.map((value) => ({ value, label: SEVERITY_STYLES[value].label })),
                    ]}
                  />
                  <SelectField
                    label="Status"
                    value={draftFilters.status ?? ''}
                    onChange={(value) => change({ status: value || null })}
                    options={[
                      { value: '', label: 'Todos' },
                      ...FINDING_STATUSES.flatMap((value) => {
                        const label =
                          view === 'incidents'
                            ? STATUS_LABELS_INCIDENTS[value]
                            : FINDING_STATUS_LABELS[value].label;
                        return label ? [{ value, label }] : [];
                      }),
                    ]}
                  />
                  <SelectField
                    label="Fonte"
                    value={draftFilters.source ?? ''}
                    onChange={(value) => change({ source: value || null })}
                    options={[
                      { value: '', label: 'Todas' },
                      ...FINDING_SOURCES.map((value) => ({ value, label: FINDING_SOURCE_LABELS[value] })),
                    ]}
                  />
                  <AccountField
                    accounts={accounts.data}
                    value={draftFilters.accountId ?? ''}
                    onChange={(value) => change({ accountId: value || null })}
                  />
                  <TacticField value={draftFilters.tactic ?? ''} onChange={(tactic) => change({ tactic })} />
                  <TechniqueField
                    value={draft.get(DETECTION_PARAMS.technique) ?? ''}
                    onChange={(technique) => change({ technique })}
                  />
                  {view === 'incidents' && (
                    <SelectField
                      label="Responsável"
                      value={draftFilters.unassigned ? NO_ASSIGNEE : ''}
                      onChange={(value) => change({ unassigned: value || null })}
                      options={[
                        { value: '', label: 'Todos' },
                        { value: NO_ASSIGNEE, label: 'Incidentes sem responsável' },
                      ]}
                    />
                  )}
                  {/* E-06: a lista de alertas também ordena pela gravidade, como a de incidentes. */}
                  <SelectField
                    label="Ordem"
                    value={draftSort === 'severity' ? 'severidade' : ''}
                    onChange={(value) => change({ sort: value || null })}
                    options={[
                      { value: '', label: 'Mais recentes primeiro' },
                      { value: 'severidade', label: 'Mais graves primeiro' },
                    ]}
                  />
                  {/* As vulnerabilidades são risco mapeado, não ataque: ficam fora da lista sem tipo e só aparecem aqui. */}
                  {view === 'alerts' && (
                    <SelectField
                      label="Tipo"
                      value={draftType ? findingTypeSlug(draftType) : ''}
                      onChange={(value) => change({ type: value || null })}
                      className="sm:col-span-2"
                      hint={
                        types
                          ? `${VULNERABILITY_HINT} Detecção e postura vêm do caso do alerta: o que ainda não entrou em caso não aparece nelas.`
                          : VULNERABILITY_HINT
                      }
                      options={[
                        { value: '', label: 'Todos, sem vulnerabilidades' },
                        ...FINDING_TYPES.filter((type) => types || type === 'vulnerability').map((type) => ({
                          value: findingTypeSlug(type),
                          label: FINDING_TYPE_LABELS[type],
                        })),
                      ]}
                    />
                  )}
                </>
              );
            }}
          </MoreFilters>
        )
      }
      onClear={
        hasFilters ? () => onChange(Object.fromEntries(FILTER_KEYS.map((key) => [key, null]))) : undefined
      }
    />
  );
}

/**
 * A linha dos filtros, a mesma em todas as listas: a busca, o período e "Mais filtros". Fora dela, discreto e só com
 * filtro em uso, o "Limpar filtros". No celular, a busca fica em cima e o resto embaixo, com 44 px de altura (E-11).
 */
export function FilterRow({
  search,
  period,
  more,
  onClear,
}: {
  search?: ReactNode;
  period?: ReactNode;
  more?: ReactNode;
  /** Sem filtro em uso, `undefined`: o "Limpar filtros" não aparece. */
  onClear: (() => void) | undefined;
}) {
  return (
    <div
      data-tour="filtros"
      className="space-y-1 max-md:[&_button]:min-h-11 max-md:[&_input]:h-11 max-md:[&_select]:h-11"
    >
      <div className="flex flex-wrap items-end gap-2">
        {search}
        <div className="flex min-w-0 flex-wrap items-end gap-2 max-md:basis-full">
          {period}
          {more}
        </div>
      </div>
      {onClear && (
        <div className="flex justify-end">
          <button
            type="button"
            className="rounded-sm text-xs text-muted-foreground underline underline-offset-2 hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
            onClick={onClear}
          >
            Limpar filtros
          </button>
        </div>
      )}
    </div>
  );
}

/** O período, com o intervalo personalizado ao lado quando escolhido. */
export function PeriodField({
  state,
  periodOptions,
  onChange,
  allHistory = true,
}: {
  state: DetectionState;
  periodOptions: readonly FindingPeriod[];
  onChange: (changes: Changes) => void;
  /** Sem período, todo o histórico (as listas); nas análises, sem período são os últimos 30 dias. */
  allHistory?: boolean;
}) {
  const value =
    state.periodChoice === 'custom' ? CUSTOM_PERIOD : (state.periodChoice ?? (allHistory ? '' : '30d'));
  return (
    <>
      <SelectField
        label="Período"
        className="max-md:flex-1"
        value={value}
        onChange={(next) =>
          onChange(
            next === CUSTOM_PERIOD
              ? {
                  period: CUSTOM_PERIOD,
                  from: state.customDates.from || null,
                  to: state.customDates.to || null,
                }
              : { period: next || null, from: null, to: null },
          )
        }
        options={[
          ...(allHistory ? [{ value: '', label: 'Todo o histórico' }] : []),
          ...FINDING_PERIODS.filter((period) => periodOptions.includes(period)).map((period) => ({
            value: period,
            label: PERIOD_CHOICE_LABELS[period],
          })),
          { value: CUSTOM_PERIOD, label: PERIOD_CHOICE_LABELS.custom },
        ]}
      />
      {state.periodChoice === 'custom' && (
        <CustomRange from={state.customDates.from} to={state.customDates.to} onChange={onChange} />
      )}
    </>
  );
}

/**
 * "Mais filtros": o botão, com quantos filtros dele estão em uso, e a janela com os campos. Os campos mexem num rascunho
 * da URL, que só vale no "Aplicar"; "Cancelar", o X e o Esc fecham sem mudar nada. Ao fechar, o foco volta ao botão.
 */
export function MoreFilters({
  params,
  count,
  onApply,
  children,
}: {
  params: URLSearchParams;
  /** Quantos dos filtros da janela estão em uso. */
  count: number;
  onApply: (changes: Changes) => void;
  /** Os campos, sobre o rascunho. `change` muda só o rascunho. */
  children: (draft: URLSearchParams, change: (changes: Changes) => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState(params);
  const formId = useId();
  const change = (changes: Changes) =>
    setDraft((previous) => withChanges(previous, changes, { keepPage: true }));
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Um campo com erro (a técnica fora do formato) segura o "Aplicar": o foco vai para ele, que já diz o que falta.
    const invalid = event.currentTarget.querySelector<HTMLElement>('[aria-invalid="true"]');
    if (invalid) {
      invalid.focus();
      return;
    }
    const changes: Changes = {};
    for (const key of Object.keys(DETECTION_PARAMS) as ParamKey[]) {
      if (key === 'page') continue;
      const next = draft.get(DETECTION_PARAMS[key]);
      if (next !== params.get(DETECTION_PARAMS[key])) changes[key] = next;
    }
    setOpen(false);
    if (Object.keys(changes).length > 0) onApply(changes);
  };
  return (
    <>
      <Button
        variant="secondary"
        className="h-9 max-md:flex-1"
        aria-haspopup="dialog"
        // O nome inteiro num atributo: o leitor de tela ouve "Mais filtros, 3 filtros em uso" em qualquer navegador.
        aria-label={
          count > 0 ? `Mais filtros, ${plural(count, 'filtro em uso', 'filtros em uso')}` : undefined
        }
        onClick={() => {
          setDraft(new URLSearchParams(params));
          setOpen(true);
        }}
      >
        <SlidersHorizontal aria-hidden />
        Mais filtros
        {count > 0 && (
          <span aria-hidden className="text-muted-foreground">
            · {count}
          </span>
        )}
      </Button>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Mais filtros"
        description="Os filtros escolhidos aqui valem ao clicar em Aplicar."
        wide
        footer={
          <>
            <Button variant="ghost" size="sm" className="max-md:min-h-11" onClick={() => setOpen(false)}>
              Cancelar
            </Button>
            <Button type="submit" form={formId} size="sm" className="max-md:min-h-11">
              Aplicar
            </Button>
          </>
        }
      >
        <form
          id={formId}
          onSubmit={apply}
          className="grid items-start gap-3 sm:grid-cols-2 max-md:[&_input]:h-11 max-md:[&_select]:h-11"
        >
          {children(draft, change)}
        </form>
      </Modal>
    </>
  );
}

/** A conta, com a da URL mesmo antes de a lista chegar (ou se ela não estiver mais cadastrada). */
export function AccountField({
  accounts,
  value,
  onChange,
}: {
  accounts: readonly { accountId: string }[] | undefined;
  value: string;
  onChange: (value: string) => void;
}) {
  const list = accounts ?? [];
  return (
    <SelectField
      label="Conta"
      value={value}
      onChange={onChange}
      options={[
        { value: '', label: 'Todas' },
        ...list.map((account) => ({ value: account.accountId, label: account.accountId })),
        ...(value && !list.some((account) => account.accountId === value) ? [{ value, label: value }] : []),
      ]}
    />
  );
}

/** A tática do MITRE, pelo nome em português e o ID. */
export function TacticField({
  value,
  onChange,
}: {
  value: string;
  onChange: (tactic: string | null) => void;
}) {
  return (
    <SelectField
      label="Tática do MITRE"
      value={value}
      onChange={(next) => onChange(next || null)}
      options={[
        { value: '', label: 'Todas' },
        ...MITRE_TACTICS.map((tactic) => ({
          value: tactic.name,
          label: `${TACTIC_LABELS[tactic.name] ?? tactic.name} (${tactic.id})`,
        })),
      ]}
    />
  );
}

/** A busca de texto, com a lupa dentro do campo: vale ao confirmar (Enter ou a lupa), para não pedir à API a cada letra. */
export function SearchField({
  value,
  onSearch,
  placeholder = 'Título, usuário, IP, recurso ou conta',
}: {
  value: string;
  onSearch: (q: string | null) => void;
  placeholder?: string | undefined;
}) {
  const id = useId();
  const [text, setText] = useState(value);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onSearch(text.trim() || null);
  };
  return (
    <form
      role="search"
      onSubmit={submit}
      className="flex min-w-0 flex-1 basis-56 flex-col gap-1 max-md:basis-full"
    >
      <label htmlFor={id} className="text-xs text-muted-foreground">
        Buscar
      </label>
      <div className="relative">
        <Input
          id={id}
          type="search"
          className="h-9 pl-9"
          value={text}
          maxLength={200}
          placeholder={placeholder}
          onChange={(event) => setText(event.target.value)}
        />
        <button
          type="submit"
          aria-label="Buscar"
          className="absolute inset-y-0 left-0 flex w-9 items-center justify-center rounded-l-md text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring max-md:w-11"
        >
          <Search aria-hidden className="size-4" />
        </button>
      </div>
    </form>
  );
}

/** A técnica do MITRE no formato que a API aceita: T1078 ou T1078.004. */
const TECHNIQUE_PATTERN = /^T\d{4}$|^T\d{4}\.\d{3}$/;

/**
 * A técnica do MITRE (T1078 ou T1078.004), num campo do "Mais filtros": vale com o "Aplicar" da janela. Fora do formato,
 * o campo diz o que falta e segura o "Aplicar".
 */
export function TechniqueField({
  value,
  onChange,
}: {
  value: string;
  onChange: (technique: string | null) => void;
}) {
  const id = useId();
  const hintId = useId();
  const [text, setText] = useState(value);
  const normalized = text.trim().toUpperCase();
  const invalid = normalized !== '' && !TECHNIQUE_PATTERN.test(normalized);
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-xs text-muted-foreground">
        Técnica do MITRE
      </label>
      <Input
        id={id}
        className="h-9"
        value={text}
        maxLength={9}
        placeholder="T1078"
        aria-invalid={invalid || undefined}
        aria-describedby={invalid ? hintId : undefined}
        onChange={(event) => {
          setText(event.target.value);
          onChange(event.target.value.trim().toUpperCase() || null);
        }}
      />
      {invalid && (
        <p id={hintId} className="text-xs text-critical-text">
          Use o formato T1078 ou T1078.004.
        </p>
      )}
    </div>
  );
}

/** As datas do intervalo personalizado (de e até, inclusive). */
export function CustomRange({
  from,
  to,
  onChange,
}: {
  from: string;
  to: string;
  onChange: (changes: Changes) => void;
}) {
  const fromId = useId();
  const toId = useId();
  const errorId = useId();
  const inverted = from !== '' && to !== '' && from > to;
  const today = new Date();
  const max = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`;
  return (
    <fieldset className="flex flex-wrap items-end gap-2">
      <legend className="sr-only">Intervalo personalizado</legend>
      <div className="flex flex-col gap-1">
        <label htmlFor={fromId} className="text-xs text-muted-foreground">
          De
        </label>
        <Input
          id={fromId}
          type="date"
          className="h-9 w-40"
          value={from}
          max={max}
          aria-invalid={inverted || undefined}
          aria-describedby={inverted ? errorId : undefined}
          onChange={(event) => onChange({ from: event.target.value || null })}
        />
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={toId} className="text-xs text-muted-foreground">
          Até
        </label>
        <Input
          id={toId}
          type="date"
          className="h-9 w-40"
          value={to}
          max={max}
          onChange={(event) => onChange({ to: event.target.value || null })}
        />
      </div>
      {inverted && (
        <p id={errorId} role="alert" className="basis-full text-xs text-critical-text">
          A data inicial vem depois da final.
        </p>
      )}
      {(from === '' || to === '') && (
        <p className="basis-full text-xs text-muted-foreground">Escolha as duas datas para filtrar.</p>
      )}
    </fieldset>
  );
}
