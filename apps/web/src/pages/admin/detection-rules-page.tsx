import {
  canReadDetectionRules,
  COVERAGE_SITUATION_LABELS,
  COVERAGE_SOURCE_STATE_LABELS,
  type CoverageScenario,
  type CoverageSuggestion,
  coverageNewCaseSchema,
  type DetectionAiProposal,
  DETECTION_HTTP_METHODS,
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_OBSERVE_DEFAULT_HOURS,
  DETECTION_SCENARIO_STATE_LABELS,
  DETECTION_STATUS_CLASSES,
  DETECTION_TUNING_SCENARIOS,
  DETECTION_UA_SELECTORS,
  type DetectionCoverage,
  type DetectionHttpMethod,
  type DetectionList,
  type DetectionListKind,
  type DetectionListPurpose,
  type DetectionListCreate,
  detectionListCreateSchema,
  detectionListUpdateSchema,
  type DetectionRule,
  type DetectionRuleCreate,
  type DetectionRuleKind,
  detectionRuleCreateSchema,
  type DetectionStatusClass,
  type DetectionTuning,
  type DetectionTuningScenario,
  type DetectionUaSelector,
  type IocMatchSpec,
  type LoginTuning,
  loginTuningEffects,
  mitreTacticsOfTechnique,
  type RouteRateSpec,
  routeGlobOfSuggestion,
  type SharedIntelStatus,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { Link } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { buttonVariants } from '@/components/ui/button-variants';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import { Tag, ToneBadge } from '@/components/ui/status';
import { SEVERITY_STYLES } from '@/design/severity';
import { AdminShell, ConfirmButton, FormError, SelectInput, TextAreaField } from '@/features/admin/admin-ui';
import { fieldErrors } from '@/features/admin/forms';
import { AiChatBar } from '@/features/detection-ai/ai-chat-bar';
import {
  tunedValues,
  useDetectionAiStatus,
  useRequestNewCase,
} from '@/features/detection-ai/detection-ai-api';
import { isCoverageUnavailable, useDetectionCoverage } from '@/features/detection-coverage/coverage-api';
import {
  SITUATION_HINTS,
  SITUATION_ORDER,
  SITUATION_TONES,
  SOURCE_STATE_TONES,
  STATE_HINTS,
  STATE_TONES,
  sourceAction,
  sourceLabel,
  suggestionText,
} from '@/features/detection-coverage/labels';
import {
  ENTRIES_PAGE_SIZE,
  useAddDetectionEntries,
  useCreateDetectionList,
  useCreateDetectionRule,
  useDeleteDetectionEntry,
  useDeleteDetectionList,
  useDeleteDetectionRule,
  useDetectionListEntries,
  useDetectionLists,
  useDetectionRules,
  useDetectionTunings,
  useSharedIntel,
  useUpdateDetectionList,
  useUpdateDetectionRule,
} from '@/features/detection-rules/detection-rules-api';
import {
  LIST_KIND_LABELS,
  LIST_PURPOSE_LABELS,
  levelLabel,
  parseEntryLines,
  RULE_KIND_LABELS,
  ruleState,
  ruleSummary,
} from '@/features/detection-rules/detection-rules-labels';
import { TuningForm, TuningSummary } from '@/features/detection-rules/tuning-panel';
import { TACTIC_LABELS } from '@/features/reports/labels';
import { useMe } from '@/features/session/session';
import { formatRelative } from '@/lib/format';

type Open =
  | { type: 'new-rule'; initial?: RuleDraft; implementing?: boolean }
  | { type: 'rule'; id: string }
  | { type: 'edit-rule'; id: string }
  /** A lista nova; da IA, já preenchida e com os valores a incluir depois de criada. */
  | { type: 'new-list'; initial?: DetectionListCreate; entries?: string[] }
  /** `entries`: os valores propostos pela IA, já no campo de incluir. */
  | { type: 'list'; id: string; entries?: string[] }
  | { type: 'scenario'; id: string }
  | { type: 'tuning'; scenarioId: DetectionTuningScenario; initial?: LoginTuning }
  | { type: 'new-case'; title: string; description: string };

const LEVELS = [5, 6, 7, 8, 9, 10, 11, 12].map((level) => ({
  value: String(level),
  label: levelLabel(level),
}));

const TUNABLE: ReadonlySet<string> = new Set(DETECTION_TUNING_SCENARIOS);

/**
 * Casos de uso (pedido do responsável de 04/12/2026: "os casos de uso padrão de mercado e os exclusivos do cliente, e
 * sugestões para implementar, de forma simples"). Três partes: o padrão da Verax (o catálogo da Cobertura de detecção,
 * por objetivo, com o MITRE e a situação neste cliente), os exclusivos deste cliente (os limites por rota, as listas de
 * IOCs e os casos de uso do padrão com parâmetros ajustados) e as sugestões. Desde 08/12/2026, "Implementar" no lugar do
 * "Pedir à Verax": o administrador do cliente e a equipe da Verax implementam a sugestão (os parâmetros, a regra, a
 * lista), e tudo fica editável depois. Num servidor de antes (os parâmetros respondem 404), só a Verax grava.
 */
export function DetectionRulesPage() {
  const { data: me } = useMe();
  const scoped = me?.scopeTenantId !== null && me !== undefined;
  const reader = me !== undefined && canReadDetectionRules(me.role);
  const rules = useDetectionRules(scoped && reader);
  const lists = useDetectionLists(scoped && reader);
  const sharedIntel = useSharedIntel(scoped && reader);
  const coverage = useDetectionCoverage(scoped && reader);
  const tunings = useDetectionTunings(scoped && reader);
  // A conversa com a IA: um servidor de antes responde 404 e a barra não aparece; desligada para o cliente, também.
  const ai = useDetectionAiStatus(scoped && reader);
  // O nó do cliente ainda numa versão sem a cobertura (404): aviso, não erro; os exclusivos seguem.
  const unavailable = isCoverageUnavailable(coverage.error);
  // Sem os parâmetros (404), o servidor é de antes: só a equipe da Verax grava nele (`tenants:write`).
  const oldServer = isCoverageUnavailable(tunings.error);
  const canWrite = tunings.data?.canWrite ?? me?.permissions.includes('tenants:write') === true;
  const [open, setOpen] = useState<Open | null>(null);
  const close = () => setOpen(null);
  const allLists = lists.data?.items ?? [];
  const tuningItems = tunings.data?.items ?? [];

  if (me !== undefined && !reader) {
    return (
      <EmptyState
        title="Só para administradores"
        description="Os casos de uso do cliente ficam com os administradores e com a equipe da Verax."
      />
    );
  }

  const ruleColumns: Column<DetectionRule>[] = [
    {
      key: 'nome',
      card: 'title',
      header: 'Regra',
      cell: (row) => (
        <button
          type="button"
          className="text-left hover:underline"
          onClick={() => setOpen({ type: 'rule', id: row.id })}
        >
          {row.name}
        </button>
      ),
    },
    { key: 'tipo', header: 'Tipo', cell: (row) => RULE_KIND_LABELS[row.kind] },
    {
      key: 'o-que',
      header: 'O que detecta',
      className: 'min-w-64',
      cell: (row) => ruleSummary(row, allLists),
    },
    {
      key: 'mitre',
      header: 'MITRE',
      className: 'whitespace-nowrap',
      cell: (row) => ruleMitre(row.mitre),
    },
    { key: 'nivel', header: 'Nível', className: 'whitespace-nowrap', cell: (row) => levelLabel(row.level) },
    { key: 'estado', header: 'Estado', cell: (row) => ruleState(row) },
    {
      key: 'deteccoes',
      header: 'Detecções',
      className: 'whitespace-nowrap',
      cell: (row) =>
        row.lastMatchAt === null ? '0' : `${row.matchCount} (última ${formatRelative(row.lastMatchAt)})`,
    },
  ];
  const listColumns: Column<DetectionList>[] = [
    {
      key: 'nome',
      card: 'title',
      header: 'Lista',
      cell: (row) => (
        <button
          type="button"
          className="text-left hover:underline"
          onClick={() => setOpen({ type: 'list', id: row.id })}
        >
          {row.name}
        </button>
      ),
    },
    { key: 'tipo', header: 'Tipo', cell: (row) => LIST_KIND_LABELS[row.kind] },
    { key: 'finalidade', header: 'Finalidade', cell: (row) => LIST_PURPOSE_LABELS[row.purpose] },
    { key: 'valores', header: 'Valores', cell: (row) => String(row.entries) },
  ];
  const scenarios = coverage.data?.scenarios ?? [];
  const standard = scenarios
    .filter((scenario) => !scenario.perCustomer)
    .sort((a, b) => SITUATION_ORDER[a.situation] - SITUATION_ORDER[b.situation]);
  const detectors = scenarios.filter((scenario) => scenario.perCustomer);
  const scenarioTitle = (id: string): string =>
    scenarios.find((item) => item.id === id)?.title ?? `Caso de uso ${id}`;
  const rule =
    open?.type === 'rule' || open?.type === 'edit-rule'
      ? rules.data?.items.find((item) => item.id === open.id)
      : undefined;
  const list = open?.type === 'list' ? allLists.find((item) => item.id === open.id) : undefined;
  const scenario = open?.type === 'scenario' ? scenarios.find((item) => item.id === open.id) : undefined;
  const tuning =
    open?.type === 'tuning' ? tuningItems.find((item) => item.scenarioId === open.scenarioId) : undefined;
  const tuned = tuningItems.filter((item) => item.tuning !== null);
  // Um caso de uso com parâmetros, com a fonte ligada e ainda no padrão, vira sugestão de implementar.
  const tuningSuggestions = canWrite
    ? tuningItems.filter((item) => item.tuning === null && item.sourceOn)
    : [];
  const listName = (id: string): string =>
    allLists.find((item) => item.id === id)?.name ?? 'lista não encontrada';
  // "Implementar" num cartão da IA: abre o formulário de sempre, já preenchido; nada grava sem a pessoa confirmar ali.
  const implement = (proposal: DetectionAiProposal) => {
    switch (proposal.kind) {
      case 'tuning': {
        const item = tuningItems.find((entry) => entry.scenarioId === proposal.scenarioId);
        if (item === undefined) return;
        const initial = tunedValues(item.tuning?.values ?? item.defaults, proposal.changes);
        setOpen({ type: 'tuning', scenarioId: item.scenarioId, initial });
        return;
      }
      case 'rule':
        setOpen({ type: 'new-rule', initial: draftOfRule(proposal.rule), implementing: true });
        return;
      case 'list':
        setOpen(
          proposal.targetListId === null
            ? { type: 'new-list', initial: proposal.list, entries: proposal.entries }
            : { type: 'list', id: proposal.targetListId, entries: proposal.entries },
        );
        return;
      case 'new_case':
        setOpen({ type: 'new-case', title: proposal.title, description: proposal.description });
    }
  };
  const title =
    open?.type === 'new-rule'
      ? 'Nova regra'
      : open?.type === 'new-list'
        ? 'Nova lista'
        : open?.type === 'new-case'
          ? 'Pedir caso de uso novo à Verax'
          : open?.type === 'edit-rule'
            ? `Editar: ${rule?.name ?? ''}`
            : tuning !== undefined
              ? scenarioTitle(tuning.scenarioId)
              : (rule?.name ?? list?.name ?? scenario?.title ?? '');

  return (
    <AdminShell
      title="Casos de uso"
      description="O que a Verax detecta neste cliente: os casos de uso do padrão da Verax, as regras exclusivas deste cliente e sugestões do que implementar."
    >
      <CoverageSummary coverage={coverage.data} extraSuggestions={tuningSuggestions.length} />
      {ai.data?.enabled === true && me?.scopeTenantId != null && (
        <AiChatBar
          key={`${me.scopeTenantId}:${String(ai.data.limitReached)}`}
          status={{ ...ai.data, canImplement: ai.data.canImplement && canWrite }}
          storageKey={me.scopeTenantId}
          canRequestCase={me.role === 'admin_cliente'}
          labels={{ scenarioTitle, listName }}
          onImplement={implement}
        />
      )}
      <section aria-labelledby="casos-padrao" className="space-y-2">
        <div className="space-y-1">
          <h2 id="casos-padrao" className="text-lg font-semibold">
            Padrão Verax
          </h2>
          <p className="max-w-3xl text-sm text-muted-foreground">
            Casos de uso de mercado mantidos pela Verax, cada um com um objetivo de detecção, as táticas do
            MITRE ATT&CK e a situação neste cliente. Clique num caso para ver o objetivo, as fontes, os
            parâmetros e o que fazer.
          </p>
        </div>
        {unavailable ? (
          <EmptyState
            title="Ainda não disponível neste ambiente"
            description="O ambiente deste cliente está numa versão sem os casos de uso do padrão e sem as sugestões. Eles aparecem quando o ambiente for atualizado; as regras exclusivas abaixo seguem valendo."
          />
        ) : coverage.data !== undefined && !coverage.data.catalog.available ? (
          <EmptyState
            title="Catálogo indisponível"
            description="Esta versão do ambiente não trouxe o catálogo dos casos de uso. Fale com a Verax."
          />
        ) : (
          <DataTable
            caption="Casos de uso do padrão Verax"
            columns={scenarioColumns((id) => setOpen({ type: 'scenario', id }))}
            rows={coverage.data ? standard : undefined}
            rowKey={(row) => row.id}
            page={1}
            pageSize={Math.max(standard.length, 1)}
            total={standard.length}
            onPageChange={() => undefined}
            loading={coverage.isPending}
            error={coverage.error}
            onRetry={() => void coverage.refetch()}
            emptyTitle="Nenhum caso de uso"
            emptyDescription="O catálogo não tem caso de uso visível para este cliente."
          />
        )}
      </section>
      {sharedIntel.data !== undefined && sharedIntel.data.state !== 'off' && (
        <SharedIntelCard status={sharedIntel.data} />
      )}
      <section aria-labelledby="casos-exclusivos" className="space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h2 id="casos-exclusivos" className="text-lg font-semibold">
              Exclusivos deste cliente
            </h2>
            <p className="max-w-3xl text-sm text-muted-foreground">
              Limites por rota nos logs do balanceador, listas de IOCs e os casos de uso do padrão com
              parâmetros ajustados a este cliente. Toda regra nova observa por 24 horas antes de alertar.
              {detectors.length > 0 &&
                ` Detectores: ${detectors.map((item) => `${item.title} (${COVERAGE_SITUATION_LABELS[item.situation]})`).join('; ')}.`}
            </p>
          </div>
          {canWrite && (
            <span className="flex flex-wrap gap-2">
              <Button onClick={() => setOpen({ type: 'new-rule' })}>Nova regra</Button>
              <Button variant="secondary" onClick={() => setOpen({ type: 'new-list' })}>
                Nova lista
              </Button>
            </span>
          )}
        </div>
        {tuned.length > 0 && (
          <TunedList
            items={tuned}
            titleOf={scenarioTitle}
            canWrite={canWrite}
            onEdit={(scenarioId) => setOpen({ type: 'tuning', scenarioId })}
          />
        )}
        <h3 className="text-base font-semibold">Regras</h3>
        <DataTable
          caption="Regras de detecção do cliente"
          columns={ruleColumns}
          rows={rules.data?.items}
          rowKey={(row) => row.id}
          page={1}
          pageSize={rules.data?.limit ?? 50}
          total={rules.data?.items.length ?? 0}
          onPageChange={() => undefined}
          loading={rules.isPending}
          error={rules.error}
          onRetry={() => void rules.refetch()}
          emptyTitle="Nenhuma regra exclusiva"
          emptyDescription="Os limites e as listas próprias deste cliente ficam aqui. Veja as sugestões abaixo."
        />
        <h3 className="text-base font-semibold">Listas</h3>
        <DataTable
          caption="Listas das regras do cliente"
          columns={listColumns}
          rows={lists.data?.items}
          rowKey={(row) => row.id}
          page={1}
          pageSize={lists.data?.limit ?? 20}
          total={lists.data?.items.length ?? 0}
          onPageChange={() => undefined}
          loading={lists.isPending}
          error={lists.error}
          onRetry={() => void lists.refetch()}
          emptyTitle="Nenhuma lista"
          emptyDescription="Endereços de um incidente (IOCs) ou isenções para os limites."
        />
      </section>
      {!unavailable && (
        <Suggestions
          coverage={coverage.data}
          tuningSuggestions={tuningSuggestions}
          titleOf={scenarioTitle}
          canWrite={canWrite}
          verax={me?.role === 'admin_verax'}
          oldServer={oldServer && !canWrite}
          onCreateRule={(initial) => setOpen({ type: 'new-rule', initial, implementing: true })}
          onOpenList={(id) => setOpen({ type: 'list', id })}
          onTune={(scenarioId) => setOpen({ type: 'tuning', scenarioId })}
        />
      )}
      <Sheet
        open={
          open !== null &&
          (open.type.startsWith('new') ||
            rule !== undefined ||
            list !== undefined ||
            scenario !== undefined ||
            tuning !== undefined)
        }
        onOpenChange={(value) => {
          if (!value) close();
        }}
        title={title}
      >
        {open?.type === 'new-rule' && (
          <RuleForm
            lists={allLists}
            initial={open.initial}
            submitLabel={open.implementing === true ? 'Implementar' : 'Criar regra'}
            onDone={close}
          />
        )}
        {open?.type === 'new-list' && (
          <ListForm
            initial={open.initial}
            onDone={(created) =>
              setOpen(
                created !== undefined && (open.entries?.length ?? 0) > 0
                  ? {
                      type: 'list',
                      id: created.id,
                      ...(open.entries !== undefined && { entries: open.entries }),
                    }
                  : null,
              )
            }
          />
        )}
        {open?.type === 'new-case' && (
          <NewCaseForm title={open.title} description={open.description} onDone={close} />
        )}
        {open?.type === 'rule' && rule !== undefined && (
          <RuleDetail
            rule={rule}
            lists={allLists}
            canWrite={canWrite}
            onEdit={() => setOpen({ type: 'edit-rule', id: rule.id })}
            onDone={close}
          />
        )}
        {open?.type === 'edit-rule' && rule !== undefined && (
          <RuleForm
            key={rule.id}
            lists={allLists}
            initial={draftOfRule(rule)}
            editing={rule.id}
            submitLabel="Salvar"
            onDone={() => setOpen({ type: 'rule', id: rule.id })}
          />
        )}
        {list !== undefined && (
          <ListDetail
            key={`${list.id}:${open?.type === 'list' ? (open.entries?.length ?? 0) : 0}`}
            list={list}
            canWrite={canWrite}
            initialEntries={open?.type === 'list' ? open.entries : undefined}
            onDone={close}
          />
        )}
        {scenario !== undefined && (
          <ScenarioDetail
            scenario={scenario}
            tuning={tuningItems.find((item) => item.scenarioId === scenario.id)}
            tunable={TUNABLE.has(scenario.id)}
            oldServer={oldServer}
            canWrite={canWrite}
            onTune={(scenarioId) => setOpen({ type: 'tuning', scenarioId })}
          />
        )}
        {tuning !== undefined && (
          <TuningForm
            key={`${tuning.scenarioId}:${open?.type === 'tuning' && open.initial !== undefined ? 'ia' : ''}`}
            item={tuning}
            initial={open?.type === 'tuning' ? open.initial : undefined}
            onDone={close}
          />
        )}
      </Sheet>
    </AdminShell>
  );
}

/** Os casos de uso do padrão com parâmetros ajustados a este cliente: o que vale agora e o "Editar". */
function TunedList({
  items,
  titleOf,
  canWrite,
  onEdit,
}: {
  items: readonly DetectionTuning[];
  titleOf: (id: string) => string;
  canWrite: boolean;
  onEdit: (scenarioId: DetectionTuningScenario) => void;
}) {
  return (
    <>
      <h3 className="text-base font-semibold">Casos de uso ajustados</h3>
      <ul
        aria-label="Casos de uso ajustados"
        className="divide-y divide-border rounded-field border border-border"
      >
        {items.map((item) => (
          <li key={item.scenarioId} className="flex flex-wrap items-start justify-between gap-3 p-3 text-sm">
            <div className="min-w-0 flex-1 space-y-2">
              <p className="font-medium">{titleOf(item.scenarioId)}</p>
              <TuningSummary item={item} />
            </div>
            {canWrite && (
              <Button size="sm" variant="secondary" onClick={() => onEdit(item.scenarioId)}>
                Editar
              </Button>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}

const SHARED_INTEL_STATE = {
  on: { tone: 'ok', label: 'Ligada' },
  waiting: { tone: 'progress', label: 'Ligada, esperando a primeira lista' },
  // Não aparece: com `off`, a tela não mostra o quadro.
  off: { tone: 'idle', label: 'Desligada' },
} as const satisfies Record<SharedIntelStatus['state'], { tone: 'ok' | 'progress' | 'idle'; label: string }>;

/**
 * A proteção compartilhada da Verax: a lista de IOCs gerenciada pela Verax (indicadores de atacantes confirmados em
 * incidentes de outros clientes, sem dizer de qual), usada nas regras de IOC. Ninguém edita aqui: só a situação. Só
 * aparece com a proteção ligada pela Verax (`off` não mostra o quadro: o painel não fala de um compartilhamento que
 * ainda não existe).
 */
function SharedIntelCard({ status }: { status: SharedIntelStatus }) {
  const state = SHARED_INTEL_STATE[status.state];
  return (
    <Card aria-labelledby="protecao-compartilhada">
      <CardHeader>
        <div className="space-y-1">
          <CardTitle id="protecao-compartilhada">Proteção compartilhada da Verax</CardTitle>
          <CardDescription>
            Endereços confirmados como atacantes em incidentes de outros clientes da Verax, sem identificar de
            onde vieram. O tráfego do balanceador e a origem dos alertas são comparados com eles: quando um
            aparece, a severidade do alerta sobe um degrau e, se o endereço foi confirmado em mais de um
            cliente, sai também o alerta “Indicador visto em outro cliente da Verax”.
          </CardDescription>
        </div>
        <Tag>Gerenciada pela Verax</Tag>
      </CardHeader>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
        <ToneBadge tone={state.tone}>{state.label}</ToneBadge>
        {status.state === 'on' && (
          <span>
            {status.indicators.toLocaleString('pt-BR')}{' '}
            {status.indicators === 1 ? 'indicador em vigor' : 'indicadores em vigor'}
          </span>
        )}
        {status.updatedAt !== null && <span>Lista publicada {formatRelative(status.updatedAt)}</span>}
        {status.contributing && (
          <span className="text-muted-foreground">
            Este servidor também contribui com os incidentes confirmados dele.
          </span>
        )}
      </div>
    </Card>
  );
}

/** A técnica da regra e as táticas dela (pela matriz do ATT&CK). */
function ruleMitre(technique: string | null): string {
  if (technique === null) return 'sem técnica';
  const tactics = mitreTacticsOfTechnique(technique).map((tactic) => TACTIC_LABELS[tactic] ?? tactic);
  return tactics.length === 0 ? technique : `${technique} · ${tactics.join(', ')}`;
}

function scenarioColumns(onOpen: (id: string) => void): Column<CoverageScenario>[] {
  return [
    {
      key: 'caso',
      card: 'title',
      header: 'Caso de uso',
      className: 'min-w-56',
      cell: (row) => (
        <button type="button" className="text-left hover:underline" onClick={() => onOpen(row.id)}>
          {row.title}
        </button>
      ),
    },
    {
      key: 'situacao',
      card: 'status',
      header: 'Situação',
      className: 'whitespace-nowrap',
      cell: (row) => (
        <ToneBadge tone={SITUATION_TONES[row.situation]}>
          {COVERAGE_SITUATION_LABELS[row.situation]}
        </ToneBadge>
      ),
    },
    {
      key: 'homologacao',
      header: 'Homologação',
      className: 'whitespace-nowrap',
      cell: (row) => (
        <ToneBadge tone={STATE_TONES[row.state] ?? 'idle'}>
          {DETECTION_SCENARIO_STATE_LABELS[row.state]}
        </ToneBadge>
      ),
    },
    {
      key: 'mitre',
      header: 'MITRE ATT&CK',
      cell: (row) =>
        row.mitre.tactics.length === 0 ? (
          <span className="text-muted-foreground">
            {row.providerDetection ? 'pelo tipo de cada achado' : 'sem tática mapeada'}
          </span>
        ) : (
          row.mitre.tactics.map((tactic) => TACTIC_LABELS[tactic] ?? tactic).join(', ')
        ),
    },
    {
      key: 'fontes',
      header: 'Fontes',
      className: 'min-w-48',
      cell: (row) => (
        <ul className="flex flex-wrap gap-x-3 gap-y-1">
          {row.sources.map((item) => (
            <li key={item.source}>
              <ToneBadge tone={SOURCE_STATE_TONES[item.state]} className="text-xs">
                {sourceLabel(item.source)}
                <span className="sr-only">: {COVERAGE_SOURCE_STATE_LABELS[item.state]}</span>
              </ToneBadge>
            </li>
          ))}
        </ul>
      ),
    },
  ];
}

/**
 * Os números do topo: o que já roda (ativo), o que precisa de fonte, o que ainda está em teste (a homologação, à parte da
 * situação: um caso ativo pode estar em teste) e o que há para implementar.
 */
function CoverageSummary({
  coverage,
  extraSuggestions,
}: {
  coverage: DetectionCoverage | undefined;
  /** As sugestões que não vêm da cobertura (os casos de uso com parâmetros ainda no padrão). */
  extraSuggestions: number;
}) {
  if (coverage === undefined || !coverage.catalog.available) return null;
  const standard = coverage.scenarios.filter((scenario) => !scenario.perCustomer);
  const count = (situation: CoverageScenario['situation']) =>
    standard.filter((scenario) => scenario.situation === situation).length;
  const items = [
    { label: 'Ativos', value: count('active') },
    { label: 'Precisam de fonte', value: count('needs_source') },
    { label: 'Em teste', value: standard.filter((scenario) => scenario.state === 'em_teste').length },
    { label: 'Regras exclusivas', value: coverage.customRules?.total ?? 0 },
    { label: 'Sugestões', value: (coverage.suggestions?.length ?? 0) + extraSuggestions },
  ];
  return (
    <dl aria-label="Resumo dos casos de uso" className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {items.map((item) => (
        <div key={item.label} className="glass rounded-panel p-4">
          <dt className="text-xs text-muted-foreground">{item.label}</dt>
          <dd className="text-metric tabular-nums">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ScenarioDetail({
  scenario,
  tuning,
  tunable,
  oldServer,
  canWrite,
  onTune,
}: {
  scenario: CoverageScenario;
  tuning: DetectionTuning | undefined;
  /** O caso de uso tem parâmetros (`DETECTION_TUNING_SCENARIOS`). */
  tunable: boolean;
  /** O servidor é de antes: os parâmetros chegam com a atualização. */
  oldServer: boolean;
  canWrite: boolean;
  onTune: (scenarioId: DetectionTuningScenario) => void;
}) {
  return (
    <div className="space-y-4 text-sm">
      <p>
        <ToneBadge tone={SITUATION_TONES[scenario.situation]}>
          {COVERAGE_SITUATION_LABELS[scenario.situation]}
        </ToneBadge>
        <span className="mt-1 block text-muted-foreground">{SITUATION_HINTS[scenario.situation]}</span>
      </p>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2">
        <dt className="text-muted-foreground">Objetivo</dt>
        <dd>{scenario.goal}</dd>
        <dt className="text-muted-foreground">Homologação</dt>
        <dd>
          {DETECTION_SCENARIO_STATE_LABELS[scenario.state]}
          {STATE_HINTS[scenario.state] !== undefined && (
            <span className="block text-muted-foreground">{STATE_HINTS[scenario.state]}</span>
          )}
        </dd>
        <dt className="text-muted-foreground">Severidade</dt>
        <dd>
          {scenario.severity === 'from_source'
            ? 'A do provedor, achado a achado'
            : SEVERITY_STYLES[scenario.severity].label}
        </dd>
        <dt className="text-muted-foreground">MITRE</dt>
        <dd>
          {scenario.mitre.tactics.length === 0 && scenario.mitre.techniques.length === 0
            ? scenario.providerDetection
              ? 'Pelo tipo de cada achado do provedor'
              : 'Sem técnica mapeada'
            : [
                ...scenario.mitre.tactics.map((tactic) => TACTIC_LABELS[tactic] ?? tactic),
                ...scenario.mitre.techniques,
              ].join(', ')}
        </dd>
        <dt className="text-muted-foreground">Resposta esperada</dt>
        <dd>{scenario.expectedResponse}</dd>
      </dl>
      <div className="space-y-2">
        <h3 className="font-medium">Fontes neste cliente</h3>
        <ul className="space-y-2">
          {scenario.sources.map((item) => (
            <li key={item.source}>
              <ToneBadge tone={SOURCE_STATE_TONES[item.state]}>
                {sourceLabel(item.source)}: {COVERAGE_SOURCE_STATE_LABELS[item.state]}
              </ToneBadge>
              {item.state !== 'collecting' && (
                <span className="block pl-5 text-muted-foreground">
                  {sourceAction(item.source, item.state)}
                </span>
              )}
            </li>
          ))}
        </ul>
      </div>
      {tunable && (
        <div className="space-y-2">
          <h3 className="font-medium">Parâmetros neste cliente</h3>
          {tuning !== undefined ? (
            <>
              <TuningSummary item={tuning} />
              {canWrite && (
                <Button size="sm" variant="secondary" onClick={() => onTune(tuning.scenarioId)}>
                  {tuning.tuning === null ? 'Implementar' : 'Editar parâmetros'}
                </Button>
              )}
            </>
          ) : (
            oldServer && (
              <p className="text-muted-foreground">
                Os parâmetros deste caso de uso chegam com a atualização do servidor deste cliente.
              </p>
            )
          )}
        </div>
      )}
      {scenario.quietExpected && (
        <p className="text-muted-foreground">Evento raro por natureza: silêncio aqui é o esperado.</p>
      )}
    </div>
  );
}

/**
 * As sugestões, com o "Implementar" (pedido de 08/12/2026, no lugar do "Pedir à Verax"): abre a configuração do que falta,
 * já preenchida (a regra da rota de login, a regra de IOC, a lista vazia, os parâmetros do caso de uso), e ao confirmar
 * vale para o cliente; a fonte que falta leva a Fontes. O administrador do cliente e a equipe da Verax implementam; o
 * pedido antigo à Verax, se houver, aparece como informação.
 */
function Suggestions({
  coverage,
  tuningSuggestions,
  titleOf,
  canWrite,
  verax,
  oldServer,
  onCreateRule,
  onOpenList,
  onTune,
}: {
  coverage: DetectionCoverage | undefined;
  tuningSuggestions: readonly DetectionTuning[];
  titleOf: (id: string) => string;
  canWrite: boolean;
  verax: boolean;
  /** O administrador do cliente num servidor de antes: o "Implementar" chega com a atualização. */
  oldServer: boolean;
  onCreateRule: (initial: RuleDraft) => void;
  onOpenList: (id: string) => void;
  onTune: (scenarioId: DetectionTuningScenario) => void;
}) {
  const suggestions = coverage?.suggestions ?? [];
  const empty = suggestions.length === 0 && tuningSuggestions.length === 0;
  return (
    <section aria-labelledby="casos-sugestoes" className="space-y-2">
      <div className="space-y-1">
        <h2 id="casos-sugestoes" className="text-lg font-semibold">
          Sugestões
        </h2>
        <p className="max-w-3xl text-sm text-muted-foreground">
          O que implementar neste cliente, tirado das fontes, das regras e das rotas que o ambiente já
          conhece.
          {oldServer && ' Implementar pelo painel chega com a atualização do servidor deste cliente.'}
        </p>
      </div>
      {coverage === undefined ? null : empty ? (
        <EmptyState
          title="Nenhuma sugestão"
          description="Nada a implementar agora com o que o ambiente já conhece."
        />
      ) : (
        <ul className="divide-y divide-border rounded-field border border-border">
          {tuningSuggestions.map((item) => (
            <li
              key={`tuning:${item.scenarioId}`}
              className="flex flex-wrap items-start justify-between gap-3 p-3 text-sm"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <p className="font-medium break-words">Ajustar “{titleOf(item.scenarioId)}” a este cliente</p>
                <p className="text-muted-foreground">
                  Hoje vale o padrão da Verax: {loginTuningEffects(item.effective).failuresThenSuccess} Defina
                  quantas falhas e em quanto tempo.
                </p>
              </div>
              <Button size="sm" onClick={() => onTune(item.scenarioId)}>
                Implementar
              </Button>
            </li>
          ))}
          {suggestions.map((suggestion) => {
            const text = suggestionText(suggestion, coverage.scenarios);
            return (
              <li
                key={suggestion.key}
                className="flex flex-wrap items-start justify-between gap-3 p-3 text-sm"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="font-medium break-words">{text.title}</p>
                  <p className="text-muted-foreground">{text.detail}</p>
                  {suggestion.requestedAt !== null && (
                    <p className="text-xs">
                      {verax ? 'Pedido pelo cliente ' : 'Pedido à Verax '}
                      {formatRelative(suggestion.requestedAt)}.
                    </p>
                  )}
                </div>
                {canWrite && (
                  <SuggestionAction
                    suggestion={suggestion}
                    onCreateRule={onCreateRule}
                    onOpenList={onOpenList}
                  />
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/** O "Implementar" de cada tipo de sugestão: o homologar é trabalho da Verax, sem botão. */
function SuggestionAction({
  suggestion,
  onCreateRule,
  onOpenList,
}: {
  suggestion: CoverageSuggestion;
  onCreateRule: (initial: RuleDraft) => void;
  onOpenList: (id: string) => void;
}) {
  const implement = (onClick: () => void) => (
    <Button size="sm" onClick={onClick}>
      Implementar
    </Button>
  );
  switch (suggestion.kind) {
    case 'route_without_rule': {
      if (suggestion.route === null) return null;
      // A rota vista pelo motor vem mascarada (`{num}`, `{token}`...): o caminho da regra leva `*` no lugar.
      const route = routeGlobOfSuggestion(suggestion.route);
      return implement(() =>
        onCreateRule({
          kind: 'route_rate',
          name: `Limite no login ${route}`.slice(0, 80),
          path: route,
          methods: ['POST'],
          statuses: ['4xx'],
          mitre: 'T1110',
        }),
      );
    }
    case 'ioc_rule_missing':
      return implement(() =>
        onCreateRule({ kind: 'ioc_match', name: 'Endereços de um incidente', mitre: '' }),
      );
    case 'ioc_list_empty': {
      const id = suggestion.list?.id;
      return id === undefined ? null : implement(() => onOpenList(id));
    }
    case 'enable_source':
      return (
        <Link to="/cadastros/contas" className={buttonVariants({ size: 'sm' })}>
          Implementar
        </Link>
      );
    case 'scenarios_testing':
      return null;
  }
}

/** Marca e desmarca um valor numa lista de opções. */
function toggle<T>(values: readonly T[], value: T): T[] {
  return values.includes(value) ? values.filter((item) => item !== value) : [...values, value];
}

function Checks<T extends string>({
  legend,
  options,
  values,
  onChange,
  labelOf = (value) => value,
}: {
  legend: string;
  options: readonly T[];
  values: readonly T[];
  onChange: (values: T[]) => void;
  labelOf?: (value: T) => string;
}) {
  return (
    <fieldset className="space-y-1">
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="flex flex-wrap gap-3">
        {options.map((option) => (
          <label key={option} className="flex items-center gap-1 text-sm">
            <input
              type="checkbox"
              checked={values.includes(option)}
              onChange={() => onChange(toggle(values, option))}
            />
            {labelOf(option)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** O começo de uma regra: vindo de uma sugestão ("Implementar") ou de uma regra que se edita (`draftOfRule`). */
interface RuleDraft {
  kind: DetectionRuleKind;
  name: string;
  mitre: string;
  level?: number;
  path?: string;
  host?: string;
  methods?: DetectionHttpMethod[];
  statuses?: DetectionStatusClass[];
  agents?: string;
  key?: 'client' | 'user_agent';
  threshold?: number;
  windowMinutes?: number;
  allow?: string[];
  sourceId?: string | null;
  iocs?: string[];
  albTraffic?: boolean;
  findings?: boolean;
}

/** A regra gravada (ou a proposta pela IA) como o começo do formulário. */
function draftOfRule(rule: DetectionRule | DetectionRuleCreate): RuleDraft {
  const common = { name: rule.name, mitre: rule.mitre ?? '', level: rule.level };
  if (rule.kind === 'route_rate') {
    const spec: RouteRateSpec = rule.spec;
    return {
      ...common,
      kind: 'route_rate',
      path: spec.path,
      host: spec.host ?? '',
      methods: [...spec.methods],
      statuses: [...spec.statusClasses],
      agents: spec.userAgents.join(', '),
      key: spec.key,
      threshold: spec.threshold,
      windowMinutes: spec.windowMinutes,
      allow: [...spec.allowListIds],
      sourceId: spec.sourceId,
    };
  }
  const spec: IocMatchSpec = rule.spec;
  return {
    ...common,
    kind: 'ioc_match',
    iocs: [...spec.listIds],
    albTraffic: spec.albTraffic,
    findings: spec.findings,
  };
}

/**
 * O formulário da regra: a nova (e a de uma sugestão, já preenchida) e a edição de uma existente (`editing`, o id dela),
 * em que o tipo não muda e a observação tem os botões próprios no detalhe.
 */
function RuleForm({
  lists,
  initial,
  editing,
  submitLabel,
  onDone,
}: {
  lists: readonly DetectionList[];
  initial?: RuleDraft | undefined;
  editing?: string;
  submitLabel: string;
  onDone: () => void;
}) {
  const [kind, setKind] = useState<DetectionRuleKind>(initial?.kind ?? 'route_rate');
  const [name, setName] = useState(initial?.name ?? '');
  const [level, setLevel] = useState(String(initial?.level ?? 10));
  const [mitre, setMitre] = useState(initial?.mitre ?? '');
  const [observeHours, setObserveHours] = useState(String(DETECTION_OBSERVE_DEFAULT_HOURS));
  const [path, setPath] = useState(initial?.path ?? '');
  const [host, setHost] = useState(initial?.host ?? '');
  const [methods, setMethods] = useState<DetectionHttpMethod[]>(initial?.methods ?? []);
  const [statuses, setStatuses] = useState<DetectionStatusClass[]>(initial?.statuses ?? []);
  const [agents, setAgents] = useState(initial?.agents ?? '');
  const [key, setKey] = useState<'client' | 'user_agent'>(initial?.key ?? 'client');
  const [threshold, setThreshold] = useState(String(initial?.threshold ?? 300));
  const [windowMinutes, setWindowMinutes] = useState(String(initial?.windowMinutes ?? 1));
  const [allow, setAllow] = useState<string[]>(initial?.allow ?? []);
  const [iocs, setIocs] = useState<string[]>(initial?.iocs ?? []);
  const [albTraffic, setAlbTraffic] = useState(initial?.albTraffic ?? true);
  const [findings, setFindings] = useState(initial?.findings ?? true);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateDetectionRule();
  const update = useUpdateDetectionRule(editing ?? '');
  const saving = editing === undefined ? create : update;
  // A isenção é de endereços; a lista de IOCs, de endereços ou de impressões JA4 (procuradas no log do WAF).
  const usableLists = (purpose: DetectionListPurpose) =>
    lists.filter(
      (item) =>
        item.purpose === purpose && (item.kind === 'ip_cidr' || (purpose === 'ioc' && item.kind === 'ja4')),
    );

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const common = {
      name,
      level: Number(level),
      mitre: mitre.trim() === '' ? null : mitre.trim(),
      ...(editing === undefined && { observeHours: Number(observeHours) }),
    };
    const body =
      kind === 'route_rate'
        ? {
            ...common,
            kind,
            spec: {
              specVersion: 1,
              sourceId: initial?.sourceId ?? null,
              host: host.trim() === '' ? null : host,
              path,
              methods,
              statusClasses: statuses,
              userAgents: agents
                .split(',')
                .map((item) => item.trim())
                .filter((item) => item.length > 0) as DetectionUaSelector[],
              key,
              threshold: Number(threshold),
              windowMinutes: Number(windowMinutes),
              allowListIds: allow,
            },
          }
        : { ...common, kind, spec: { specVersion: 1, listIds: iocs, albTraffic, findings } };
    const input = detectionRuleCreateSchema.safeParse(body);
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    if (editing === undefined) {
      create.mutate(input.data, { onSuccess: onDone });
      return;
    }
    const { kind: _kind, observeHours: _hours, ...changes } = input.data;
    update.mutate(changes, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      {editing === undefined && (
        <SelectInput
          label="Tipo"
          value={kind}
          onChange={(event) => setKind(event.target.value as DetectionRuleKind)}
          options={[
            { value: 'route_rate', label: RULE_KIND_LABELS.route_rate },
            { value: 'ioc_match', label: RULE_KIND_LABELS.ioc_match },
          ]}
        />
      )}
      <Field
        label="Nome"
        value={name}
        maxLength={80}
        onChange={(event) => setName(event.target.value)}
        error={errors['name']}
      />
      <SelectInput
        label="Nível"
        value={level}
        onChange={(event) => setLevel(event.target.value)}
        options={LEVELS}
      />
      <Field
        label="Técnica do MITRE (opcional)"
        hint="Por exemplo, T1499.002 ou T1190."
        value={mitre}
        onChange={(event) => setMitre(event.target.value)}
        error={errors['mitre']}
      />
      {editing === undefined && (
        <Field
          label="Horas de observação"
          hint="Enquanto observa, a regra só conta; 0 alerta já."
          type="number"
          min={0}
          max={168}
          value={observeHours}
          onChange={(event) => setObserveHours(event.target.value)}
          error={errors['observeHours']}
        />
      )}
      {kind === 'route_rate' ? (
        <>
          <Field
            label="Rota"
            hint="Minúsculas, sem query. `*` vale um trecho; `**`, vários. Ex.: /api/v2/consulta ou /api/**."
            value={path}
            onChange={(event) => setPath(event.target.value)}
            error={errors['spec.path']}
          />
          <Field
            label="Host (opcional)"
            value={host}
            onChange={(event) => setHost(event.target.value)}
            error={errors['spec.host']}
          />
          <Checks
            legend="Métodos (nenhum: todos)"
            options={DETECTION_HTTP_METHODS}
            values={methods}
            onChange={setMethods}
          />
          <Checks
            legend="Respostas (nenhuma: todas)"
            options={DETECTION_STATUS_CLASSES}
            values={statuses}
            onChange={setStatuses}
          />
          <Field
            label="User-Agents (opcional)"
            hint={`Separados por vírgula: um grupo (script, browser, bot, tool) ou uma família (${DETECTION_UA_SELECTORS.slice(4, 9).join(', ')}...).`}
            value={agents}
            onChange={(event) => setAgents(event.target.value)}
            error={errors['spec.userAgents']}
          />
          <SelectInput
            label="Contar por"
            value={key}
            onChange={(event) => setKey(event.target.value as 'client' | 'user_agent')}
            options={[
              { value: 'client', label: 'Endereço de origem (IPv4 ou /64)' },
              { value: 'user_agent', label: 'Família do User-Agent (muitos endereços)' },
            ]}
          />
          <Field
            label="Limite (requisições)"
            type="number"
            min={1}
            value={threshold}
            onChange={(event) => setThreshold(event.target.value)}
            error={errors['spec.threshold']}
          />
          <Field
            label="Janela (minutos, de 1 a 60)"
            type="number"
            min={1}
            max={60}
            value={windowMinutes}
            onChange={(event) => setWindowMinutes(event.target.value)}
            error={errors['spec.windowMinutes']}
          />
          <p className="text-sm text-muted-foreground" aria-live="polite">
            {rateEffect(key, Number(threshold), Number(windowMinutes))}
          </p>
          <Checks
            legend="Listas de isenção (os endereços delas não contam)"
            options={usableLists('allow').map((item) => item.id)}
            values={allow}
            onChange={setAllow}
            labelOf={(id) => lists.find((item) => item.id === id)?.name ?? id}
          />
        </>
      ) : (
        <>
          <Checks
            legend="Listas de IOCs"
            options={usableLists('ioc').map((item) => item.id)}
            values={iocs}
            onChange={setIocs}
            labelOf={(id) => lists.find((item) => item.id === id)?.name ?? id}
          />
          {usableLists('ioc').length === 0 && (
            <p className="text-sm text-muted-foreground">
              Nenhuma lista de IOCs ainda: crie uma em “Nova lista” e volte aqui.
            </p>
          )}
          {errors['spec.listIds'] !== undefined && (
            <p className="text-sm text-critical-text">{errors['spec.listIds']}</p>
          )}
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={albTraffic} onChange={() => setAlbTraffic(!albTraffic)} />
            Procurar no tráfego (endereços nos balanceadores, impressões JA4 no log do WAF)
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={findings} onChange={() => setFindings(!findings)} />
            Procurar na origem dos alertas das outras fontes
          </label>
        </>
      )}
      <FormError error={saving.error} />
      <Button type="submit" disabled={saving.isPending}>
        {submitLabel}
      </Button>
    </form>
  );
}

/** A frase do efeito do limite por rota, junto dos números. */
function rateEffect(key: 'client' | 'user_agent', threshold: number, windowMinutes: number): string {
  if (!Number.isInteger(threshold) || threshold < 1 || !Number.isInteger(windowMinutes) || windowMinutes < 1)
    return 'Confira o limite e a janela.';
  const who = key === 'client' ? 'o mesmo endereço' : 'a mesma família de User-Agent (somando os endereços)';
  return `Dispara quando ${who} faz ${threshold} ${threshold === 1 ? 'requisição' : 'requisições'} que casam com a regra em ${windowMinutes} min.`;
}

function RuleDetail({
  rule,
  lists,
  canWrite,
  onEdit,
  onDone,
}: {
  rule: DetectionRule;
  lists: readonly DetectionList[];
  canWrite: boolean;
  onEdit: () => void;
  onDone: () => void;
}) {
  const update = useUpdateDetectionRule(rule.id);
  const remove = useDeleteDetectionRule(rule.id);
  return (
    <div className="space-y-4 text-sm">
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2">
        <dt className="text-muted-foreground">Tipo</dt>
        <dd>{RULE_KIND_LABELS[rule.kind]}</dd>
        <dt className="text-muted-foreground">O que detecta</dt>
        <dd>{ruleSummary(rule, lists)}</dd>
        <dt className="text-muted-foreground">Nível</dt>
        <dd>{levelLabel(rule.level)}</dd>
        <dt className="text-muted-foreground">MITRE</dt>
        <dd>{rule.mitre ?? 'nenhuma técnica'}</dd>
        <dt className="text-muted-foreground">Estado</dt>
        <dd>{ruleState(rule)}</dd>
        <dt className="text-muted-foreground">Detecções</dt>
        <dd>
          {rule.matchCount}
          {rule.lastMatchAt !== null && `, a última ${formatRelative(rule.lastMatchAt)}`} (aproximado)
        </dd>
      </dl>
      {canWrite && (
        <>
          <FormError error={update.error ?? remove.error} />
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={onEdit}>Editar</Button>
            <Button
              variant="secondary"
              disabled={update.isPending}
              onClick={() => update.mutate({ enabled: !rule.enabled })}
            >
              {rule.enabled ? 'Desligar' : 'Ligar'}
            </Button>
            {rule.observing && (
              <Button
                variant="secondary"
                disabled={update.isPending}
                onClick={() => update.mutate({ mode: 'alert', observeHours: 0 })}
              >
                Alertar já
              </Button>
            )}
            {!rule.observing && (
              <Button
                variant="secondary"
                disabled={update.isPending}
                onClick={() => update.mutate({ observeHours: DETECTION_OBSERVE_DEFAULT_HOURS })}
              >
                Observar por 24 h
              </Button>
            )}
            <ConfirmButton
              label="Apagar regra"
              confirmLabel="Confirmar"
              busy={remove.isPending}
              onConfirm={() => remove.mutate(undefined, { onSuccess: onDone })}
            />
          </div>
        </>
      )}
    </div>
  );
}

/** A lista nova; a da IA vem preenchida (`initial`), e `onDone` recebe a criada para abrir com os valores propostos. */
function ListForm({
  initial,
  onDone,
}: {
  initial?: DetectionListCreate | undefined;
  onDone: (created?: DetectionList) => void;
}) {
  const [name, setName] = useState(initial?.name ?? '');
  const [kind, setKind] = useState<DetectionListKind>(initial?.kind ?? 'ip_cidr');
  const [purpose, setPurpose] = useState<DetectionListPurpose>(initial?.purpose ?? 'ioc');
  const [description, setDescription] = useState(initial?.description ?? '');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateDetectionList();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input = detectionListCreateSchema.safeParse({
      name,
      kind,
      purpose,
      description: description.trim() === '' ? null : description,
    });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    create.mutate(input.data, { onSuccess: (created) => onDone(created) });
  };
  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <Field
        label="Nome"
        value={name}
        maxLength={80}
        onChange={(event) => setName(event.target.value)}
        error={errors['name']}
      />
      <SelectInput
        label="Tipo dos valores"
        value={kind}
        onChange={(event) => setKind(event.target.value as DetectionListKind)}
        options={DETECTION_LIST_KINDS.map((value) => ({ value, label: LIST_KIND_LABELS[value] }))}
      />
      <SelectInput
        label="Finalidade"
        value={purpose}
        onChange={(event) => setPurpose(event.target.value as DetectionListPurpose)}
        options={DETECTION_LIST_PURPOSES.map((value) => ({ value, label: LIST_PURPOSE_LABELS[value] }))}
      />
      <TextAreaField
        label="Descrição (opcional)"
        value={description}
        maxLength={200}
        onChange={(event) => setDescription(event.target.value)}
        error={errors['description']}
      />
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        Criar lista
      </Button>
    </form>
  );
}

function ListDetail({
  list,
  canWrite,
  initialEntries,
  onDone,
}: {
  list: DetectionList;
  canWrite: boolean;
  /** Os valores propostos pela IA, já no campo (incluir continua sendo um clique da pessoa). */
  initialEntries?: readonly string[] | undefined;
  onDone: () => void;
}) {
  const [page, setPage] = useState(1);
  const [text, setText] = useState(initialEntries?.join('\n') ?? '');
  const [note, setNote] = useState('');
  const entries = useDetectionListEntries(list.id, page);
  const add = useAddDetectionEntries(list.id);
  const removeEntry = useDeleteDetectionEntry(list.id);
  const remove = useDeleteDetectionList(list.id);
  const parsed = parseEntryLines(text);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (parsed.values.length === 0) return;
    add.mutate(
      {
        entries: parsed.values.map((value) => ({ value, ...(note.trim() !== '' && { note: note.trim() }) })),
      },
      { onSuccess: () => setText('') },
    );
  };
  return (
    <div className="space-y-4 text-sm">
      <p className="text-muted-foreground">
        {LIST_KIND_LABELS[list.kind]} · {LIST_PURPOSE_LABELS[list.purpose]} · {list.entries} valores
        {list.description !== null && ` · ${list.description}`}
      </p>
      {canWrite && (
        <form onSubmit={submit} noValidate className="space-y-3">
          <TextAreaField
            label="Incluir valores (um por linha, até 500 por vez)"
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
          {parsed.overflow && (
            <p className="text-sm text-critical-text">Mais de 500 linhas: só as 500 primeiras vão.</p>
          )}
          <Field
            label="Nota (opcional)"
            value={note}
            maxLength={120}
            onChange={(event) => setNote(event.target.value)}
          />
          <FormError error={add.error} />
          {add.data !== undefined && (
            <p role="status">
              {add.data.added} incluídos, {add.data.duplicates} já estavam na lista.
            </p>
          )}
          <Button type="submit" disabled={add.isPending || parsed.values.length === 0}>
            Incluir
          </Button>
        </form>
      )}
      <ul className="divide-y divide-border rounded-field border border-border">
        {(entries.data?.items ?? []).map((entry) => (
          <li key={entry.id} className="flex flex-wrap items-center justify-between gap-2 p-2">
            <span className="font-mono text-xs">
              {entry.value}
              {!entry.active && ' (vencido)'}
            </span>
            <span className="text-xs text-muted-foreground">{entry.note}</span>
            {canWrite && (
              <Button
                size="sm"
                variant="ghost"
                aria-label={`Tirar ${entry.value}`}
                disabled={removeEntry.isPending}
                onClick={() => removeEntry.mutate(entry.id)}
              >
                Tirar
              </Button>
            )}
          </li>
        ))}
      </ul>
      {(entries.data?.total ?? 0) > ENTRIES_PAGE_SIZE && (
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" disabled={page === 1} onClick={() => setPage(page - 1)}>
            Anteriores
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={page * ENTRIES_PAGE_SIZE >= (entries.data?.total ?? 0)}
            onClick={() => setPage(page + 1)}
          >
            Próximos
          </Button>
        </div>
      )}
      {canWrite && <ListRename list={list} />}
      {canWrite && (
        <>
          <FormError error={remove.error} />
          <ConfirmButton
            label="Apagar lista"
            confirmLabel="Confirmar"
            busy={remove.isPending}
            warning="Os valores saem com ela. A lista usada por uma regra não sai."
            onConfirm={() => remove.mutate(undefined, { onSuccess: onDone })}
          />
        </>
      )}
    </div>
  );
}

/**
 * O caso de uso novo proposto pela IA, que pede lógica nova no motor: vira um pedido à Verax (só o administrador do
 * cliente pede; a Verax avalia). A pessoa revisa o título e a descrição antes de mandar.
 */
function NewCaseForm({
  title,
  description,
  onDone,
}: {
  title: string;
  description: string;
  onDone: () => void;
}) {
  const [name, setName] = useState(title);
  const [text, setText] = useState(description);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const request = useRequestNewCase();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input = coverageNewCaseSchema.safeParse({ title: name, description: text });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    request.mutate(input.data);
  };
  if (request.isSuccess) {
    return (
      <div className="space-y-4 text-sm">
        <p role="status">
          Pedido enviado. A Verax avalia o caso de uso e responde por aqui ou pelo contato de sempre.
        </p>
        <Button variant="secondary" onClick={onDone}>
          Fechar
        </Button>
      </div>
    );
  }
  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Este caso precisa de uma lógica nova no motor de detecção. Ele vai como pedido à Verax; nada muda
        agora.
      </p>
      <Field
        label="Título"
        value={name}
        maxLength={120}
        onChange={(event) => setName(event.target.value)}
        error={errors['title']}
      />
      <TextAreaField
        label="O que detectar"
        value={text}
        rows={6}
        maxLength={1500}
        onChange={(event) => setText(event.target.value)}
        error={errors['description']}
      />
      <FormError error={request.error} />
      <Button type="submit" disabled={request.isPending}>
        Pedir à Verax
      </Button>
    </form>
  );
}

/** O nome e a descrição da lista, editáveis (o tipo e a finalidade não mudam: as regras dependem deles). */
function ListRename({ list }: { list: DetectionList }) {
  const [name, setName] = useState(list.name);
  const [description, setDescription] = useState(list.description ?? '');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const update = useUpdateDetectionList(list.id);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input = detectionListUpdateSchema.safeParse({
      name,
      description: description.trim() === '' ? null : description,
    });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    update.mutate(input.data);
  };
  return (
    <form onSubmit={submit} noValidate className="space-y-3" aria-label="Nome e descrição da lista">
      <Field
        label="Nome da lista"
        value={name}
        maxLength={80}
        onChange={(event) => setName(event.target.value)}
        error={errors['name']}
      />
      <TextAreaField
        label="Descrição da lista (opcional)"
        value={description}
        maxLength={200}
        onChange={(event) => setDescription(event.target.value)}
        error={errors['description']}
      />
      <FormError error={update.error} />
      {update.isSuccess && <p role="status">Lista salva.</p>}
      <Button type="submit" variant="secondary" disabled={update.isPending}>
        Salvar lista
      </Button>
    </form>
  );
}
