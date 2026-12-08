import {
  canReadDetectionRules,
  COVERAGE_SITUATION_LABELS,
  COVERAGE_SOURCE_STATE_LABELS,
  type CoverageScenario,
  type CoverageSuggestion,
  DETECTION_HTTP_METHODS,
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_OBSERVE_DEFAULT_HOURS,
  DETECTION_SCENARIO_STATE_LABELS,
  DETECTION_STATUS_CLASSES,
  DETECTION_UA_SELECTORS,
  type DetectionCoverage,
  type DetectionHttpMethod,
  type DetectionList,
  type DetectionListKind,
  type DetectionListPurpose,
  detectionListCreateSchema,
  type DetectionRule,
  type DetectionRuleKind,
  detectionRuleCreateSchema,
  type DetectionStatusClass,
  type DetectionUaSelector,
  mitreTacticsOfTechnique,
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
import {
  isCoverageUnavailable,
  useCoverageRequest,
  useDetectionCoverage,
} from '@/features/detection-coverage/coverage-api';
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
  useSharedIntel,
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
import { TACTIC_LABELS } from '@/features/reports/labels';
import { useMe } from '@/features/session/session';
import { formatRelative } from '@/lib/format';

type Open =
  | { type: 'new-rule'; initial?: RuleDraft }
  | { type: 'rule'; id: string }
  | { type: 'new-list' }
  | { type: 'list'; id: string }
  | { type: 'scenario'; id: string };

const LEVELS = [5, 6, 7, 8, 9, 10, 11, 12].map((level) => ({
  value: String(level),
  label: levelLabel(level),
}));

/**
 * Casos de uso (pedido do responsável de 04/12/2026: "os casos de uso padrão de mercado e os exclusivos do cliente, e
 * sugestões para implementar, de forma simples"). Três partes: o padrão da Verax (o catálogo da Cobertura de detecção,
 * por objetivo, com o MITRE e a situação neste cliente), os exclusivos deste cliente (os limites por rota e as listas de
 * IOCs, cadastrados pela equipe da Verax) e as sugestões (o cliente pede à Verax; a Verax cria a regra). Os
 * administradores do cliente veem tudo; só a Verax muda as regras.
 */
export function DetectionRulesPage() {
  const { data: me } = useMe();
  const scoped = me?.scopeTenantId !== null && me !== undefined;
  const reader = me !== undefined && canReadDetectionRules(me.role);
  const canWrite = me?.permissions.includes('tenants:write') === true;
  const rules = useDetectionRules(scoped && reader);
  const lists = useDetectionLists(scoped && reader);
  const sharedIntel = useSharedIntel(scoped && reader);
  const coverage = useDetectionCoverage(scoped && reader);
  // O nó do cliente ainda numa versão sem a cobertura (404): aviso, não erro; os exclusivos seguem.
  const unavailable = isCoverageUnavailable(coverage.error);
  const [open, setOpen] = useState<Open | null>(null);
  const close = () => setOpen(null);
  const allLists = lists.data?.items ?? [];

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
  const rule = open?.type === 'rule' ? rules.data?.items.find((item) => item.id === open.id) : undefined;
  const list = open?.type === 'list' ? allLists.find((item) => item.id === open.id) : undefined;
  const scenario = open?.type === 'scenario' ? scenarios.find((item) => item.id === open.id) : undefined;
  const title =
    open?.type === 'new-rule'
      ? 'Nova regra'
      : open?.type === 'new-list'
        ? 'Nova lista'
        : (rule?.name ?? list?.name ?? scenario?.title ?? '');

  return (
    <AdminShell
      title="Casos de uso"
      description="O que a Verax detecta neste cliente: os casos de uso do padrão da Verax, as regras exclusivas deste cliente e sugestões do que implementar."
    >
      <CoverageSummary coverage={coverage.data} />
      <section aria-labelledby="casos-padrao" className="space-y-2">
        <div className="space-y-1">
          <h2 id="casos-padrao" className="text-lg font-semibold">
            Padrão Verax
          </h2>
          <p className="max-w-3xl text-sm text-muted-foreground">
            Casos de uso de mercado mantidos pela Verax, cada um com um objetivo de detecção, as táticas do
            MITRE ATT&CK e a situação neste cliente. Clique num caso para ver o objetivo, as fontes e o que
            fazer.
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
              Limites por rota nos logs do balanceador e listas de IOCs, ajustados ao cliente pela equipe da
              Verax. Toda regra nova observa por 24 horas antes de alertar.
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
          emptyDescription="A equipe da Verax cadastra aqui os limites e as listas próprias deste cliente. Veja as sugestões abaixo."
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
          canWrite={canWrite}
          requester={me?.role === 'admin_cliente'}
          onCreateRule={(initial) => setOpen({ type: 'new-rule', initial })}
          onOpenList={(id) => setOpen({ type: 'list', id })}
        />
      )}
      <Sheet
        open={
          open !== null &&
          (open.type.startsWith('new') || rule !== undefined || list !== undefined || scenario !== undefined)
        }
        onOpenChange={(value) => {
          if (!value) close();
        }}
        title={title}
      >
        {open?.type === 'new-rule' && <RuleForm lists={allLists} initial={open.initial} onDone={close} />}
        {open?.type === 'new-list' && <ListForm onDone={close} />}
        {rule !== undefined && <RuleDetail rule={rule} lists={allLists} canWrite={canWrite} onDone={close} />}
        {list !== undefined && <ListDetail list={list} canWrite={canWrite} onDone={close} />}
        {scenario !== undefined && <ScenarioDetail scenario={scenario} />}
      </Sheet>
    </AdminShell>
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
function CoverageSummary({ coverage }: { coverage: DetectionCoverage | undefined }) {
  if (coverage === undefined || !coverage.catalog.available) return null;
  const standard = coverage.scenarios.filter((scenario) => !scenario.perCustomer);
  const count = (situation: CoverageScenario['situation']) =>
    standard.filter((scenario) => scenario.situation === situation).length;
  const items = [
    { label: 'Ativos', value: count('active') },
    { label: 'Precisam de fonte', value: count('needs_source') },
    { label: 'Em teste', value: standard.filter((scenario) => scenario.state === 'em_teste').length },
    { label: 'Regras exclusivas', value: coverage.customRules?.total ?? 0 },
    { label: 'Sugestões', value: coverage.suggestions?.length ?? 0 },
  ];
  return (
    <dl aria-label="Resumo dos casos de uso" className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {items.map((item) => (
        <div key={item.label} className="rounded-xl border bg-surface p-3">
          <dt className="text-xs text-muted-foreground">{item.label}</dt>
          <dd className="text-2xl font-semibold tabular-nums">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ScenarioDetail({ scenario }: { scenario: CoverageScenario }) {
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
      {scenario.quietExpected && (
        <p className="text-muted-foreground">Evento raro por natureza: silêncio aqui é o esperado.</p>
      )}
    </div>
  );
}

/**
 * As sugestões: o cliente pede à Verax (o pedido fica na trilha dele, e a Verax o vê aqui, na própria sugestão; nenhum
 * aviso sai para a equipe, então a tela não promete resposta); a equipe da Verax cria a regra já preenchida, abre a lista
 * ou vai às fontes.
 */
function Suggestions({
  coverage,
  canWrite,
  requester,
  onCreateRule,
  onOpenList,
}: {
  coverage: DetectionCoverage | undefined;
  canWrite: boolean;
  requester: boolean;
  onCreateRule: (initial: RuleDraft) => void;
  onOpenList: (id: string) => void;
}) {
  const request = useCoverageRequest();
  const suggestions = coverage?.suggestions ?? [];
  return (
    <section aria-labelledby="casos-sugestoes" className="space-y-2">
      <div className="space-y-1">
        <h2 id="casos-sugestoes" className="text-lg font-semibold">
          Sugestões
        </h2>
        <p className="max-w-3xl text-sm text-muted-foreground">
          {canWrite
            ? 'O que implementar neste cliente, tirado das fontes, das regras e das rotas que o ambiente já conhece.'
            : 'O que vale implementar neste cliente. "Pedir à Verax" registra o pedido na auditoria deste cliente, e ele aparece para a equipe da Verax nesta sugestão.'}
        </p>
      </div>
      <FormError error={request.error} />
      {coverage === undefined ? null : suggestions.length === 0 ? (
        <EmptyState
          title="Nenhuma sugestão"
          description="Nada a implementar agora com o que o ambiente já conhece."
        />
      ) : (
        <ul className="divide-y divide-border rounded-md border border-border">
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
                      {canWrite ? 'Pedido pelo cliente ' : 'Pedido à Verax '}
                      {formatRelative(suggestion.requestedAt)}.
                    </p>
                  )}
                </div>
                <SuggestionAction
                  suggestion={suggestion}
                  canWrite={canWrite}
                  requester={requester}
                  busy={request.isPending && request.variables === suggestion.key}
                  onRequest={() => request.mutate(suggestion.key)}
                  onCreateRule={onCreateRule}
                  onOpenList={onOpenList}
                />
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function SuggestionAction({
  suggestion,
  canWrite,
  requester,
  busy,
  onRequest,
  onCreateRule,
  onOpenList,
}: {
  suggestion: CoverageSuggestion;
  canWrite: boolean;
  requester: boolean;
  busy: boolean;
  onRequest: () => void;
  onCreateRule: (initial: RuleDraft) => void;
  onOpenList: (id: string) => void;
}) {
  if (canWrite) {
    if (suggestion.kind === 'route_without_rule' && suggestion.route !== null) {
      // A rota vista pelo motor vem mascarada (`{num}`, `{token}`...): o caminho da regra leva `*` no lugar.
      const route = routeGlobOfSuggestion(suggestion.route);
      return (
        <Button
          size="sm"
          onClick={() =>
            onCreateRule({
              kind: 'route_rate',
              name: `Limite no login ${route}`.slice(0, 80),
              path: route,
              methods: ['POST'],
              statuses: ['4xx'],
              mitre: 'T1110',
            })
          }
        >
          Criar regra
        </Button>
      );
    }
    if (suggestion.kind === 'ioc_rule_missing') {
      return (
        <Button
          size="sm"
          onClick={() => onCreateRule({ kind: 'ioc_match', name: 'Endereços de um incidente', mitre: '' })}
        >
          Criar regra
        </Button>
      );
    }
    if (suggestion.kind === 'ioc_list_empty' && suggestion.list !== null) {
      const id = suggestion.list.id;
      return (
        <Button size="sm" variant="secondary" onClick={() => onOpenList(id)}>
          Abrir lista
        </Button>
      );
    }
    if (suggestion.kind === 'enable_source') {
      return (
        <Link to="/cadastros/contas" className={buttonVariants({ size: 'sm', variant: 'secondary' })}>
          Ver fontes
        </Link>
      );
    }
    return null;
  }
  if (!requester) return null;
  return (
    <Button size="sm" variant="secondary" disabled={busy} onClick={onRequest}>
      {suggestion.requestedAt === null ? 'Pedir à Verax' : 'Pedir de novo'}
    </Button>
  );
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

/** O começo de uma regra nova, vindo de uma sugestão ("Criar regra"). */
interface RuleDraft {
  kind: DetectionRuleKind;
  name: string;
  mitre: string;
  path?: string;
  methods?: DetectionHttpMethod[];
  statuses?: DetectionStatusClass[];
}

function RuleForm({
  lists,
  initial,
  onDone,
}: {
  lists: readonly DetectionList[];
  initial?: RuleDraft | undefined;
  onDone: () => void;
}) {
  const [kind, setKind] = useState<DetectionRuleKind>(initial?.kind ?? 'route_rate');
  const [name, setName] = useState(initial?.name ?? '');
  const [level, setLevel] = useState('10');
  const [mitre, setMitre] = useState(initial?.mitre ?? '');
  const [observeHours, setObserveHours] = useState(String(DETECTION_OBSERVE_DEFAULT_HOURS));
  const [path, setPath] = useState(initial?.path ?? '');
  const [host, setHost] = useState('');
  const [methods, setMethods] = useState<DetectionHttpMethod[]>(initial?.methods ?? []);
  const [statuses, setStatuses] = useState<DetectionStatusClass[]>(initial?.statuses ?? []);
  const [agents, setAgents] = useState('');
  const [key, setKey] = useState<'client' | 'user_agent'>('client');
  const [threshold, setThreshold] = useState('300');
  const [windowMinutes, setWindowMinutes] = useState('1');
  const [allow, setAllow] = useState<string[]>([]);
  const [iocs, setIocs] = useState<string[]>([]);
  const [albTraffic, setAlbTraffic] = useState(true);
  const [findings, setFindings] = useState(true);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateDetectionRule();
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
      observeHours: Number(observeHours),
    };
    const body =
      kind === 'route_rate'
        ? {
            ...common,
            kind,
            spec: {
              specVersion: 1,
              sourceId: null,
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
    create.mutate(input.data, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <SelectInput
        label="Tipo"
        value={kind}
        onChange={(event) => setKind(event.target.value as DetectionRuleKind)}
        options={[
          { value: 'route_rate', label: RULE_KIND_LABELS.route_rate },
          { value: 'ioc_match', label: RULE_KIND_LABELS.ioc_match },
        ]}
      />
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
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        Criar regra
      </Button>
    </form>
  );
}

function RuleDetail({
  rule,
  lists,
  canWrite,
  onDone,
}: {
  rule: DetectionRule;
  lists: readonly DetectionList[];
  canWrite: boolean;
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

function ListForm({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState<DetectionListKind>('ip_cidr');
  const [purpose, setPurpose] = useState<DetectionListPurpose>('ioc');
  const [description, setDescription] = useState('');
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
    create.mutate(input.data, { onSuccess: onDone });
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
  onDone,
}: {
  list: DetectionList;
  canWrite: boolean;
  onDone: () => void;
}) {
  const [page, setPage] = useState(1);
  const [text, setText] = useState('');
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
      <ul className="divide-y divide-border rounded-md border border-border">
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
