import {
  canReadDetectionRules,
  DETECTION_HTTP_METHODS,
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_OBSERVE_DEFAULT_HOURS,
  DETECTION_STATUS_CLASSES,
  DETECTION_UA_SELECTORS,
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
  type SharedIntelStatus,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import { Tag, ToneBadge } from '@/components/ui/status';
import { AdminShell, ConfirmButton, FormError, SelectInput, TextAreaField } from '@/features/admin/admin-ui';
import { fieldErrors } from '@/features/admin/forms';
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
import { useMe } from '@/features/session/session';
import { formatRelative } from '@/lib/format';

type Open =
  { type: 'new-rule' } | { type: 'rule'; id: string } | { type: 'new-list' } | { type: 'list'; id: string };

const LEVELS = [5, 6, 7, 8, 9, 10, 11, 12].map((level) => ({
  value: String(level),
  label: levelLabel(level),
}));

/**
 * Regras de detecção do cliente: os limites por rota nos logs do balanceador e as listas de IOCs, cadastrados pela equipe
 * da Verax. Os administradores do cliente veem o que está valendo; só a Verax muda.
 */
export function DetectionRulesPage() {
  const { data: me } = useMe();
  const scoped = me?.scopeTenantId !== null && me !== undefined;
  const reader = me !== undefined && canReadDetectionRules(me.role);
  const canWrite = me?.permissions.includes('tenants:write') === true;
  const rules = useDetectionRules(scoped && reader);
  const lists = useDetectionLists(scoped && reader);
  const sharedIntel = useSharedIntel(scoped && reader);
  const [open, setOpen] = useState<Open | null>(null);
  const close = () => setOpen(null);
  const allLists = lists.data?.items ?? [];

  if (me !== undefined && !reader) {
    return (
      <EmptyState
        title="Só para administradores"
        description="As regras de detecção do cliente ficam com os administradores e com a equipe da Verax."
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
  const rule = open?.type === 'rule' ? rules.data?.items.find((item) => item.id === open.id) : undefined;
  const list = open?.type === 'list' ? allLists.find((item) => item.id === open.id) : undefined;
  const title =
    open?.type === 'new-rule'
      ? 'Nova regra'
      : open?.type === 'new-list'
        ? 'Nova lista'
        : (rule?.name ?? list?.name ?? '');

  return (
    <AdminShell
      title="Regras de detecção do cliente"
      description="Limites por rota nos logs do balanceador e listas de IOCs, ajustados ao cliente pela equipe da Verax. Toda regra nova observa por 24 horas antes de alertar."
      action={
        canWrite && (
          <span className="flex flex-wrap gap-2">
            <Button onClick={() => setOpen({ type: 'new-rule' })}>Nova regra</Button>
            <Button variant="secondary" onClick={() => setOpen({ type: 'new-list' })}>
              Nova lista
            </Button>
          </span>
        )
      }
    >
      {sharedIntel.data !== undefined && sharedIntel.data.state !== 'off' && (
        <SharedIntelCard status={sharedIntel.data} />
      )}
      <h2 className="text-lg font-semibold">Regras</h2>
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
        emptyTitle="Nenhuma regra"
        emptyDescription="A equipe da Verax cadastra aqui os limites e as listas próprias deste cliente."
      />
      <h2 className="text-lg font-semibold">Listas</h2>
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
      <Sheet
        open={open !== null && (open.type.startsWith('new') || rule !== undefined || list !== undefined)}
        onOpenChange={(value) => {
          if (!value) close();
        }}
        title={title}
      >
        {open?.type === 'new-rule' && <RuleForm lists={allLists} onDone={close} />}
        {open?.type === 'new-list' && <ListForm onDone={close} />}
        {rule !== undefined && <RuleDetail rule={rule} lists={allLists} canWrite={canWrite} onDone={close} />}
        {list !== undefined && <ListDetail list={list} canWrite={canWrite} onDone={close} />}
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

function RuleForm({ lists, onDone }: { lists: readonly DetectionList[]; onDone: () => void }) {
  const [kind, setKind] = useState<DetectionRuleKind>('route_rate');
  const [name, setName] = useState('');
  const [level, setLevel] = useState('10');
  const [mitre, setMitre] = useState('');
  const [observeHours, setObserveHours] = useState(String(DETECTION_OBSERVE_DEFAULT_HOURS));
  const [path, setPath] = useState('');
  const [host, setHost] = useState('');
  const [methods, setMethods] = useState<DetectionHttpMethod[]>([]);
  const [statuses, setStatuses] = useState<DetectionStatusClass[]>([]);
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
  const ipLists = (purpose: DetectionListPurpose) =>
    lists.filter((item) => item.kind === 'ip_cidr' && item.purpose === purpose);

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
            options={ipLists('allow').map((item) => item.id)}
            values={allow}
            onChange={setAllow}
            labelOf={(id) => lists.find((item) => item.id === id)?.name ?? id}
          />
        </>
      ) : (
        <>
          <Checks
            legend="Listas de IOCs"
            options={ipLists('ioc').map((item) => item.id)}
            values={iocs}
            onChange={setIocs}
            labelOf={(id) => lists.find((item) => item.id === id)?.name ?? id}
          />
          {errors['spec.listIds'] !== undefined && (
            <p className="text-sm text-critical-text">{errors['spec.listIds']}</p>
          )}
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={albTraffic} onChange={() => setAlbTraffic(!albTraffic)} />
            Procurar no tráfego dos balanceadores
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
