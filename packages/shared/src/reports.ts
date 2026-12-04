import { z } from 'zod';
import { ALERT_EXCEPTION_FIELDS } from './alert-exceptions.js';
import { casesRequestShape } from './cases.js';
import { CLOUD_PROVIDERS, cloudAccountRefSchema } from './cloud-accounts.js';
import {
  type CloseReason,
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  type FindingSeverity,
  type FindingStatus,
} from './findings.js';
import {
  checkCustomRange,
  customRangeShape,
  HISTORY_PERIOD_DAYS,
  type HistoryPeriod,
  historyPeriodStart,
} from './history.js';
import { INCIDENT_STATUSES, type IncidentStatus } from './incidents.js';
import { MITRE_TACTICS } from './mitre.js';
import { authorSchema, type Author } from './protected-resources.js';

/**
 * Relatórios para especialistas (menu Relatórios) e o resumo MITRE ATT&CK da Torre. Os números saem de funções
 * puras deste arquivo, que a API e o modo de demonstração usam igual: o mesmo achado conta do mesmo jeito nos dois.
 */

/** Períodos dos relatórios. A API recusa o mais longo que o histórico do plano do nó (PR-20): `12m` só com 365 dias. */
export const REPORT_PERIODS = ['24h', '7d', '30d', '90d', '12m'] as const satisfies readonly HistoryPeriod[];
export type ReportPeriod = (typeof REPORT_PERIODS)[number];
export const REPORT_PERIOD_DAYS: Readonly<Record<ReportPeriod, number>> = {
  '24h': HISTORY_PERIOD_DAYS['24h'],
  '7d': HISTORY_PERIOD_DAYS['7d'],
  '30d': HISTORY_PERIOD_DAYS['30d'],
  '90d': HISTORY_PERIOD_DAYS['90d'],
  '12m': HISTORY_PERIOD_DAYS['12m'],
};

export const REPORT_KINDS = [
  'summary',
  'mitre',
  'rules',
  'entities',
  'incidents',
  'coverage',
  'exceptions',
  'quality',
] as const;
export type ReportKind = (typeof REPORT_KINDS)[number];

/** O período de quando nada é pedido. */
export const DEFAULT_REPORT_PERIOD: ReportPeriod = '30d';

/**
 * Um período (`24h` a `12m`) ou, na tela Detecções, um intervalo personalizado (`from` e `to`), nunca os dois. Sem
 * nenhum, os últimos 30 dias. `cases=true`: com os casos valendo para quem pede, o resumo e o MITRE trazem também os deles
 * (nos outros relatórios não muda nada).
 */
export const reportQuerySchema = z
  .strictObject({ period: z.enum(REPORT_PERIODS).optional(), ...customRangeShape, ...casesRequestShape })
  .superRefine(checkCustomRange);
export type ReportQuery = z.infer<typeof reportQuerySchema>;

/** A janela da resposta: um dos períodos ou `custom`, o intervalo personalizado. */
export const REPORT_WINDOW_PERIODS = [...REPORT_PERIODS, 'custom'] as const;
export type ReportWindowPeriod = (typeof REPORT_WINDOW_PERIODS)[number];

const count = z.number().int().min(0);
const minutes = z.number().min(0).nullable();
const severityCounts = z.strictObject({ critical: count, high: count, medium: count, low: count });
const window = { period: z.enum(REPORT_WINDOW_PERIODS), from: z.iso.datetime(), to: z.iso.datetime() };

export const mitreTacticSchema = z.strictObject({
  id: z.string().regex(/^TA\d{4}$/),
  name: z.string().max(100),
  findings: count,
  incidents: count,
  /**
   * Os casos com algum achado desta tática no período: 20 mil alertas iguais são um caso só. Só com os casos
   * (`casesRequestShape`). O achado sem caso (tratado antes deles, esperado por exceção) conta só em `findings`.
   */
  cases: count.optional(),
  /**
   * Técnicas vistas nos achados desta tática, da mais frequente para a menos (até 10). O id tem o mesmo limite da
   * leitura do alerta (32): um id fora do padrão não derruba a Torre.
   */
  techniques: z.array(z.strictObject({ id: z.string().max(32), findings: count })).max(10),
});
export type MitreTactic = z.infer<typeof mitreTacticSchema>;

export const summaryReportSchema = z.strictObject({
  ...window,
  findings: z.strictObject({
    total: count,
    bySeverity: severityCounts,
    byStatus: z.strictObject({ new: count, investigating: count, legitimate: count, resolved: count }),
    bySource: z.array(z.strictObject({ source: z.string().max(32), count })).max(20),
  }),
  incidents: z.strictObject({ opened: count, resolved: count, open: count, bySeverity: severityCounts }),
  /** Tempo médio do achado até a primeira triagem e do incidente até a resolução, em minutos. */
  meanTimeToTriageMinutes: minutes,
  meanTimeToResolveMinutes: minutes,
  /**
   * Os casos abertos no período (pelo relógio do servidor, sem os que já não guardam alerta): em que pé estão agora
   * (`treated` mais `pending` dá `opened`) e, nos tratados, a mediana do tempo da abertura até o último alerta sair de "novo"
   * ou entrar num incidente. Mediana por caso, porque tratar milhares de alertas de uma vez distorce a média por alerta.
   * Só com os casos (`casesRequestShape`).
   */
  cases: z
    .strictObject({ opened: count, treated: count, pending: count, medianMinutesToTreat: minutes })
    .refine((cases) => cases.treated + cases.pending === cases.opened, {
      error: 'tratados e pendentes somam os abertos',
    })
    .optional(),
  /**
   * Achados por dia (UTC) e severidade, do mais antigo ao mais recente: todo dia que o período toca, com as duas
   * pontas, então 90 dias têm 91 linhas, e 12 meses, 366.
   */
  daily: z
    .array(z.strictObject({ date: z.iso.date(), ...severityCounts.shape }))
    .max(REPORT_PERIOD_DAYS['12m'] + 1),
});
export type SummaryReport = z.infer<typeof summaryReportSchema>;

export const mitreReportSchema = z.strictObject({
  ...window,
  tactics: z.array(mitreTacticSchema).length(MITRE_TACTICS.length),
});
export type MitreReport = z.infer<typeof mitreReportSchema>;

export const rulesReportSchema = z.strictObject({
  ...window,
  items: z
    .array(
      z.strictObject({
        ruleId: z.string().max(6),
        title: z.string().max(500),
        severity: z.enum(FINDING_SEVERITIES),
        findings: count,
        accounts: count,
        lastSeenAt: z.iso.datetime(),
      }),
    )
    .max(100),
});
export type RulesReport = z.infer<typeof rulesReportSchema>;

const entityList = z
  .array(z.strictObject({ value: z.string().max(2048), findings: count, incidents: count }))
  .max(20);
export const entitiesReportSchema = z.strictObject({
  ...window,
  users: entityList,
  ips: entityList,
  keys: entityList,
  resources: entityList,
});
export type EntitiesReport = z.infer<typeof entitiesReportSchema>;

export const incidentsReportSchema = z.strictObject({
  ...window,
  bySeverity: z
    .array(
      z.strictObject({
        severity: z.enum(FINDING_SEVERITIES),
        opened: count,
        resolved: count,
        meanTimeToResolveMinutes: minutes,
      }),
    )
    .length(FINDING_SEVERITIES.length),
  byAssignee: z
    .array(z.strictObject({ assignee: authorSchema.nullable(), open: count, resolved: count }))
    .max(100),
  /** Incidentes abertos no período, da maior nota para a menor (até 200). */
  items: z
    .array(
      z.strictObject({
        id: z.uuid(),
        severity: z.enum(FINDING_SEVERITIES),
        status: z.enum(INCIDENT_STATUSES),
        riskScore: z.number().int().min(0).max(100),
        firstSeenAt: z.iso.datetime(),
        resolvedAt: z.iso.datetime().nullable(),
        assignee: authorSchema.nullable(),
      }),
    )
    .max(200),
});
export type IncidentsReport = z.infer<typeof incidentsReportSchema>;

export const coverageReportSchema = z.strictObject({
  ...window,
  accounts: z
    .array(
      z.strictObject({
        provider: z.enum(CLOUD_PROVIDERS),
        accountId: cloudAccountRefSchema,
        active: z.boolean(),
        lastEventAt: z.iso.datetime().nullable(),
        findings: count,
        bySource: z.array(z.strictObject({ source: z.string().max(32), count })).max(20),
      }),
    )
    .max(200),
});
export type CoverageReport = z.infer<typeof coverageReportSchema>;

export const exceptionsReportSchema = z.strictObject({
  ...window,
  items: z
    .array(
      z.strictObject({
        id: z.uuid(),
        ruleId: z.string().max(6),
        field: z.enum(ALERT_EXCEPTION_FIELDS),
        value: z.string().max(256),
        reason: z.string().max(500),
        active: z.boolean(),
        expiresAt: z.iso.datetime().nullable(),
        /** Achados do período marcados como esperados por esta exceção. */
        matchedInPeriod: count,
        matchedTotal: count,
        lastMatchedAt: z.iso.datetime().nullable(),
      }),
    )
    .max(500),
});
export type ExceptionsReport = z.infer<typeof exceptionsReportSchema>;

/**
 * Sugestão de exceção da qualidade das regras: a mesma regra com o mesmo IP, usuário ou recurso fechada como falso positivo
 * `RULE_QUALITY_SUGGEST_MIN` vezes ou mais nos últimos `RULE_QUALITY_SUGGEST_DAYS` dias (contados do fim da janela). Só
 * sugere: quem cria a exceção é uma pessoa, pelo caminho de sempre.
 */
export const RULE_QUALITY_SUGGEST_MIN = 3;
export const RULE_QUALITY_SUGGEST_DAYS = 14;
export const MAX_RULE_QUALITY_SUGGESTIONS = 20;

const percent = z.number().int().min(0).max(100).nullable();

/**
 * Qualidade das regras (03/12/2026): por regra, o volume do período, quantos alertas foram fechados e com que motivo, a
 * taxa de falso positivo e de verdadeiro positivo e a mediana do tempo até a triagem; mais as sugestões de exceção. O
 * verdadeiro positivo soma o fechado como tratado ou contido e o que entrou num incidente. As taxas são sobre os alertas
 * com desfecho conhecido (`decided`): os fechados com motivo e os de incidente. O fechado antes dos motivos (ou pela
 * exceção na chegada) não entra na taxa. Rota nova (`GET /v1/reports/quality`): o nó de antes responde 400 (o tipo do
 * relatório é uma lista fechada), e o painel esconde o quadro.
 */
export const qualityReportSchema = z.strictObject({
  ...window,
  items: z
    .array(
      z.strictObject({
        ruleId: z.string().max(6),
        title: z.string().max(500),
        findings: count,
        /** Alertas com a severidade ajustada pelo desfecho: rebaixados e elevados. */
        lowered: count,
        raised: count,
        decided: count,
        falsePositive: count,
        expected: count,
        duplicate: count,
        truePositive: count,
        falsePositivePercent: percent,
        truePositivePercent: percent,
        medianMinutesToTriage: minutes,
      }),
    )
    .max(100),
  suggestions: z
    .array(
      z.strictObject({
        ruleId: z.string().max(6),
        title: z.string().max(500),
        field: z.enum(ALERT_EXCEPTION_FIELDS),
        value: z.string().max(256),
        falsePositives: count,
        lastSeenAt: z.iso.datetime(),
      }),
    )
    .max(MAX_RULE_QUALITY_SUGGESTIONS),
  /** A regra da sugestão, para a tela dizer. */
  suggestRule: z.strictObject({ min: count, days: count }),
});
export type QualityReport = z.infer<typeof qualityReportSchema>;

export const reportSchemas = {
  summary: summaryReportSchema,
  mitre: mitreReportSchema,
  rules: rulesReportSchema,
  entities: entitiesReportSchema,
  incidents: incidentsReportSchema,
  coverage: coverageReportSchema,
  exceptions: exceptionsReportSchema,
  quality: qualityReportSchema,
} as const satisfies Record<ReportKind, z.ZodType>;

// ---------------------------------------------------------------------------------------------------------------
// Cálculo. Entradas mínimas, que a API lê do banco e o modo de demonstração monta das fixtures.

export interface ReportFinding {
  occurredAt: string;
  /** Quando o achado foi gravado (o tempo até a triagem conta daqui). */
  createdAt: string;
  triagedAt: string | null;
  severity: FindingSeverity;
  status: FindingStatus;
  source: string;
  ruleId: string;
  title: string;
  accountId: string;
  actorUser: string | null;
  accessKeyId: string | null;
  sourceIp: string | null;
  resource: string | null;
  mitreTactics: readonly string[];
  mitreTechniques: readonly string[];
  incidentId: string | null;
  exceptionId: string | null;
  /** O motivo do fechamento (03/12/2026). Sem ele (antes dos motivos), o alerta fechado fica fora das taxas. */
  closeReason?: CloseReason | null;
  /** A severidade da regra, quando o desfecho a ajustou; null ou ausente quando não. */
  baseSeverity?: FindingSeverity | null;
}

export interface ReportIncident {
  id: string;
  severity: FindingSeverity;
  status: IncidentStatus;
  riskScore: number;
  firstSeenAt: string;
  createdAt: string;
  resolvedAt: string | null;
  assignee: Author | null;
  mitreTactics: readonly string[];
}

export interface ReportWindow {
  period: ReportWindowPeriod;
  from: string;
  to: string;
}

export function reportWindow(period: ReportPeriod, now: Date): ReportWindow {
  return { period, from: historyPeriodStart(period, now).toISOString(), to: now.toISOString() };
}

/** A janela do pedido: o intervalo personalizado, se veio; senão, o período (30 dias sem nenhum). */
export function reportQueryWindow(query: ReportQuery, now: Date): ReportWindow {
  if (query.from !== undefined && query.to !== undefined) {
    return {
      period: 'custom',
      from: new Date(query.from).toISOString(),
      to: new Date(query.to).toISOString(),
    };
  }
  return reportWindow(query.period ?? DEFAULT_REPORT_PERIOD, now);
}

const DAY_MS = 24 * 60 * 60 * 1000;
const inWindow = (at: string, window: ReportWindow) => at >= window.from && at <= window.to;
const zeroSeverities = () => ({ critical: 0, high: 0, medium: 0, low: 0 });
const mean = (values: readonly number[]) =>
  values.length === 0 ? null : Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
const minutesBetween = (start: string, end: string) =>
  Math.max(0, (Date.parse(end) - Date.parse(start)) / 60_000);
const increment = (counts: Map<string, number>, key: string, times = 1) =>
  counts.set(key, (counts.get(key) ?? 0) + times);
const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = { critical: 3, high: 2, medium: 1, low: 0 };

/** Ranking de valores por contagem (desc), com o valor como desempate, até `limit`. */
function topCounts<T>(entries: Iterable<[string, T]>, score: (value: T) => number, limit: number) {
  return [...entries].sort((a, b) => score(b[1]) - score(a[1]) || a[0].localeCompare(b[0])).slice(0, limit);
}

/**
 * Um relatório calculado achado por achado. A API passa os achados do período em lotes, sem teto e sem guardar todos
 * na memória; o modo de demonstração e os testes passam a lista inteira pelas funções `*Report`. Cada `add` ignora o
 * que está fora do período.
 */
export interface FindingsFold<R, F = ReportFinding> {
  add(finding: F): void;
  result(): R;
}

export function foldFindings<R, F>(fold: FindingsFold<R, F>, findings: Iterable<F>): R {
  for (const finding of findings) fold.add(finding);
  return fold.result();
}

export type MitreFinding = Pick<ReportFinding, 'mitreTactics' | 'mitreTechniques'>;

/** Os achados com a mesma combinação de táticas e técnicas, contados pelo banco. */
export type MitreCount = MitreFinding & { count: number };

/**
 * Táticas e técnicas do MITRE ATT&CK nos achados e incidentes dados, sem olhar o período. `times` é quantos achados
 * iguais a este (a mesma combinação de táticas e técnicas) entram de uma vez.
 */
export function mitreTacticsFold(incidents: readonly Pick<ReportIncident, 'mitreTactics'>[]): {
  add(finding: MitreFinding, times?: number): void;
  result(): MitreTactic[];
} {
  const tallies = MITRE_TACTICS.map(({ id, name }) => ({
    id,
    name,
    findings: 0,
    techniques: new Map<string, number>(),
  }));
  const byName = new Map<string, (typeof tallies)[number]>(tallies.map((tally) => [tally.name, tally]));
  return {
    add(finding, times = 1) {
      for (const name of new Set(finding.mitreTactics)) {
        const tally = byName.get(name);
        if (!tally) continue;
        tally.findings += times;
        for (const technique of new Set(finding.mitreTechniques)) {
          increment(tally.techniques, technique, times);
        }
      }
    },
    result: () =>
      tallies.map(({ id, name, findings, techniques }) => ({
        id,
        name,
        findings,
        incidents: incidents.filter((incident) => incident.mitreTactics.includes(name)).length,
        techniques: topCounts(techniques, (value) => value, 10).map(([technique, total]) => ({
          id: technique,
          findings: total,
        })),
      })),
  };
}

/** Táticas e técnicas do MITRE ATT&CK nos achados e incidentes dados (a Torre e o relatório usam). */
export function mitreTactics(
  findings: Iterable<MitreFinding>,
  incidents: readonly Pick<ReportIncident, 'mitreTactics'>[],
): MitreTactic[] {
  return foldFindings(mitreTacticsFold(incidents), findings);
}

/** Todo dia de calendário (UTC) que o período toca, com as duas pontas: um período de 90 dias toca 91 datas. */
function dailyBuckets(window: ReportWindow) {
  const daily = new Map<string, ReturnType<typeof zeroSeverities>>();
  const last = Date.parse(window.to.slice(0, 10));
  for (let day = Date.parse(window.from.slice(0, 10)); day <= last; day += DAY_MS) {
    daily.set(new Date(day).toISOString().slice(0, 10), zeroSeverities());
  }
  return daily;
}

/**
 * Resumo do período. Contam os achados e incidentes começados nele; os incidentes vêm todos os que importam (os
 * começados, os resolvidos no período e os ainda abertos).
 */
export function summaryFold(
  allIncidents: readonly ReportIncident[],
  window: ReportWindow,
): FindingsFold<SummaryReport> {
  let total = 0;
  const bySeverity = zeroSeverities();
  const byStatus = Object.fromEntries(FINDING_STATUSES.map((status) => [status, 0])) as Record<
    FindingStatus,
    number
  >;
  const bySource = new Map<string, number>();
  const daily = dailyBuckets(window);
  const triage = { minutes: 0, count: 0 };
  return {
    add(finding) {
      if (!inWindow(finding.occurredAt, window)) return;
      total += 1;
      bySeverity[finding.severity] += 1;
      byStatus[finding.status] += 1;
      increment(bySource, finding.source);
      const bucket = daily.get(finding.occurredAt.slice(0, 10));
      if (bucket) bucket[finding.severity] += 1;
      if (finding.triagedAt !== null) {
        triage.minutes += minutesBetween(finding.createdAt, finding.triagedAt);
        triage.count += 1;
      }
    },
    result() {
      const incidents = allIncidents.filter((incident) => inWindow(incident.firstSeenAt, window));
      const incidentSeverity = zeroSeverities();
      for (const incident of incidents) incidentSeverity[incident.severity] += 1;
      const resolvedInWindow = allIncidents.filter(
        (incident) => incident.resolvedAt !== null && inWindow(incident.resolvedAt, window),
      );
      return {
        ...window,
        findings: {
          total,
          bySeverity: { ...bySeverity },
          byStatus: { ...byStatus },
          bySource: topCounts(bySource, (value) => value, 20).map(([source, count]) => ({ source, count })),
        },
        incidents: {
          opened: incidents.length,
          resolved: resolvedInWindow.length,
          open: allIncidents.filter((incident) => incident.status !== 'resolved').length,
          bySeverity: incidentSeverity,
        },
        meanTimeToTriageMinutes: triage.count === 0 ? null : Math.round(triage.minutes / triage.count),
        meanTimeToResolveMinutes: mean(
          resolvedInWindow.map((incident) =>
            minutesBetween(incident.createdAt, incident.resolvedAt as string),
          ),
        ),
        daily: [...daily].map(([date, counts]) => ({ date, ...counts })),
      };
    },
  };
}

export function summaryReport(
  findings: Iterable<ReportFinding>,
  incidents: readonly ReportIncident[],
  window: ReportWindow,
): SummaryReport {
  return foldFindings(summaryFold(incidents, window), findings);
}

/** MITRE ATT&CK do período: achados e incidentes começados nele. */
export function mitreFold(
  incidents: readonly ReportIncident[],
  window: ReportWindow,
): FindingsFold<MitreReport, MitreFinding & Pick<ReportFinding, 'occurredAt'>> {
  const tactics = mitreTacticsFold(incidents.filter((incident) => inWindow(incident.firstSeenAt, window)));
  return {
    add(finding) {
      if (inWindow(finding.occurredAt, window)) tactics.add(finding);
    },
    result: () => ({ ...window, tactics: tactics.result() }),
  };
}

export function mitreReport(
  findings: Iterable<ReportFinding>,
  incidents: readonly ReportIncident[],
  window: ReportWindow,
): MitreReport {
  return foldFindings(mitreFold(incidents, window), findings);
}

/**
 * O mesmo relatório, com os achados já contados pelo banco por combinação de táticas e técnicas. As contagens e os
 * incidentes são só os começados no período. Com `cases` (os casos com achado de cada tática, pelo nome dela), cada tática
 * leva também os dela.
 */
export function mitreReportFromCounts(
  counts: Iterable<MitreCount>,
  incidents: readonly Pick<ReportIncident, 'mitreTactics'>[],
  window: ReportWindow,
  cases?: ReadonlyMap<string, number>,
): MitreReport {
  const tactics = mitreTacticsFold(incidents);
  for (const group of counts) tactics.add(group, group.count);
  return { ...window, tactics: withTacticCases(tactics.result(), cases) };
}

/** As táticas com os casos de cada uma; sem `cases`, como vieram. */
export function withTacticCases(
  tactics: MitreTactic[],
  cases: ReadonlyMap<string, number> | undefined,
): MitreTactic[] {
  if (cases === undefined) return tactics;
  return tactics.map((tactic) => ({ ...tactic, cases: cases.get(tactic.name) ?? 0 }));
}

export function rulesFold(window: ReportWindow): FindingsFold<RulesReport> {
  const rules = new Map<
    string,
    { title: string; severity: FindingSeverity; findings: number; accounts: Set<string>; lastSeenAt: string }
  >();
  return {
    add(finding) {
      if (!inWindow(finding.occurredAt, window)) return;
      const rule = rules.get(finding.ruleId) ?? {
        title: finding.title,
        severity: finding.severity,
        findings: 0,
        accounts: new Set<string>(),
        lastSeenAt: finding.occurredAt,
      };
      rule.findings += 1;
      rule.accounts.add(finding.accountId);
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[rule.severity]) rule.severity = finding.severity;
      if (finding.occurredAt > rule.lastSeenAt) rule.lastSeenAt = finding.occurredAt;
      rules.set(finding.ruleId, rule);
    },
    result: () => ({
      ...window,
      items: topCounts(rules, (rule) => rule.findings, 100).map(([ruleId, rule]) => ({
        ruleId,
        title: rule.title.slice(0, 500),
        severity: rule.severity,
        findings: rule.findings,
        accounts: rule.accounts.size,
        lastSeenAt: rule.lastSeenAt,
      })),
    }),
  };
}

export function rulesReport(findings: Iterable<ReportFinding>, window: ReportWindow): RulesReport {
  return foldFindings(rulesFold(window), findings);
}

type EntityTally = Map<string, { findings: number; incidents: Set<string> }>;

/** Cada lista do relatório de entidades e o campo do achado de onde ela sai. */
const ENTITY_FIELDS = [
  ['users', 'actorUser'],
  ['ips', 'sourceIp'],
  ['keys', 'accessKeyId'],
  ['resources', 'resource'],
] as const;

function rankEntities(entities: EntityTally) {
  return topCounts(entities, (entity) => entity.findings, 20).map(([value, entity]) => ({
    value: value.slice(0, 2048),
    findings: entity.findings,
    incidents: entity.incidents.size,
  }));
}

export function entitiesFold(window: ReportWindow): FindingsFold<EntitiesReport> {
  const tally = (): EntityTally => new Map();
  const tallies = { users: tally(), ips: tally(), keys: tally(), resources: tally() };
  return {
    add(finding) {
      if (!inWindow(finding.occurredAt, window)) return;
      for (const [list, field] of ENTITY_FIELDS) {
        const value = finding[field];
        if (value === null) continue;
        const entity = tallies[list].get(value) ?? { findings: 0, incidents: new Set<string>() };
        entity.findings += 1;
        if (finding.incidentId) entity.incidents.add(finding.incidentId);
        tallies[list].set(value, entity);
      }
    },
    result: () => ({
      ...window,
      users: rankEntities(tallies.users),
      ips: rankEntities(tallies.ips),
      keys: rankEntities(tallies.keys),
      resources: rankEntities(tallies.resources),
    }),
  };
}

export function entitiesReport(findings: Iterable<ReportFinding>, window: ReportWindow): EntitiesReport {
  return foldFindings(entitiesFold(window), findings);
}

export function incidentsReport(
  allIncidents: readonly ReportIncident[],
  window: ReportWindow,
): IncidentsReport {
  const opened = allIncidents.filter((incident) => inWindow(incident.firstSeenAt, window));
  const resolved = allIncidents.filter(
    (incident) => incident.resolvedAt !== null && inWindow(incident.resolvedAt, window),
  );
  const assignees = new Map<string, { assignee: Author | null; open: number; resolved: number }>();
  for (const incident of allIncidents) {
    const key = incident.assignee?.id ?? '';
    const row = assignees.get(key) ?? { assignee: incident.assignee, open: 0, resolved: 0 };
    if (incident.status !== 'resolved') row.open += 1;
    else if (incident.resolvedAt !== null && inWindow(incident.resolvedAt, window)) row.resolved += 1;
    assignees.set(key, row);
  }
  return {
    ...window,
    bySeverity: FINDING_SEVERITIES.map((severity) => {
      const done = resolved.filter((incident) => incident.severity === severity);
      return {
        severity,
        opened: opened.filter((incident) => incident.severity === severity).length,
        resolved: done.length,
        meanTimeToResolveMinutes: mean(
          done.map((incident) => minutesBetween(incident.createdAt, incident.resolvedAt as string)),
        ),
      };
    }),
    byAssignee: [...assignees.values()]
      .filter((row) => row.open + row.resolved > 0)
      .sort(
        (a, b) =>
          b.open + b.resolved - (a.open + a.resolved) ||
          (a.assignee?.name ?? '').localeCompare(b.assignee?.name ?? ''),
      )
      .slice(0, 100),
    items: [...opened]
      .sort((a, b) => b.riskScore - a.riskScore || b.firstSeenAt.localeCompare(a.firstSeenAt))
      .slice(0, 200)
      .map((incident) => ({
        id: incident.id,
        severity: incident.severity,
        status: incident.status,
        riskScore: incident.riskScore,
        firstSeenAt: incident.firstSeenAt,
        resolvedAt: incident.resolvedAt,
        assignee: incident.assignee,
      })),
  };
}

export interface ReportAccount {
  provider: (typeof CLOUD_PROVIDERS)[number];
  accountId: string;
  active: boolean;
  lastEventAt: string | null;
}

export function coverageFold(
  allAccounts: readonly ReportAccount[],
  window: ReportWindow,
): FindingsFold<CoverageReport> {
  const accounts = allAccounts.slice(0, 200);
  const tallies = new Map(
    accounts.map((account) => [account.accountId, { findings: 0, bySource: new Map<string, number>() }]),
  );
  return {
    add(finding) {
      if (!inWindow(finding.occurredAt, window)) return;
      const tally = tallies.get(finding.accountId);
      if (!tally) return;
      tally.findings += 1;
      increment(tally.bySource, finding.source);
    },
    result: () => ({
      ...window,
      accounts: accounts.map((account) => {
        const tally = tallies.get(account.accountId);
        return {
          ...account,
          findings: tally?.findings ?? 0,
          bySource: topCounts(tally?.bySource ?? [], (value) => value, 20).map(([source, count]) => ({
            source,
            count,
          })),
        };
      }),
    }),
  };
}

export function coverageReport(
  accounts: readonly ReportAccount[],
  findings: Iterable<ReportFinding>,
  window: ReportWindow,
): CoverageReport {
  return foldFindings(coverageFold(accounts, window), findings);
}

export interface ReportException {
  id: string;
  ruleId: string;
  field: (typeof ALERT_EXCEPTION_FIELDS)[number];
  value: string;
  reason: string;
  expiresAt: string | null;
  matchedCount: number;
  lastMatchedAt: string | null;
}

export function exceptionsFold(
  exceptions: readonly ReportException[],
  window: ReportWindow,
): FindingsFold<ExceptionsReport> {
  const matched = new Map<string, number>();
  return {
    add(finding) {
      if (finding.exceptionId !== null && inWindow(finding.occurredAt, window)) {
        increment(matched, finding.exceptionId);
      }
    },
    result: () => ({
      ...window,
      items: exceptions
        .map((exception) => ({
          id: exception.id,
          ruleId: exception.ruleId,
          field: exception.field,
          value: exception.value,
          reason: exception.reason,
          active: exception.expiresAt === null || exception.expiresAt > window.to,
          expiresAt: exception.expiresAt,
          matchedInPeriod: matched.get(exception.id) ?? 0,
          matchedTotal: exception.matchedCount,
          lastMatchedAt: exception.lastMatchedAt,
        }))
        .sort((a, b) => b.matchedInPeriod - a.matchedInPeriod || a.ruleId.localeCompare(b.ruleId))
        .slice(0, 500),
    }),
  };
}

export function exceptionsReport(
  exceptions: readonly ReportException[],
  findings: Iterable<ReportFinding>,
  window: ReportWindow,
): ExceptionsReport {
  return foldFindings(exceptionsFold(exceptions, window), findings);
}

/** A mediana de uma lista (vazia: null), arredondada ao minuto. */
function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const value =
    sorted.length % 2 === 1 ? sorted[middle] : ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
  return Math.round(value ?? 0);
}

const percentOf = (part: number, whole: number): number | null =>
  whole === 0 ? null : Math.round((part / whole) * 100);

/** Os campos do alerta que a sugestão de exceção compara, na ordem da preferência: IP, usuário, recurso. */
const SUGGEST_FIELDS = [
  ['ip', 'sourceIp'],
  ['user', 'actorUser'],
  ['resource', 'resource'],
] as const;

/**
 * A qualidade das regras no período (`qualityReportSchema`). `existing`: as exceções que já existem, na chave
 * `<regra>|<campo>|<valor>`, para a sugestão não repetir uma delas.
 */
export function qualityFold(
  window: ReportWindow,
  existing: ReadonlySet<string> = new Set(),
): FindingsFold<QualityReport> {
  interface RuleTally {
    title: string;
    findings: number;
    lowered: number;
    raised: number;
    decided: number;
    falsePositive: number;
    expected: number;
    duplicate: number;
    truePositive: number;
    triage: number[];
  }
  const rules = new Map<string, RuleTally>();
  const suggestFrom = new Date(Date.parse(window.to) - RULE_QUALITY_SUGGEST_DAYS * DAY_MS).toISOString();
  const candidates = new Map<
    string,
    {
      ruleId: string;
      field: (typeof ALERT_EXCEPTION_FIELDS)[number];
      value: string;
      count: number;
      last: string;
    }
  >();
  return {
    add(finding) {
      if (!inWindow(finding.occurredAt, window)) return;
      const rule = rules.get(finding.ruleId) ?? {
        title: finding.title,
        findings: 0,
        lowered: 0,
        raised: 0,
        decided: 0,
        falsePositive: 0,
        expected: 0,
        duplicate: 0,
        truePositive: 0,
        triage: [],
      };
      rules.set(finding.ruleId, rule);
      rule.findings += 1;
      const base = finding.baseSeverity ?? null;
      if (base !== null && base !== finding.severity) {
        if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[base]) rule.lowered += 1;
        else rule.raised += 1;
      }
      if (finding.triagedAt !== null) rule.triage.push(minutesBetween(finding.createdAt, finding.triagedAt));
      const reason = finding.closeReason ?? null;
      const closed = finding.status === 'legitimate' || finding.status === 'resolved';
      if (finding.incidentId !== null) {
        rule.decided += 1;
        rule.truePositive += 1;
      } else if (closed && reason !== null) {
        rule.decided += 1;
        if (reason === 'false_positive') rule.falsePositive += 1;
        else if (reason === 'expected') rule.expected += 1;
        else if (reason === 'duplicate') rule.duplicate += 1;
        else rule.truePositive += 1;
      }
      if (!closed || reason !== 'false_positive' || finding.occurredAt < suggestFrom) return;
      for (const [field, column] of SUGGEST_FIELDS) {
        const value = finding[column];
        if (value === null || value.length > 256) continue;
        const key = `${finding.ruleId}|${field}|${value}`;
        if (existing.has(key)) continue;
        const known = candidates.get(key) ?? { ruleId: finding.ruleId, field, value, count: 0, last: '' };
        known.count += 1;
        if (finding.occurredAt > known.last) known.last = finding.occurredAt;
        candidates.set(key, known);
      }
    },
    result: () => ({
      ...window,
      items: topCounts(rules, (rule) => rule.findings, 100).map(([ruleId, rule]) => ({
        ruleId,
        title: rule.title.slice(0, 500),
        findings: rule.findings,
        lowered: rule.lowered,
        raised: rule.raised,
        decided: rule.decided,
        falsePositive: rule.falsePositive,
        expected: rule.expected,
        duplicate: rule.duplicate,
        truePositive: rule.truePositive,
        falsePositivePercent: percentOf(rule.falsePositive, rule.decided),
        truePositivePercent: percentOf(rule.truePositive, rule.decided),
        medianMinutesToTriage: median(rule.triage),
      })),
      suggestions: [...candidates.values()]
        .filter((candidate) => candidate.count >= RULE_QUALITY_SUGGEST_MIN)
        .sort(
          (a, b) =>
            b.count - a.count ||
            b.last.localeCompare(a.last) ||
            a.ruleId.localeCompare(b.ruleId) ||
            a.value.localeCompare(b.value),
        )
        .slice(0, MAX_RULE_QUALITY_SUGGESTIONS)
        .map((candidate) => ({
          ruleId: candidate.ruleId,
          title: (rules.get(candidate.ruleId)?.title ?? '').slice(0, 500),
          field: candidate.field,
          value: candidate.value,
          falsePositives: candidate.count,
          lastSeenAt: candidate.last,
        })),
      suggestRule: { min: RULE_QUALITY_SUGGEST_MIN, days: RULE_QUALITY_SUGGEST_DAYS },
    }),
  };
}

export function qualityReport(
  findings: Iterable<ReportFinding>,
  window: ReportWindow,
  existing?: ReadonlySet<string>,
): QualityReport {
  return foldFindings(qualityFold(window, existing), findings);
}

/** A chave de uma exceção para `qualityFold`. */
export const exceptionKey = (ruleId: string, field: string, value: string): string =>
  `${ruleId}|${field}|${value}`;
