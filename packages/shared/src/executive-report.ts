import { z } from 'zod';
import { FINDING_SEVERITIES } from './findings.js';
import { INCIDENT_STATUSES } from './incidents.js';
import { MITRE_TACTICS } from './mitre.js';
import { authorSchema } from './protected-resources.js';
import type { IncidentsReport, MitreReport, ReportWindow, SummaryReport } from './reports.js';

/**
 * Relatório executivo (08/12/2026), semanal ou mensal: a promessa do playbook comercial ("todo mês: relatório executivo,
 * reunião e plano de correções"). A janela é uma semana (segunda a domingo) ou um mês de calendário, no horário de São
 * Paulo (sem horário de verão desde 2019: -03:00 o ano todo), com os números do período, os do período anterior do mesmo
 * tipo para comparar, os incidentes e o MITRE ATT&CK do período. Os números saem das mesmas funções dos outros relatórios
 * (`summaryFold`, `incidentsReport`, `mitreReportFromCounts`), que a API e o modo de demonstração usam igual. Só contagens
 * e incidentes: nenhum log do cliente entra aqui.
 *
 * Rota própria (`GET /v1/reports/executive?kind=week|month&start=AAAA-MM-DD`), com a permissão dos relatórios (todos os
 * papéis): o nó de antes responde 400 (o tipo do relatório é uma lista fechada), e o painel diz para atualizar o nó.
 */

export const EXECUTIVE_PERIOD_KINDS = ['month', 'week'] as const;
export type ExecutivePeriodKind = (typeof EXECUTIVE_PERIOD_KINDS)[number];
export const DEFAULT_EXECUTIVE_PERIOD_KIND: ExecutivePeriodKind = 'month';

/** O fuso do relatório: America/Sao_Paulo, -03:00 o ano todo desde 2019. */
export const EXECUTIVE_TIME_ZONE = 'America/Sao_Paulo';
const SAO_PAULO_OFFSET_MS = 3 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Quantos períodos o seletor oferece: o corrente (em andamento) e os fechados antes dele. */
export const EXECUTIVE_CHOICES: Readonly<Record<ExecutivePeriodKind, number>> = { month: 13, week: 13 };

/** `AAAA-MM-DD`, uma data de calendário em São Paulo. */
const isoDate = /^\d{4}-\d{2}-\d{2}$/;

const toDay = (date: string): number => {
  const [year, month, day] = date.split('-').map(Number) as [number, number, number];
  return Date.UTC(year, month - 1, day);
};
const fromDay = (day: number): string => new Date(day).toISOString().slice(0, 10);

/** Segunda-feira: 1 (o `getUTCDay` da data de calendário). */
const weekday = (date: string): number => new Date(toDay(date)).getUTCDay();

/** A data de calendário de um instante, em São Paulo. */
export function saoPauloDate(at: Date): string {
  return new Date(at.getTime() - SAO_PAULO_OFFSET_MS).toISOString().slice(0, 10);
}

/** O primeiro dia do período de `kind` que contém a data: a segunda-feira da semana ou o dia 1 do mês. */
export function periodStartOf(kind: ExecutivePeriodKind, date: string): string {
  if (kind === 'month') return `${date.slice(0, 7)}-01`;
  return fromDay(toDay(date) - ((weekday(date) + 6) % 7) * DAY_MS);
}

/** O começo do período seguinte (o fim exclusivo deste). */
export function nextPeriodStart(kind: ExecutivePeriodKind, start: string): string {
  if (kind === 'week') return fromDay(toDay(start) + 7 * DAY_MS);
  const [year, month] = start.split('-').map(Number) as [number, number];
  return fromDay(Date.UTC(year, month, 1));
}

/** O começo do período anterior do mesmo tipo. */
export function previousPeriodStart(kind: ExecutivePeriodKind, start: string): string {
  if (kind === 'week') return fromDay(toDay(start) - 7 * DAY_MS);
  const [year, month] = start.split('-').map(Number) as [number, number];
  return fromDay(Date.UTC(year, month - 2, 1));
}

/** O período corrente (em andamento) em `now`. */
export function currentPeriodStart(kind: ExecutivePeriodKind, now: Date): string {
  return periodStartOf(kind, saoPauloDate(now));
}

/** O último período fechado em `now` (o padrão do relatório): a semana ou o mês antes do corrente. */
export function lastClosedPeriodStart(kind: ExecutivePeriodKind, now: Date): string {
  return previousPeriodStart(kind, currentPeriodStart(kind, now));
}

/** Os períodos do seletor, do mais recente ao mais antigo: o corrente e os fechados antes dele. */
export function executivePeriodChoices(
  kind: ExecutivePeriodKind,
  now: Date,
  choices = EXECUTIVE_CHOICES[kind],
): string[] {
  const starts = [currentPeriodStart(kind, now)];
  while (starts.length < choices) starts.push(previousPeriodStart(kind, starts.at(-1) as string));
  return starts;
}

/** O período ainda não começou (depois do corrente). */
export function isFuturePeriod(kind: ExecutivePeriodKind, start: string, now: Date): boolean {
  return start > currentPeriodStart(kind, now);
}

/** A data é o começo válido de um período: o dia 1 no mês, a segunda-feira na semana (e uma data que existe). */
export function isPeriodStart(kind: ExecutivePeriodKind, start: string): boolean {
  if (!isoDate.test(start) || fromDay(toDay(start)) !== start) return false;
  return periodStartOf(kind, start) === start;
}

export const executiveReportQuerySchema = z
  .strictObject({
    /** Sem tipo, o mês. */
    kind: z.enum(EXECUTIVE_PERIOD_KINDS).optional(),
    /** O primeiro dia do período (dia 1 no mês, segunda-feira na semana); sem ele, o último período fechado. */
    start: z.string().regex(isoDate).optional(),
  })
  .superRefine((query, context) => {
    if (
      query.start !== undefined &&
      !isPeriodStart(query.kind ?? DEFAULT_EXECUTIVE_PERIOD_KIND, query.start)
    ) {
      context.addIssue({
        code: 'custom',
        path: ['start'],
        message: 'O começo do período é o dia 1 do mês ou a segunda-feira da semana',
      });
    }
  });
export type ExecutiveReportQuery = z.infer<typeof executiveReportQuerySchema>;

/**
 * A janela do período: da meia-noite do primeiro dia (São Paulo) até o último milissegundo do último dia, ou até `now` no
 * período corrente. A janela é `custom`, a do intervalo personalizado dos outros relatórios. `end` é o último dia.
 */
export function executiveWindow(
  kind: ExecutivePeriodKind,
  start: string,
  now: Date,
): ReportWindow & { end: string; inProgress: boolean } {
  const next = nextPeriodStart(kind, start);
  const from = new Date(toDay(start) + SAO_PAULO_OFFSET_MS);
  const last = new Date(toDay(next) + SAO_PAULO_OFFSET_MS - 1);
  const inProgress = last.getTime() > now.getTime();
  return {
    period: 'custom',
    from: from.toISOString(),
    to: (inProgress ? now : last).toISOString(),
    end: fromDay(toDay(next) - DAY_MS),
    inProgress,
  };
}

/** A semana ISO 8601 (a do calendário de negócios: a semana 1 tem a primeira quinta-feira do ano) e o ano dela. */
export function isoWeek(start: string): { year: number; week: number } {
  const thursday = toDay(start) + (3 - ((weekday(start) + 6) % 7)) * DAY_MS;
  const year = new Date(thursday).getUTCFullYear();
  const week = Math.floor((thursday - Date.UTC(year, 0, 1)) / (7 * DAY_MS)) + 1;
  return { year, week };
}

const MONTH_NAMES = [
  'janeiro',
  'fevereiro',
  'março',
  'abril',
  'maio',
  'junho',
  'julho',
  'agosto',
  'setembro',
  'outubro',
  'novembro',
  'dezembro',
] as const;

const shortDate = (date: string) => `${date.slice(8, 10)}/${date.slice(5, 7)}`;

/** O nome do período para a tela e o PDF: "novembro de 2026" ou "23/11 a 29/11/2026". */
export function executivePeriodLabel(kind: ExecutivePeriodKind, start: string): string {
  if (kind === 'month') return `${MONTH_NAMES[Number(start.slice(5, 7)) - 1]} de ${start.slice(0, 4)}`;
  const end = fromDay(toDay(start) + 6 * DAY_MS);
  return `${shortDate(start)} a ${shortDate(end)}/${end.slice(0, 4)}`;
}

/** O nome do arquivo do PDF (pelo título da página): `Relatorio-Verax-2026-11` ou `Relatorio-Verax-2026-S48`. */
export function executiveFileName(kind: ExecutivePeriodKind, start: string): string {
  if (kind === 'month') return `Relatorio-Verax-${start.slice(0, 7)}`;
  const { year, week } = isoWeek(start);
  return `Relatorio-Verax-${year}-S${String(week).padStart(2, '0')}`;
}

const count = z.number().int().min(0);
const minutes = z.number().min(0).nullable();
const severityCounts = z.strictObject({ critical: count, high: count, medium: count, low: count });

/** Os números de um período (o pedido e o anterior, para a comparação). */
export const executivePeriodSchema = z.strictObject({
  from: z.iso.datetime(),
  to: z.iso.datetime(),
  findings: z.strictObject({ total: count, bySeverity: severityCounts }),
  incidents: z.strictObject({ opened: count, resolved: count, bySeverity: severityCounts }),
  /** Os casos abertos no período; null para quem não vê os casos. */
  cases: z
    .strictObject({ opened: count, treated: count, pending: count, medianMinutesToTreat: minutes })
    .nullable(),
  meanTimeToTriageMinutes: minutes,
  meanTimeToResolveMinutes: minutes,
});
export type ExecutivePeriod = z.infer<typeof executivePeriodSchema>;

export const executiveReportSchema = z.strictObject({
  /** O nome do cliente, para a capa do PDF. */
  tenantName: z.string().max(200),
  kind: z.enum(EXECUTIVE_PERIOD_KINDS),
  /** O primeiro e o último dia do período (datas de São Paulo). */
  start: z.iso.date(),
  end: z.iso.date(),
  /** O período ainda não acabou: os números vão até agora. */
  inProgress: z.boolean(),
  current: executivePeriodSchema,
  /** O período anterior do mesmo tipo; null quando ele já passa do histórico do plano. */
  previous: executivePeriodSchema.nullable(),
  /** Incidentes abertos no período, da maior nota de risco para a menor (até 200). */
  incidents: z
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
  /** As 14 táticas do ATT&CK, na ordem da cadeia de ataque, com os alertas e incidentes do período. */
  mitre: z
    .array(
      z.strictObject({
        id: z.string().regex(/^TA\d{4}$/),
        name: z.string().max(100),
        findings: count,
        incidents: count,
      }),
    )
    .length(MITRE_TACTICS.length),
});
export type ExecutiveReport = z.infer<typeof executiveReportSchema>;

/** Os números de um período, do resumo calculado como nos outros relatórios. */
export function executivePeriod(summary: SummaryReport): ExecutivePeriod {
  return {
    from: summary.from,
    to: summary.to,
    findings: { total: summary.findings.total, bySeverity: { ...summary.findings.bySeverity } },
    incidents: {
      opened: summary.incidents.opened,
      resolved: summary.incidents.resolved,
      bySeverity: { ...summary.incidents.bySeverity },
    },
    cases: summary.cases ? { ...summary.cases } : null,
    meanTimeToTriageMinutes: summary.meanTimeToTriageMinutes,
    meanTimeToResolveMinutes: summary.meanTimeToResolveMinutes,
  };
}

/** O relatório executivo de um período, com os relatórios dele (e o resumo do anterior) já calculados. */
export function executiveReport(input: {
  tenantName: string;
  kind: ExecutivePeriodKind;
  start: string;
  end: string;
  inProgress: boolean;
  current: SummaryReport;
  previous: SummaryReport | null;
  incidents: IncidentsReport;
  mitre: MitreReport;
}): ExecutiveReport {
  return {
    tenantName: input.tenantName.slice(0, 200),
    kind: input.kind,
    start: input.start,
    end: input.end,
    inProgress: input.inProgress,
    current: executivePeriod(input.current),
    previous: input.previous === null ? null : executivePeriod(input.previous),
    incidents: input.incidents.items.map((incident) => ({ ...incident })),
    mitre: input.mitre.tactics.map(({ id, name, findings, incidents }) => ({
      id,
      name,
      findings,
      incidents,
    })),
  };
}

/**
 * A variação de um número contra o período anterior, em por cento inteiro: null sem período anterior ou com o anterior
 * zerado (não há base para a conta).
 */
export function periodOverPeriod(current: number, previous: number | null | undefined): number | null {
  if (previous === null || previous === undefined || previous === 0) return null;
  return Math.round(((current - previous) / previous) * 100);
}
