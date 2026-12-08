import { useQuery } from '@tanstack/react-query';
import {
  type ExecutiveReport,
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  type FindingSeverity,
  type FindingStatus,
  type IncidentsReport,
  incidentsReportSchema,
  type SummaryReport,
  summaryReportSchema,
} from '@verax/shared';
import type { z } from 'zod';
import { FINDING_SOURCE_LABELS } from '@/features/findings/labels';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';

/**
 * As análises do período que saíram da tela Detecções para o relatório executivo (08/12/2026): o Resumo (os alertas por
 * status, por fonte e por dia) e a Resposta a incidentes (por severidade, com o tempo até resolver, e por responsável).
 * Vêm das rotas de sempre (`/v1/reports/summary` e `/v1/reports/incidents`), que todo nó tem, com o intervalo do período do
 * relatório. `undefined` enquanto carrega (o "Exportar PDF" espera), `null` com erro (o nó que recusa o intervalo, uma
 * falha): a parte sai do relatório, e o resto fica.
 */
function usePeriodReport<T>(
  kind: 'summary' | 'incidents',
  schema: z.ZodType<T>,
  report: ExecutiveReport | undefined,
): T | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const from = report?.current.from ?? '';
  const to = report?.current.to ?? '';
  const query = useQuery({
    queryKey: ['report', scope, 'executive-period', kind, from, to],
    queryFn: () => api.get(`/v1/reports/${kind}?${new URLSearchParams({ from, to }).toString()}`, schema),
    enabled: scope !== null && report !== undefined,
  });
  return query.isError ? null : query.data;
}

export const usePeriodSummary = (report: ExecutiveReport | undefined) =>
  usePeriodReport('summary', summaryReportSchema, report);

export const usePeriodResponse = (report: ExecutiveReport | undefined) =>
  usePeriodReport('incidents', incidentsReportSchema, report);

export type DailyAlerts = SummaryReport['daily'][number];

/**
 * Os alertas por dia do período. O resumo conta por dia em UTC, e o período é de São Paulo (-03:00): o último dia em UTC
 * (as três últimas horas do período) entra no último dia do período, para a soma bater com o total.
 */
export function dailyInPeriod(daily: readonly DailyAlerts[], start: string, end: string): DailyAlerts[] {
  const rows: DailyAlerts[] = [];
  for (const row of daily) {
    if (row.date < start) continue;
    const last = rows.at(-1);
    if (row.date > end && last !== undefined) {
      for (const severity of FINDING_SEVERITIES) last[severity] += row[severity];
      continue;
    }
    rows.push({ ...row });
  }
  return rows;
}

export const dayTotal = (row: DailyAlerts): number =>
  FINDING_SEVERITIES.reduce((sum, severity) => sum + row[severity], 0);

/** Os alertas por status, na ordem do ciclo do alerta. */
export function statusRows(summary: SummaryReport): { status: FindingStatus; count: number }[] {
  return FINDING_STATUSES.map((status) => ({ status, count: summary.findings.byStatus[status] }));
}

const sourceLabel = (source: string): string =>
  FINDING_SOURCE_LABELS[source as keyof typeof FINDING_SOURCE_LABELS] ?? source;

/** As fontes com alerta, da que mais gerou para a que menos (até `limit`). */
export function topSources(summary: SummaryReport, limit: number): { label: string; count: number }[] {
  return summary.findings.bySource
    .filter((row) => row.count > 0)
    .map((row) => ({ label: sourceLabel(row.source), count: row.count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, limit);
}

/** Há o que desenhar dos alertas do período. */
export const hasPeriodAlerts = (summary: SummaryReport | null | undefined): summary is SummaryReport =>
  summary != null && summary.findings.total > 0;

export interface SeverityResponse {
  severity: FindingSeverity;
  opened: number;
  resolved: number;
  meanTimeToResolveMinutes: number | null;
}

/** Por severidade, da mais grave para a menos: abertos e resolvidos no período e o tempo médio até resolver. */
export const responseBySeverity = (response: IncidentsReport): SeverityResponse[] =>
  FINDING_SEVERITIES.map(
    (severity) =>
      response.bySeverity.find((row) => row.severity === severity) ?? {
        severity,
        opened: 0,
        resolved: 0,
        meanTimeToResolveMinutes: null,
      },
  );

export interface AssigneeResponse {
  key: string;
  name: string;
  /** Em aberto hoje (de qualquer período). */
  open: number;
  /** Resolvidos no período. */
  resolved: number;
}

/** Os responsáveis com mais incidentes (em aberto mais resolvidos no período), até `limit`; sem responsável, "Ninguém". */
export function topAssignees(response: IncidentsReport, limit: number): AssigneeResponse[] {
  return response.byAssignee
    .filter((row) => row.open + row.resolved > 0)
    .map((row) => ({
      key: row.assignee?.id ?? 'ninguem',
      name: row.assignee?.name ?? 'Ninguém',
      open: row.open,
      resolved: row.resolved,
    }))
    .sort((a, b) => b.open + b.resolved - (a.open + a.resolved) || a.name.localeCompare(b.name))
    .slice(0, limit);
}

/** Há o que desenhar da resposta: algum incidente aberto ou resolvido no período, ou em aberto com alguém. */
export const hasResponse = (response: IncidentsReport | null | undefined): response is IncidentsReport =>
  response != null &&
  (response.bySeverity.some((row) => row.opened + row.resolved > 0) ||
    response.byAssignee.some((row) => row.open + row.resolved > 0));
