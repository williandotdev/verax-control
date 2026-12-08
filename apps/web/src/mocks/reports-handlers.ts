import {
  coverageReport,
  DEFAULT_EXECUTIVE_PERIOD_KIND,
  executiveReportQuerySchema,
  isFuturePeriod,
  lastClosedPeriodStart,
  entitiesReport,
  exceptionKey,
  exceptionsReport,
  type FindingDetail,
  incidentsReport,
  mitreReport,
  mitreTactics,
  qualityReport,
  REPORT_KINDS,
  reportQuerySchema,
  type ReportFinding,
  type ReportIncident,
  reportQueryWindow,
  rulesReport,
  summaryReport,
  withTacticCases,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import type { AdminStore } from './admin';
import type { DemoCases } from './case-store';
import type { CaseWorlds } from './cases-handlers';
import { demoExecutiveInputs, demoExecutiveReport } from './executive-report';
import { demoBaseSeverity, demoCloseReason } from './finding-assessment';
import type { MockState } from './handlers';
import { type IncidentState, incidentSummaries } from './incidents-handlers';
import { demoPeriodRefusal, demoRangeRefusal } from './plan-handlers';

const url = (path: string): string => `${API_URL}${path}`;
const MINUTE = 60_000;

const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/**
 * Achados e incidentes do cliente no formato que os relatórios calculam, a partir do mesmo estado das outras telas:
 * triar um achado ou resolver um incidente na demonstração muda os relatórios também. Como as fixtures não guardam
 * quando cada um foi triado ou resolvido, a demonstração usa tempos fixos e plausíveis.
 */
export function reportInputs(
  tenantId: string,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState>,
  now: Date = new Date(),
): { findings: ReportFinding[]; incidents: ReportIncident[] } {
  const later = (at: string, minutes: number) =>
    new Date(Math.min(Date.parse(at) + minutes * MINUTE, now.getTime())).toISOString();
  return {
    findings: (findings.get(tenantId) ?? []).map((finding) => ({
      occurredAt: finding.occurredAt,
      createdAt: finding.occurredAt,
      triagedAt: finding.status === 'new' ? null : later(finding.occurredAt, 42),
      severity: finding.severity,
      status: finding.status,
      source: finding.source,
      ruleId: finding.ruleId,
      title: finding.title,
      accountId: finding.accountId,
      actorUser: finding.actor.user,
      accessKeyId: finding.actor.accessKeyId,
      sourceIp: finding.actor.ip,
      resource: finding.resource,
      mitreTactics: finding.mitreTactics,
      mitreTechniques: finding.mitreTechniques,
      incidentId: finding.incidentId,
      exceptionId: null,
      closeReason: demoCloseReason(finding),
      baseSeverity: demoBaseSeverity(finding),
    })),
    incidents: incidentSummaries(tenantId, findings, incidents).map((incident) => ({
      id: incident.id,
      severity: incident.severity,
      status: incident.status,
      riskScore: incident.riskScore,
      firstSeenAt: incident.firstSeenAt,
      createdAt: incident.firstSeenAt,
      resolvedAt: incident.status === 'resolved' ? later(incident.lastSeenAt, 3 * 60) : null,
      assignee: incident.assignee,
      mitreTactics: incident.mitreTactics,
    })),
  };
}

/** O resumo MITRE da Torre na demonstração: os últimos 30 dias, como a API calcula. */
export function demoMitre(
  tenantId: string,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState>,
  now: Date = new Date(),
  cases: DemoCases | null = null,
) {
  const from = new Date(now.getTime() - 30 * 24 * 60 * MINUTE).toISOString();
  const inputs = reportInputs(tenantId, findings, incidents, now);
  return {
    periodDays: 30,
    tactics: withTacticCases(
      mitreTactics(
        inputs.findings.filter((finding) => finding.occurredAt >= from),
        inputs.incidents.filter((incident) => incident.firstSeenAt >= from),
      ),
      cases?.casesByTactic(from, now.toISOString()),
    ),
  };
}

/** Relatórios do modo mock, com o mesmo contrato e o mesmo cálculo da API. */
export function createReportHandlers(
  state: MockState,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState>,
  admin: AdminStore,
  worlds: CaseWorlds,
) {
  return [
    // O relatório executivo (08/12/2026): um período inteiro de dados fictícios, antes do `:kind` como na API.
    http.get(url('/v1/reports/executive'), ({ request }) => {
      if (!state.me) return problem(401, 'Não autenticado');
      const tenantId = state.me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      const query = executiveReportQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Período inválido');
      const now = new Date();
      const kind = query.data.kind ?? DEFAULT_EXECUTIVE_PERIOD_KIND;
      const start = query.data.start ?? lastClosedPeriodStart(kind, now);
      if (isFuturePeriod(kind, start, now)) return problem(400, 'O período do relatório ainda não começou');
      const tenantName =
        admin.tenants.find((tenant) => tenant.id === tenantId)?.name ?? 'Cliente de demonstração';
      return HttpResponse.json(demoExecutiveReport(kind, start, now, tenantName));
    }),
    http.get(url('/v1/reports/:kind'), ({ params, request }) => {
      if (!state.me) return problem(401, 'Não autenticado');
      const tenantId = state.me.scopeTenantId;
      if (!tenantId) return problem(400, 'Escolha um cliente', 'TENANT_REQUIRED');
      const kind = REPORT_KINDS.find((value) => value === params['kind']);
      const query = reportQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!kind || !query.success) return problem(400, 'Relatório inválido');
      const refusal = demoPeriodRefusal(state, query.data.period) ?? demoRangeRefusal(state, query.data.from);
      if (refusal) return refusal;

      const now = new Date();
      const window = reportQueryWindow(query.data, now);
      // O resumo e a resposta a incidentes do relatório executivo: os dados fictícios do período dele.
      const executive =
        (kind === 'summary' || kind === 'incidents') && query.data.from && query.data.to
          ? demoExecutiveInputs(query.data.from, query.data.to)
          : null;
      const inputs = executive ?? reportInputs(tenantId, findings, incidents, now);
      const cases = worlds.requested(tenantId, query.data);
      switch (kind) {
        case 'summary':
          return HttpResponse.json({
            ...summaryReport(inputs.findings, inputs.incidents, window),
            ...(cases && { cases: cases.outcomes(window.from, window.to) }),
          });
        case 'mitre': {
          const report = mitreReport(inputs.findings, inputs.incidents, window);
          return HttpResponse.json({
            ...report,
            tactics: withTacticCases(report.tactics, cases?.casesByTactic(window.from, window.to)),
          });
        }
        case 'rules':
          return HttpResponse.json(rulesReport(inputs.findings, window));
        case 'entities':
          return HttpResponse.json(entitiesReport(inputs.findings, window));
        case 'incidents':
          return HttpResponse.json(incidentsReport(inputs.incidents, window));
        case 'coverage':
          return HttpResponse.json(
            coverageReport(
              (admin.accounts.get(tenantId) ?? []).map((account) => ({
                provider: account.provider,
                accountId: account.accountId,
                active: account.status === 'active',
                lastEventAt: account.lastEventAt ?? null,
              })),
              inputs.findings,
              window,
            ),
          );
        case 'exceptions':
          return HttpResponse.json(
            exceptionsReport(
              (admin.exceptions.get(tenantId) ?? []).map((exception) => ({
                id: exception.id,
                ruleId: exception.ruleId,
                field: exception.field,
                value: exception.value,
                reason: exception.reason,
                expiresAt: exception.expiresAt,
                matchedCount: exception.matchedCount,
                lastMatchedAt: exception.lastMatchedAt,
              })),
              inputs.findings,
              window,
            ),
          );
        case 'quality':
          return HttpResponse.json(
            qualityReport(
              inputs.findings,
              window,
              new Set(
                (admin.exceptions.get(tenantId) ?? []).map((exception) =>
                  exceptionKey(exception.ruleId, exception.field, exception.value),
                ),
              ),
            ),
          );
      }
    }),
  ];
}
