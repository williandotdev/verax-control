import {
  type FindingDetail,
  findingToOcsf,
  incidentToOcsf,
  OCSF_EXPORT_CONTENT_TYPE,
  OCSF_EXPORT_DEFAULT_DAYS,
  OCSF_EXPORT_PAGE,
  OCSF_INCIDENT_MAX_FINDINGS,
  OCSF_NEXT_CURSOR_HEADER,
  OCSF_TOTAL_HEADER,
  type OcsfContext,
  type OcsfExportType,
  type OcsfFindingInput,
  type OcsfIncidentFindingInput,
  ocsfExportQuerySchema,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { keyOf } from './case-store';
import { demoCloseReason } from './finding-assessment';
import type { MockState } from './handlers';
import { incidentSummaries, type IncidentState } from './incidents-handlers';
import { demoRangeRefusal } from './plan-handlers';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

const DAY_MS = 24 * 3_600_000;

/** O cursor da demonstração: o tipo e a posição na lista (opaco para o painel, no formato que a API aceita). */
const cursorOf = (type: OcsfExportType, offset: number) => `demo-${type}-${offset}`;
const offsetOf = (type: OcsfExportType, cursor: string | undefined): number | null => {
  if (cursor === undefined) return 0;
  const match = /^demo-(findings|incidents)-(\d{1,9})$/.exec(cursor);
  return match === null || match[1] !== type ? null : Number(match[2]);
};

/** O alerta da demonstração como a exportação o lê (a demonstração não guarda as datas de gravação: valem a do evento). */
function findingInfo(finding: FindingDetail): OcsfIncidentFindingInput {
  const at = new Date(finding.occurredAt);
  return {
    id: finding.id,
    logSource: finding.source,
    occurredAt: at,
    lastSeenAt: null,
    createdAt: at,
    updatedAt: at,
    title: finding.title,
    ruleId: finding.ruleId,
    eventName: finding.eventName,
    mitreTactics: finding.mitreTactics,
    mitreTechniques: finding.mitreTechniques,
  };
}

function findingInput(finding: FindingDetail): OcsfFindingInput {
  return {
    ...findingInfo(finding),
    // A demonstração não guarda a triagem: o status diz a atividade (o novo sai como Create).
    triagedAt: null,
    accountId: finding.accountId,
    severity: finding.severity,
    status: finding.status,
    closeReason: demoCloseReason(finding),
    region: finding.region,
    resource: finding.resource,
    actorUser: finding.actor.user,
    actorType: finding.actor.type,
    accessKeyId: finding.actor.accessKeyId,
    sourceIp: finding.actor.ip,
    incidentId: finding.incidentId,
    vulnerability: keyOf(finding).queue === 'vulnerability',
  };
}

/**
 * A exportação em OCSF (`GET /v1/export/ocsf`) na demonstração, com o mesmo contrato da API: JSON Lines, o cursor e o
 * total nos headers, o teto por página, a permissão de leitura e o histórico do plano. A conversão é a mesma da API
 * (`findingToOcsf`/`incidentToOcsf` de `@verax/shared`), sobre os alertas e os incidentes fictícios.
 */
export function createExportHandlers(
  state: MockState,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState>,
) {
  return [
    http.get(url('/v1/export/ocsf'), ({ request }) => {
      if (!state.me) return problem(401, 'Não autenticado');
      const tenantId = state.me.scopeTenantId;
      if (!tenantId) return problem(400, 'Escolha um cliente', 'TENANT_REQUIRED');
      const query = ocsfExportQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!query.success) return problem(400, 'Dados inválidos');
      const { type, cursor, limit } = query.data;
      const permissions = state.me.permissions;
      if (
        !permissions.includes('findings:read') ||
        (type === 'incidents' && !permissions.includes('incidents:read'))
      ) {
        return problem(403, 'Sem permissão');
      }
      const now = new Date();
      const from =
        query.data.from ?? new Date(now.getTime() - OCSF_EXPORT_DEFAULT_DAYS * DAY_MS).toISOString();
      const to = query.data.to ?? now.toISOString();
      const refusal = demoRangeRefusal(state, from, now);
      if (refusal) return refusal;
      const offset = offsetOf(type, cursor);
      if (offset === null)
        return problem(400, 'Cursor inválido. Comece a exportação de novo.', 'INVALID_CURSOR');
      const [start, end] = [Date.parse(from), Date.parse(to)];
      const inRange = (at: string) => Date.parse(at) >= start && Date.parse(at) <= end;
      const context: OcsfContext = { tenantId, panelOrigin: window.location.origin };
      const own = findings.get(tenantId) ?? [];
      // A mesma ordem da API: a data que não muda (o evento no alerta; no incidente, a criação, que aqui é o começo).
      const records =
        type === 'findings'
          ? own
              .filter((finding) => inRange(finding.occurredAt))
              .sort((a, b) => a.occurredAt.localeCompare(b.occurredAt) || a.id.localeCompare(b.id))
              .map((finding) => findingToOcsf(findingInput(finding), context))
          : incidentSummaries(tenantId, findings, incidents)
              .filter(
                (incident) =>
                  Date.parse(incident.lastSeenAt) >= start && Date.parse(incident.firstSeenAt) <= end,
              )
              .sort((a, b) => a.firstSeenAt.localeCompare(b.firstSeenAt) || a.id.localeCompare(b.id))
              .map((incident) => {
                const at = new Date(incident.lastSeenAt);
                const details = incident.findings
                  .slice(0, OCSF_INCIDENT_MAX_FINDINGS)
                  .flatMap((item) => own.filter((finding) => finding.id === item.id))
                  .map(findingInfo);
                return incidentToOcsf(
                  {
                    ...incident,
                    firstSeenAt: new Date(incident.firstSeenAt),
                    lastSeenAt: at,
                    createdAt: new Date(incident.firstSeenAt),
                    updatedAt: at,
                    resolvedAt: incident.status === 'resolved' ? at : null,
                    // Os incidentes fictícios são os confirmados por uma pessoa (taxonomia de 17/11/2026).
                    confirmed: true,
                    findings: details,
                  },
                  context,
                );
              });
      const size = limit ?? OCSF_EXPORT_PAGE[type].default;
      const page = records.slice(offset, offset + size);
      const headers = new Headers({
        'Content-Type': `${OCSF_EXPORT_CONTENT_TYPE}; charset=utf-8`,
        'Cache-Control': 'no-store',
      });
      if (offset + size < records.length) headers.set(OCSF_NEXT_CURSOR_HEADER, cursorOf(type, offset + size));
      if (cursor === undefined) headers.set(OCSF_TOTAL_HEADER, String(records.length));
      return new HttpResponse(page.map((record) => `${JSON.stringify(record)}\n`).join(''), { headers });
    }),
  ];
}
