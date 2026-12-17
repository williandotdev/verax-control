import {
  addBusinessHours,
  type Author,
  buildIncidentHistory,
  compareDetections,
  criticalGuidanceSummaryQuerySchema,
  GUIDANCE_PERMISSION,
  incidentGuidanceListQuerySchema,
  detectionListQuerySchema,
  type DetectionRow,
  detectionSortKey,
  type Finding,
  findingContentMatches,
  findingMatchesFilters,
  hasContentFilter,
  incidentMatchesFilters,
  type FindingDetail,
  type FindingSeverity,
  type Incident,
  type IncidentDetail,
  incidentDetailSchema,
  incidentListQuerySchema,
  incidentSchema,
  type IncidentStatus,
  incidentAttachSchema,
  type IncidentChange,
  incidentCommentCreateSchema,
  incidentCreateSchema,
  type IncidentEvent,
  incidentUpdateSchema,
  RESOLUTION_NOTE_REQUIRED_CODE,
  guidanceDueAt,
  incidentGuidanceCreateSchema,
  type IncidentGuidanceItem,
  type IncidentExport,
  INCIDENT_EXPORT_MAX_REMEDIATIONS,
  INCIDENT_EXPORT_VERSION,
  type IncidentHistory,
  summarizeCriticalGuidance,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { keyOf } from './case-store';
import { demoAssessment } from './finding-assessment';
import { demoFindingChange } from './finding-change';
import { demoFindingEvidence } from './finding-evidence';
import { DEMO_GUIDANCE_MINUTES_AGO, DEMO_INCIDENTS } from './findings-fixtures';
import type { MockState } from './handlers';
import { demoPeriodRefusal, demoRangeRefusal } from './plan-handlers';
import { demoIncidentRemediations, demoRemediation, type RemediationStores } from './remediation-handlers';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/** Pessoas que podem ser responsáveis nos clientes fictícios. */
export const DEMO_ASSIGNEES: Author[] = [
  { id: 'demo-equipe-verax', name: 'Equipe Verax' },
  { id: 'demo-ana', name: 'Ana Souza' },
  { id: 'demo-joao', name: 'João Lima' },
  { id: 'demo-carlos', name: 'Carlos Dev' },
];
const [VERAX, ANA, JOAO, CARLOS] = DEMO_ASSIGNEES;

export interface IncidentState {
  status: IncidentStatus;
  assignee: Author | null;
  /** Quem confirmou o incidente (promoveu os alertas). */
  createdBy: Author | null;
  /** O prazo de orientação do incidente que ficou crítico (`incident-guidance.ts`). */
  guidance?: IncidentGuidanceState | null;
  /** Quando foi confirmado; sem ele, o último alerta (os incidentes fictícios de antes do histórico). */
  createdAt?: string;
  /** Quando foi resolvido; sem ele, o resolvido de antes usa o último alerta. */
  resolvedAt?: string | null;
  /** O histórico gravado (`incident-history.ts`), do mais antigo ao mais recente. */
  events?: IncidentEvent[];
}

let eventCount = 0;
/** Um evento do histórico da demonstração, com id próprio. */
function demoEvent(change: Partial<IncidentEvent> & Pick<IncidentEvent, 'kind' | 'at'>): IncidentEvent {
  eventCount += 1;
  return {
    id: `018f2c1e-0000-7000-8000-${(0xe00000 + eventCount).toString(16).padStart(12, '0')}`,
    actor: null,
    changes: [],
    note: null,
    findingCount: null,
    bulk: false,
    derived: false,
    ...change,
  };
}

const MINUTE = 60_000;

/** O prazo guardado no estado da demonstração: o da API, sem o id do incidente (é a chave do mapa). */
type IncidentGuidanceState = Omit<IncidentGuidanceItem, 'incidentId'>;

/** O relógio da orientação começando em `startedAt`, ainda sem orientação. */
function clockFrom(startedAt: Date): IncidentGuidanceState {
  return {
    startedAt: startedAt.toISOString(),
    dueAt: guidanceDueAt(startedAt).toISOString(),
    doneAt: null,
    note: null,
    by: null,
  };
}

/**
 * Os incidentes fictícios, todos confirmados por uma pessoa (decisão de 17/11/2026: o sync não abre incidente): dois
 * em análise e um aberto sem responsável no Alfa, e um resolvido no Beta. Os outros alertas do Alfa e do Beta esperam
 * validação na lista de alertas.
 *
 * O prazo de orientação (08/12/2026) nos três críticos do Alfa: a chave comprometida dentro do prazo (confirmada há 20
 * minutos), o do root resolvido sem orientação (atrasado) e o do GuardDuty orientado no prazo.
 */
export function initialIncidents(now: Date = new Date()): Map<string, IncidentState> {
  const ago = (minutes: number) => new Date(now.getTime() - minutes * MINUTE);
  const late = clockFrom(ago(DEMO_GUIDANCE_MINUTES_AGO.atrasado - 10));
  const metStart = ago(DEMO_GUIDANCE_MINUTES_AGO.cumprido - 5);
  const metDone = addBusinessHours(metStart, 1.5);
  const met: IncidentGuidanceState = {
    ...clockFrom(metStart),
    doneAt: metDone.toISOString(),
    note: 'Apaguem a chave do usuário ops-temporario, recriem o detector do GuardDuty e revisem quem tem guardduty:DeleteDetector.',
    by: VERAX ?? null,
  };
  const metResolved = new Date(metDone.getTime() + 3 * 60 * MINUTE).toISOString();
  return new Map<string, IncidentState>([
    [
      DEMO_INCIDENTS.chaveComprometida,
      {
        status: 'investigating',
        assignee: VERAX ?? null,
        createdBy: VERAX ?? null,
        guidance: clockFrom(ago(20)),
        createdAt: ago(20).toISOString(),
        events: [
          demoEvent({
            kind: 'created',
            at: ago(20).toISOString(),
            actor: VERAX ?? null,
            changes: [{ field: 'assignee', from: null, to: VERAX?.name ?? null }],
          }),
          demoEvent({
            kind: 'status',
            at: ago(15).toISOString(),
            actor: VERAX ?? null,
            changes: [{ field: 'status', from: 'open', to: 'investigating' }],
          }),
          demoEvent({
            kind: 'comment',
            at: ago(8).toISOString(),
            actor: VERAX ?? null,
            note: 'Chave desativada no IAM. Aguardando o cliente confirmar quem usa o ops-temporario antes de apagar.',
          }),
        ],
      },
    ],
    [
      DEMO_INCIDENTS.rootSemOrientacao,
      { status: 'resolved', assignee: JOAO ?? null, createdBy: JOAO ?? null, guidance: late },
    ],
    [
      DEMO_INCIDENTS.guardDutyOrientado,
      {
        status: 'resolved',
        assignee: VERAX ?? null,
        createdBy: ANA ?? null,
        guidance: met,
        createdAt: metStart.toISOString(),
        resolvedAt: metResolved,
        events: [
          demoEvent({
            kind: 'resolved',
            at: metResolved,
            actor: VERAX ?? null,
            changes: [{ field: 'status', from: 'investigating', to: 'resolved' }],
            note: 'Detector do GuardDuty recriado, chave do ops-temporario apagada e guardduty:DeleteDetector restrito ao papel de segurança.',
          }),
        ],
      },
    ],
    [
      DEMO_INCIDENTS.forcaBrutaSsh,
      { status: 'investigating', assignee: ANA ?? null, createdBy: ANA ?? null },
    ],
    [DEMO_INCIDENTS.ataqueWaf, { status: 'open', assignee: null, createdBy: JOAO ?? null }],
    [DEMO_INCIDENTS.betaLogin, { status: 'resolved', assignee: VERAX ?? null, createdBy: CARLOS ?? null }],
  ]);
}

let created = 0;
/** Id de um incidente confirmado na demonstração. */
export const newIncidentId = (): string =>
  `018f2c1e-0000-7000-8000-${(0xc00000 + (created += 1)).toString(16).padStart(12, '0')}`;

const ORDER: readonly FindingSeverity[] = ['low', 'medium', 'high', 'critical'];
const BASE: Record<FindingSeverity, number> = { critical: 70, high: 50, medium: 30, low: 10 };
const unique = (values: Iterable<string>): string[] => [...new Set(values)].sort();

/** Resumo do incidente a partir dos achados, como a T5.6 calcula (sem lista de proteção na demonstração). */
function summarize(id: string, findings: FindingDetail[], state: IncidentState): IncidentDetail {
  const sorted = [...findings].sort((a, b) => a.occurredAt.localeCompare(b.occurredAt));
  const severity = sorted.reduce<FindingSeverity>(
    (highest, finding) =>
      ORDER.indexOf(finding.severity) > ORDER.indexOf(highest) ? finding.severity : highest,
    'low',
  );
  const privileged = sorted.some((finding) => finding.actor.type === 'Root');
  const keys = unique(
    sorted.flatMap((finding) => [
      ...(finding.actor.user ? [`user:${finding.actor.user}`] : []),
      ...(finding.actor.accessKeyId ? [`key:${finding.actor.accessKeyId}`] : []),
      ...(finding.actor.ip ? [`ip:${finding.actor.ip}`] : []),
      ...(finding.resource ? [`resource:${finding.resource}`] : []),
    ]),
  );
  return incidentDetailSchema.parse({
    id,
    severity,
    status: state.status,
    riskScore: Math.min(100, BASE[severity] + (privileged ? 10 : 0) + Math.min(15, (sorted.length - 1) * 3)),
    findingCount: sorted.length,
    firstSeenAt: sorted[0]?.occurredAt,
    lastSeenAt: sorted[sorted.length - 1]?.occurredAt,
    keys,
    accounts: unique(sorted.map((finding) => finding.accountId)),
    resources: unique(sorted.flatMap((finding) => (finding.resource ? [finding.resource] : []))),
    mitreTactics: unique(sorted.flatMap((finding) => finding.mitreTactics)),
    mitreTechniques: unique(sorted.flatMap((finding) => finding.mitreTechniques)),
    assignee: state.assignee,
    createdBy: state.createdBy,
    findings: sorted.map(
      ({ ruleId: _r, ruleLevel: _l, mitreTechniques: _t, comments: _c, rawEvent: _e, ...finding }) => finding,
    ),
  });
}

/** Incidentes de um cliente, montados dos achados, ordenados pela nota (maior primeiro). */
export function incidentSummaries(
  tenantId: string,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState>,
): IncidentDetail[] {
  const byIncident = new Map<string, FindingDetail[]>();
  for (const finding of findings.get(tenantId) ?? []) {
    if (finding.incidentId && incidents.has(finding.incidentId)) {
      byIncident.set(finding.incidentId, [...(byIncident.get(finding.incidentId) ?? []), finding]);
    }
  }
  const list = [...byIncident.entries()].map(([id, items]) =>
    summarize(id, items, incidents.get(id) as IncidentState),
  );
  return list.sort((a, b) => b.riskScore - a.riskScore || b.lastSeenAt.localeCompare(a.lastSeenAt));
}

const toSummary = ({
  mitreTechniques: _t,
  findings: _f,
  createdBy: _c,
  ...incident
}: IncidentDetail): Incident => incidentSchema.parse(incident);

const findingsOf = (all: readonly FindingDetail[], incidentId: string) =>
  all.filter((finding) => finding.incidentId === incidentId);

const summaryOf = ({
  ruleId: _r,
  ruleLevel: _l,
  mitreTechniques: _t,
  comments: _c,
  rawEvent: _e,
  ...finding
}: FindingDetail): Finding => finding;

/**
 * Incidentes do modo mock (T5.7), montados dos mesmos alertas da lista de alertas: lista ordenada pela nota, filtros,
 * detalhe com a linha do tempo, mudança de status e responsável, e o trabalho de quem confirma (promover, anexar e
 * remover alertas), com permissão e CSRF, como a API.
 */
export function createIncidentHandlers(
  state: MockState,
  findings: Map<string, FindingDetail[]>,
  incidents: Map<string, IncidentState> = initialIncidents(),
  /** As correções da demonstração, as mesmas da tela Correções: a exportação leva as ligadas ao incidente. */
  remediations: RemediationStores = demoRemediation(),
) {
  const scoped = () => {
    if (!state.me) return { error: problem(401, 'Não autenticado') } as const;
    const tenantId = state.me.scopeTenantId;
    if (!tenantId) return { error: problem(400, 'Escolha um cliente', 'TENANT_REQUIRED') } as const;
    const list = incidentSummaries(tenantId, findings, incidents);
    return { me: state.me, list } as const;
  };

  const writeDenied = (request: Request) => {
    if (!state.me?.permissions.includes('incidents:write')) return problem(403, 'Sem permissão');
    if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
    return null;
  };
  /** Os alertas pedidos, todos do cliente e fora de incidente (404 se algum não é do cliente; 409 se já está num). */
  const freeFindings = (tenantId: string, ids: readonly string[]) => {
    const own = findings.get(tenantId) ?? [];
    const rows = ids.map((id) => own.find((finding) => finding.id === id));
    if (rows.some((row) => row === undefined))
      return { error: problem(404, 'Alerta não encontrado') } as const;
    const found = rows as FindingDetail[];
    if (found.some((row) => row.incidentId !== null)) {
      return {
        error: problem(
          409,
          'Um dos alertas já está em um incidente. Remova-o de lá antes.',
          'FINDING_IN_INCIDENT',
        ),
      } as const;
    }
    return { rows: found } as const;
  };
  const detailOf = (id: string) => {
    const after = scoped();
    if ('error' in after) return after.error;
    return HttpResponse.json(after.list.find((candidate) => candidate.id === id));
  };
  /** O incidente que acabou de ficar crítico (confirmado ou com alerta anexado) começa o relógio da orientação. */
  const startClock = (id: string) => {
    const after = scoped();
    if ('error' in after) return;
    const current = incidents.get(id);
    const summary = after.list.find((candidate) => candidate.id === id);
    if (current && summary?.severity === 'critical' && !current.guidance)
      current.guidance = clockFrom(new Date());
  };
  const resolvedRefusal = () =>
    problem(409, 'Incidente resolvido não muda de alertas. Reabra o incidente antes.', 'INCIDENT_RESOLVED');
  /** Quem fez, como a demonstração mostra a pessoa da sessão. */
  const actorOf = (me: { userId: string; email: string }): Author => ({ id: me.userId, name: me.email });
  /** Grava um evento no histórico do incidente, agora. */
  const record = (
    id: string,
    change: Partial<IncidentEvent> & Pick<IncidentEvent, 'kind'>,
  ): IncidentEvent => {
    const event = demoEvent({ at: new Date().toISOString(), ...change });
    const current = incidents.get(id);
    if (current) current.events = [...(current.events ?? []), event];
    return event;
  };

  /** O histórico do incidente: os eventos gravados na demonstração e o que vem do próprio incidente. */
  const historyOf = (summary: IncidentDetail, current: IncidentState): IncidentHistory => {
    const guidance = current.guidance;
    return buildIncidentHistory(
      {
        id: summary.id,
        status: current.status,
        createdAt: current.createdAt ?? summary.lastSeenAt,
        createdBy: current.createdBy,
        resolvedAt: current.status === 'resolved' ? (current.resolvedAt ?? summary.lastSeenAt) : null,
        guidance:
          guidance?.doneAt && guidance.note
            ? { at: guidance.doneAt, note: guidance.note, by: guidance.by }
            : null,
      },
      current.events ?? [],
      false,
    );
  };

  return [
    http.post(url('/v1/incidents'), async ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const denied = writeDenied(request);
      if (denied) return denied;
      const body = incidentCreateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const free = freeFindings(scope.me.scopeTenantId ?? '', body.data.findingIds);
      if ('error' in free) return free.error;
      const assignee = DEMO_ASSIGNEES.find((candidate) => candidate.id === body.data.assigneeId) ?? null;
      if (body.data.assigneeId && !assignee) return problem(400, 'Responsável inválido para este cliente');
      const id = newIncidentId();
      incidents.set(id, {
        status: 'open',
        assignee,
        createdBy: actorOf(scope.me),
        createdAt: new Date().toISOString(),
      });
      for (const finding of free.rows) finding.incidentId = id;
      record(id, {
        kind: 'created',
        actor: actorOf(scope.me),
        findingCount: free.rows.length,
        changes: assignee ? [{ field: 'assignee', from: null, to: assignee.name }] : [],
      });
      startClock(id);
      const after = scoped();
      if ('error' in after) return after.error;
      return HttpResponse.json(
        after.list.find((candidate) => candidate.id === id),
        { status: 201 },
      );
    }),

    http.post(url('/v1/incidents/:id/findings'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const denied = writeDenied(request);
      if (denied) return denied;
      const id = String(params['id']);
      const incident = scope.list.find((candidate) => candidate.id === id);
      if (!incident) return problem(404, 'Incidente não encontrado');
      if (incident.status === 'resolved') return resolvedRefusal();
      const body = incidentAttachSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const free = freeFindings(scope.me.scopeTenantId ?? '', body.data.findingIds);
      if ('error' in free) return free.error;
      for (const finding of free.rows) finding.incidentId = id;
      record(id, { kind: 'findings_added', actor: actorOf(scope.me), findingCount: free.rows.length });
      startClock(id);
      return detailOf(id);
    }),

    // "Registrar orientação": só a equipe da Verax, uma vez, no incidente com prazo.
    http.post(url('/v1/incidents/:id/guidance'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!scope.me.permissions.includes(GUIDANCE_PERMISSION)) return problem(403, 'Sem permissão');
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      const id = String(params['id']);
      const current = incidents.get(id);
      if (!current || !scope.list.some((candidate) => candidate.id === id)) {
        return problem(404, 'Incidente não encontrado');
      }
      const body = incidentGuidanceCreateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      if (!current.guidance) {
        return problem(
          409,
          'Só o incidente crítico tem prazo de orientação.',
          'INCIDENT_NO_GUIDANCE_DEADLINE',
        );
      }
      if (current.guidance.doneAt !== null) {
        return problem(409, 'A orientação deste incidente já foi registrada.', 'INCIDENT_GUIDANCE_DONE');
      }
      current.guidance = {
        ...current.guidance,
        doneAt: new Date().toISOString(),
        note: body.data.note,
        by: { id: scope.me.userId, name: scope.me.email },
      };
      return HttpResponse.json({ incidentId: id, ...current.guidance });
    }),

    // Os prazos dos incidentes dados (a lista e o detalhe), só os do cliente e com prazo.
    http.get(url('/v1/incidents/guidance'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = incidentGuidanceListQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const own = new Set(scope.list.map((incident) => incident.id));
      const items = query.data.ids.flatMap((id) => {
        const guidance = own.has(id) ? incidents.get(id)?.guidance : null;
        return guidance ? [{ incidentId: id, ...guidance }] : [];
      });
      return HttpResponse.json({ items });
    }),

    // A fila da Verax: com prazo, sem orientação e não resolvidos, pelo prazo.
    http.get(url('/v1/incidents/guidance/awaiting'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const items = scope.list.flatMap((incident) => {
        const guidance = incidents.get(incident.id)?.guidance;
        return guidance && guidance.doneAt === null && incident.status !== 'resolved'
          ? [{ incident: toSummary(incident), guidance: { incidentId: incident.id, ...guidance } }]
          : [];
      });
      items.sort((a, b) => a.guidance.dueAt.localeCompare(b.guidance.dueAt));
      return HttpResponse.json({ items: items.slice(0, 100), total: items.length });
    }),

    // Prazo dos críticos no período (o relatório executivo), com a mesma conta da API.
    http.get(url('/v1/incidents/guidance-summary'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = criticalGuidanceSummaryQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Período inválido');
      const from = Date.parse(query.data.from);
      const to = Date.parse(query.data.to);
      const rows = scope.list.flatMap(({ id }) => {
        const guidance = incidents.get(id)?.guidance;
        return guidance && Date.parse(guidance.startedAt) >= from && Date.parse(guidance.startedAt) < to
          ? [guidance]
          : [];
      });
      return HttpResponse.json(summarizeCriticalGuidance(rows, query.data, new Date()));
    }),

    http.delete(url('/v1/incidents/:id/findings/:findingId'), ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const denied = writeDenied(request);
      if (denied) return denied;
      const id = String(params['id']);
      const incident = scope.list.find((candidate) => candidate.id === id);
      if (!incident) return problem(404, 'Incidente não encontrado');
      if (incident.status === 'resolved') return resolvedRefusal();
      const own = findingsOf(findings.get(scope.me.scopeTenantId ?? '') ?? [], id);
      const finding = own.find((candidate) => candidate.id === params['findingId']);
      if (!finding) return problem(404, 'Alerta não encontrado');
      if (own.length <= 1) {
        return problem(
          409,
          'O incidente precisa de pelo menos um alerta. Para encerrá-lo, marque o incidente como resolvido.',
          'INCIDENT_LAST_FINDING',
        );
      }
      finding.incidentId = null;
      record(id, { kind: 'findings_removed', actor: actorOf(scope.me), findingCount: 1 });
      return detailOf(id);
    }),

    http.get(url('/v1/incidents/assignees'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      return HttpResponse.json({ items: DEMO_ASSIGNEES });
    }),

    http.get(url('/v1/incidents'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = incidentListQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!query.success) return problem(400, 'Filtro inválido');
      const { status, severity, unassigned, page, pageSize } = query.data;
      const items = scope.list.filter(
        (incident) =>
          (!status || incident.status === status) &&
          (!severity || incident.severity === severity) &&
          (!unassigned || incident.assignee === null),
      );
      const start = (page - 1) * pageSize;
      return HttpResponse.json({
        items: items.slice(start, start + pageSize).map(toSummary),
        page,
        pageSize,
        total: items.length,
      });
    }),

    // Tela Detecções: os incidentes (e, sem `kind=incident`, os alertas fora de incidente), com a regra e a ordem da API.
    http.get(url('/v1/detections'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (
        !scope.me.permissions.includes('findings:read') ||
        !scope.me.permissions.includes('incidents:read')
      ) {
        return problem(403, 'Sem permissão');
      }
      const query = detectionListQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!query.success) return problem(400, 'Filtro inválido');
      const { page, pageSize, sort = 'recent', kind, ...filters } = query.data;
      const refusal = demoPeriodRefusal(state, filters.period) ?? demoRangeRefusal(state, filters.from);
      if (refusal) return refusal;
      const now = new Date();
      const tenantFindings = findings.get(scope.me.scopeTenantId ?? '') ?? [];
      const content = hasContentFilter(filters);
      const rows: DetectionRow[] = [
        ...scope.list
          .filter((incident) =>
            incidentMatchesFilters(incident, findingsOf(tenantFindings, incident.id), filters, now),
          )
          .map((incident) => {
            const own = findingsOf(tenantFindings, incident.id);
            return {
              kind: 'incident' as const,
              incident: toSummary(incident),
              matchedFindings: content
                ? own.filter((finding) => findingContentMatches(finding, filters)).length
                : own.length,
            };
          }),
        ...(filters.unassigned || kind === 'incident'
          ? []
          : tenantFindings
              .filter(
                // A vulnerabilidade é risco mapeado, não alerta: a API a deixa sempre de fora (#231).
                (finding) =>
                  finding.incidentId === null &&
                  keyOf(finding).queue !== 'vulnerability' &&
                  findingMatchesFilters(finding, filters, now),
              )
              .map((finding) => ({ kind: 'finding' as const, finding: summaryOf(finding) }))),
      ];
      rows.sort((a, b) => compareDetections(sort, detectionSortKey(a), detectionSortKey(b)));
      const start = (page - 1) * pageSize;
      return HttpResponse.json({
        items: rows.slice(start, start + pageSize),
        page,
        pageSize,
        total: rows.length,
      });
    }),

    // O histórico do incidente: os eventos gravados na demonstração e o que vem do próprio incidente.
    http.get(url('/v1/incidents/:id/history'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const id = String(params['id']);
      const summary = scope.list.find((candidate) => candidate.id === id);
      const current = incidents.get(id);
      if (!summary || !current) return problem(404, 'Incidente não encontrado');
      return HttpResponse.json(historyOf(summary, current));
    }),

    // A exportação do incidente (17/12/2026): o detalhe, o histórico, a orientação, as correções ligadas e cada alerta
    // com a evidência, o que mudou e a severidade ajustada, como a API monta. Só lê: nada muda na demonstração.
    http.get(url('/v1/incidents/:id/export'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const id = String(params['id']);
      const summary = scope.list.find((candidate) => candidate.id === id);
      const current = incidents.get(id);
      if (!summary || !current) return problem(404, 'Incidente não encontrado');
      const tenantId = scope.me.scopeTenantId ?? '';
      const own = findings.get(tenantId) ?? [];
      const detailed = summary.findings.flatMap((row) => {
        const detail = own.find((finding) => finding.id === row.id);
        return detail
          ? [
              {
                detail,
                evidence: demoFindingEvidence(detail),
                change: demoFindingChange(detail, own),
                assessment: demoAssessment(detail),
              },
            ]
          : [];
      });
      const exported: IncidentExport = {
        version: INCIDENT_EXPORT_VERSION,
        generatedAt: new Date().toISOString(),
        incident: summary,
        history: historyOf(summary, current),
        guidance: current.guidance ? { incidentId: id, ...current.guidance } : null,
        remediations: scope.me.permissions.includes('posture:read')
          ? demoIncidentRemediations(remediations, tenantId, id, INCIDENT_EXPORT_MAX_REMEDIATIONS)
          : { items: [], total: 0 },
        findings: detailed,
        omittedFindings: Math.max(0, summary.findingCount - detailed.length),
      };
      return HttpResponse.json(exported, { headers: { 'Cache-Control': 'no-store' } });
    }),

    // Comentar: quem opera, no incidente aberto ou em análise.
    http.post(url('/v1/incidents/:id/comments'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const denied = writeDenied(request);
      if (denied) return denied;
      const id = String(params['id']);
      const current = incidents.get(id);
      if (!current || !scope.list.some((candidate) => candidate.id === id)) {
        return problem(404, 'Incidente não encontrado');
      }
      const body = incidentCommentCreateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      if (current.status === 'resolved') {
        return problem(
          409,
          'Incidente resolvido não recebe comentário. Reabra o incidente antes.',
          'INCIDENT_RESOLVED',
        );
      }
      const event = record(id, { kind: 'comment', actor: actorOf(scope.me), note: body.data.body });
      return HttpResponse.json(event, { status: 201 });
    }),

    http.get(url('/v1/incidents/:id'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const incident = scope.list.find((candidate) => candidate.id === params['id']);
      return incident ? HttpResponse.json(incident) : problem(404, 'Incidente não encontrado');
    }),

    http.patch(url('/v1/incidents/:id'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!scope.me.permissions.includes('incidents:write')) return problem(403, 'Sem permissão');
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      const id = String(params['id']);
      const current = incidents.get(id);
      if (!current || !scope.list.some((candidate) => candidate.id === id)) {
        return problem(404, 'Incidente não encontrado');
      }
      const body = incidentUpdateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const before = { status: current.status, assignee: current.assignee };
      const assignee =
        body.data.assigneeId === undefined
          ? before.assignee
          : (DEMO_ASSIGNEES.find((candidate) => candidate.id === body.data.assigneeId) ?? null);
      if (body.data.assigneeId && !assignee) return problem(400, 'Responsável inválido');
      const status = body.data.status ?? before.status;
      const resolving = status === 'resolved' && before.status !== 'resolved';
      const note = body.data.note ?? '';
      if (resolving && note === '') {
        return problem(
          400,
          'Para concluir o incidente, escreva a observação: o que foi feito e por que ele pode ser encerrado.',
          RESOLUTION_NOTE_REQUIRED_CODE,
        );
      }
      current.status = status;
      current.assignee = assignee;
      if (resolving) current.resolvedAt = new Date().toISOString();
      else if (status !== 'resolved') current.resolvedAt = null;
      const changes: IncidentChange[] = [
        ...(before.status !== status ? [{ field: 'status' as const, from: before.status, to: status }] : []),
        ...(before.assignee?.id !== assignee?.id
          ? [{ field: 'assignee' as const, from: before.assignee?.name ?? null, to: assignee?.name ?? null }]
          : []),
      ];
      if (changes.length > 0) {
        record(id, {
          kind: resolving
            ? 'resolved'
            : before.status === 'resolved' && status !== 'resolved'
              ? 'reopened'
              : before.status !== status
                ? 'status'
                : 'assigned',
          actor: actorOf(scope.me),
          changes,
          note: resolving ? note : null,
        });
      }
      const after = scoped();
      if ('error' in after) return after.error;
      return HttpResponse.json(after.list.find((candidate) => candidate.id === id));
    }),
  ];
}
