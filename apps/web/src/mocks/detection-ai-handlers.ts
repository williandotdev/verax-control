import {
  type CaseSummary,
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_AI_PANEL_CHAT_PATH,
  DETECTION_AI_STATUS_PATH,
  detectionAiChatBodySchema,
  type DetectionAiEvent,
  detectionAiEventSchema,
  type DetectionAiStatus,
  type Incident,
  LOGIN_TUNING_SCENARIO,
  TRIAGE_AI_CONTEXT_LIMITS,
  TRIAGE_AI_PANEL_PATH,
  TRIAGE_AI_STATUS_PATH,
  TRIAGE_AI_REFS_PER_EVENT,
  type TriageAiPanelEvent,
  triageAiPanelEventSchema,
  triageRefs,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import type { CaseWorlds } from './cases-handlers';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/**
 * A IA na demonstração: `on` (ligada), `limit` (o limite do mês acabou), `off` (desligada para o cliente) e `old` (o
 * servidor de antes, que responde 404). Sem informar, `localStorage['verax.mock.detection-ai']` ou ligada.
 */
export type MockDetectionAi = 'on' | 'limit' | 'off' | 'old';

function modeOf(state: MockState): MockDetectionAi {
  if (state.detectionAi !== undefined) return state.detectionAi;
  try {
    const stored = globalThis.localStorage?.getItem('verax.mock.detection-ai');
    if (stored === 'limit' || stored === 'off' || stored === 'old') return stored;
  } catch {
    // Sem localStorage (testes): ligada.
  }
  return 'on';
}

/** A resposta fixa da demonstração: um texto curto e uma proposta de cada tipo, conferidas pelo contrato. */
export const DEMO_AI_REPLY: readonly DetectionAiEvent[] = [
  {
    type: 'text',
    text: 'Resposta de demonstração. Nos últimos 14 dias, "Falhas de login seguidas de sucesso" alertou várias vezes ',
  },
  {
    type: 'text',
    text: 'e a maior parte foi fechada como falso positivo. Seguem quatro propostas para você revisar.',
  },
  {
    type: 'proposal',
    id: 'p0',
    proposal: {
      kind: 'tuning',
      scenarioId: LOGIN_TUNING_SCENARIO,
      changes: [{ group: 'failuresThenSuccess', param: 'failures', value: 15 }],
      enabled: null,
      rationale: 'Subir de 10 para 15 falhas corta os alertas de quem erra a senha poucas vezes.',
    },
  },
  {
    type: 'proposal',
    id: 'p1',
    proposal: {
      kind: 'rule',
      rule: {
        kind: 'route_rate',
        name: 'Muitos logins recusados por endereço',
        level: 10,
        mitre: 'T1110',
        spec: {
          specVersion: 1,
          sourceId: null,
          host: null,
          path: '/api/login',
          methods: ['POST'],
          statusClasses: ['4xx'],
          userAgents: [],
          key: 'client',
          threshold: 30,
          windowMinutes: 5,
          allowListIds: [],
        },
      },
      rationale: 'Pega a tentativa de senha em volume na rota de login, que o padrão não limita por rota.',
    },
  },
  {
    type: 'proposal',
    id: 'p2',
    proposal: {
      kind: 'list',
      targetListId: null,
      list: { name: 'Endereços do teste de intrusão', kind: 'ip_cidr', purpose: 'allow', description: null },
      entries: ['198.51.100.7', '203.0.113.0/24'],
      rationale: 'Os endereços do teste contratado não devem contar nos limites por rota.',
    },
  },
  {
    type: 'proposal',
    id: 'p3',
    proposal: {
      kind: 'new_case',
      title: 'Login de um país onde o cliente não opera',
      description: 'Alertar quando um login certo vem de um país fora da lista de países do cliente.',
      rationale: 'Precisa de geolocalização no motor, que ainda não existe: vai como pedido à Verax.',
    },
  },
  { type: 'done', stopReason: 'end_turn', limitReached: false },
].map((event) => detectionAiEventSchema.parse(event));

/**
 * A resposta da triagem na demonstração, montada dos casos ativos de agora (a ordem da lista, o mais grave primeiro) e dos
 * incidentes abertos: as referências, um texto que cita os casos e até três sugestões (promover o mais grave, encerrar os
 * dois seguintes como contidos e anexar o quarto ao primeiro incidente aberto).
 */
export function demoTriageReply(
  rows: readonly CaseSummary[],
  incidents: readonly Pick<Incident, 'id'>[],
): TriageAiPanelEvent[] {
  const cases = rows.slice(0, TRIAGE_AI_CONTEXT_LIMITS.cases);
  const open = incidents.slice(0, TRIAGE_AI_CONTEXT_LIMITS.incidents);
  const caseRefs = triageRefs(
    'c',
    cases.map((row) => row.id),
  );
  const incidentRefs = triageRefs(
    'i',
    open.map((incident) => incident.id),
  );
  const refOf = (row: CaseSummary) => caseRefs.get(row.id) as string;
  const events: unknown[] = [];
  for (let at = 0; at < Math.max(cases.length, open.length); at += TRIAGE_AI_REFS_PER_EVENT) {
    events.push({
      type: 'refs',
      cases: cases
        .slice(at, at + TRIAGE_AI_REFS_PER_EVENT)
        .map((row) => ({ ref: refOf(row), id: row.id, title: row.title })),
      incidents: open
        .slice(at, at + TRIAGE_AI_REFS_PER_EVENT)
        .map((incident) => ({ ref: incidentRefs.get(incident.id) as string, id: incident.id })),
    });
  }
  const shown = (row: CaseSummary) => ({
    id: row.id,
    ref: refOf(row),
    title: row.title,
    severity: row.severity,
    pending: row.pending,
    investigating: row.counts.investigating,
    protected: row.protected,
  });
  const [first, second, third, fourth] = cases;
  const incident = open[0];
  if (first === undefined) {
    events.push({ type: 'text', text: 'Resposta de demonstração. Nenhum caso ativo agora.' });
  } else {
    events.push({
      type: 'text',
      text: `Resposta de demonstração. [${refOf(first)}] é o mais grave: abra um incidente.`,
    });
    if (second !== undefined && third !== undefined) {
      events.push({
        type: 'text',
        text: ` [${refOf(second)}] e [${refOf(third)}] parecem o mesmo fato e foram barrados: dá para encerrar.`,
      });
    }
    if (fourth !== undefined && incident !== undefined) {
      events.push({
        type: 'text',
        text: ` [${refOf(fourth)}] parece parte do [${incidentRefs.get(incident.id) as string}].`,
      });
    }
    let id = 0;
    const proposal = (body: Record<string, unknown>) =>
      events.push({ type: 'proposal', id: `p${id++}`, proposal: body });
    proposal({
      action: 'promote',
      cases: [shown(first)],
      closeReason: null,
      incident: null,
      rationale: 'O caso mais grave da fila, sem incidente ainda.',
    });
    if (second !== undefined && third !== undefined) {
      proposal({
        action: 'resolved',
        cases: [shown(second), shown(third)],
        closeReason: 'contained',
        incident: null,
        rationale: 'A mesma origem nos dois casos, e as requisições foram recusadas.',
      });
    }
    if (fourth !== undefined && incident !== undefined) {
      proposal({
        action: 'attach',
        cases: [shown(fourth)],
        closeReason: null,
        incident: { id: incident.id, ref: incidentRefs.get(incident.id) as string },
        rationale: 'A mesma conta e o mesmo período do incidente aberto.',
      });
    }
  }
  events.push({ type: 'done', stopReason: 'end_turn', limitReached: false });
  return events.map((event) => triageAiPanelEventSchema.parse(event));
}

/** O que a triagem da demonstração lê: os casos e os incidentes abertos do cliente. */
export interface MockTriageSources {
  worlds: CaseWorlds;
  openIncidents: (tenantId: string) => readonly Pick<Incident, 'id'>[];
}

const ndjson = (events: readonly (DetectionAiEvent | TriageAiPanelEvent)[]) =>
  new HttpResponse(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    status: 200,
    headers: { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store' },
  });

/**
 * `/v1/detection-ai` na demonstração, com o contrato da API (`detection-ai.controller.ts`): conversar é de quem vê a tela
 * (os administradores), sempre no cliente da sessão; "Implementar" segue o papel de quem grava. A resposta é sempre a
 * mesma, e nada sai do navegador.
 */
export function createDetectionAiHandlers(state: MockState, triage?: MockTriageSources) {
  const allowed = () => {
    const me = state.me;
    if (!me) return { error: problem(401, 'Não autenticado') } as const;
    if (!me.permissions.includes('cloud_accounts:read') || !canReadDetectionRules(me.role)) {
      return { error: problem(403, 'Sem permissão') } as const;
    }
    if (!me.scopeTenantId) {
      return { error: problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED') } as const;
    }
    return { me } as const;
  };
  return [
    http.get(url(DETECTION_AI_STATUS_PATH), () => {
      const mode = modeOf(state);
      if (mode === 'old') return problem(404, 'Não encontrado');
      const check = allowed();
      if ('error' in check) return check.error;
      return HttpResponse.json({
        enabled: mode !== 'off',
        limitReached: mode === 'limit',
        canImplement: canWriteDetectionRules(check.me.role),
      } satisfies DetectionAiStatus);
    }),
    http.post(url(DETECTION_AI_PANEL_CHAT_PATH), async ({ request }) => {
      const mode = modeOf(state);
      if (mode === 'old') return problem(404, 'Não encontrado');
      const check = allowed();
      if ('error' in check) return check.error;
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      const body = detectionAiChatBodySchema.safeParse(await request.json().catch(() => undefined));
      if (!body.success) return problem(400, 'Dados inválidos');
      if (mode === 'off') return ndjson([{ type: 'error', code: 'ai_disabled' }]);
      if (mode === 'limit') return ndjson([{ type: 'error', code: 'limit_reached' }]);
      return ndjson(DEMO_AI_REPLY);
    }),
    // O status da triagem: de quem faz triagem (o analista também); a leitura recebe 403.
    http.get(url(TRIAGE_AI_STATUS_PATH), () => {
      const mode = modeOf(state);
      if (mode === 'old' || triage === undefined || triage.worlds.visibleMode() === 'off') {
        return problem(404, 'Não encontrado');
      }
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('findings:triage')) return problem(403, 'Sem permissão');
      if (!me.scopeTenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      return HttpResponse.json({
        enabled: mode !== 'off',
        limitReached: mode === 'limit',
        canImplement: triage.worlds.visibleMode() === 'on',
      } satisfies DetectionAiStatus);
    }),
    // A triagem: de quem faz triagem e vê os casos, no cliente da sessão (o nó de antes e os casos desligados: 404).
    http.post(url(TRIAGE_AI_PANEL_PATH), async ({ request }) => {
      const mode = modeOf(state);
      if (mode === 'old' || triage === undefined || triage.worlds.visibleMode() === 'off') {
        return problem(404, 'Não encontrado');
      }
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('findings:triage')) return problem(403, 'Sem permissão');
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      const body = detectionAiChatBodySchema.safeParse(await request.json().catch(() => undefined));
      if (!body.success) return problem(400, 'Dados inválidos');
      if (mode === 'off') return ndjson([{ type: 'error', code: 'ai_disabled' }]);
      if (mode === 'limit') return ndjson([{ type: 'error', code: 'limit_reached' }]);
      const rows = triage.worlds
        .worldOf(tenantId)
        .cases.list({ queue: 'detection', state: 'pending', sort: 'priority' });
      return ndjson(demoTriageReply(rows, triage.openIncidents(tenantId)));
    }),
  ];
}
