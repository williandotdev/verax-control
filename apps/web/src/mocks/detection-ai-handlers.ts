import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_AI_PANEL_CHAT_PATH,
  DETECTION_AI_STATUS_PATH,
  detectionAiChatBodySchema,
  type DetectionAiEvent,
  detectionAiEventSchema,
  type DetectionAiStatus,
  LOGIN_TUNING_SCENARIO,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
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

const ndjson = (events: readonly DetectionAiEvent[]) =>
  new HttpResponse(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    status: 200,
    headers: { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store' },
  });

/**
 * `/v1/detection-ai` na demonstração, com o contrato da API (`detection-ai.controller.ts`): conversar é de quem vê a tela
 * (os administradores), sempre no cliente da sessão; "Implementar" segue o papel de quem grava. A resposta é sempre a
 * mesma, e nada sai do navegador.
 */
export function createDetectionAiHandlers(state: MockState) {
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
  ];
}
