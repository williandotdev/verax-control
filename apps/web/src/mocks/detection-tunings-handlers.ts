import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DEFAULT_LOGIN_TUNING,
  type DetectionTuning,
  type DetectionTuningList,
  detectionTuningScenarioSchema,
  type DetectionTuningStored,
  type DetectionTuningWafSignal,
  detectionTuningWriteSchema,
  isCoverageSourceOn,
  LOGIN_TUNING_SCENARIO,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_SOURCES } from './detection-coverage-handlers';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/**
 * `/v1/detection-tunings` na demonstração, com o contrato da API (`detection-tunings.controller.ts`): ler é dos
 * administradores; implementar, mudar e desligar, do administrador do cliente e da equipe da Verax (com CSRF), sempre no
 * cliente da sessão. Nenhuma empresa começa ajustada (a Alfa, com os logs do balanceador chegando, vê a sugestão); o que
 * se grava fica em memória até recarregar a página. O sinal do WAF da 990406 (`/:scenarioId/waf-signal`): o cabeçalho do
 * visitante gravado e o log do WAF lido onde a demonstração tem o WAF coletando.
 */
export function createDetectionTuningHandlers(
  state: MockState,
  stores: Map<string, DetectionTuningStored> = new Map(),
  headers: Map<string, string | null> = new Map(),
) {
  const itemOf = (tenantId: string): DetectionTuning => {
    const tuning = stores.get(tenantId) ?? null;
    return {
      scenarioId: LOGIN_TUNING_SCENARIO,
      effective: tuning?.enabled === true ? tuning.values : DEFAULT_LOGIN_TUNING,
      defaults: DEFAULT_LOGIN_TUNING,
      tuning,
      sourceOn: isCoverageSourceOn(DEMO_SOURCES[tenantId]?.alb ?? 'missing'),
    };
  };
  return [
    http.get(url('/v1/detection-tunings/:scenarioId/waf-signal'), ({ params }) => {
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('cloud_accounts:read') || !canReadDetectionRules(me.role)) {
        return problem(403, 'Sem permissão');
      }
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      if (!detectionTuningScenarioSchema.safeParse(params['scenarioId']).success) {
        return problem(400, 'Dados inválidos');
      }
      const visitorHeader = headers.get(tenantId) ?? null;
      return HttpResponse.json({
        scenarioId: LOGIN_TUNING_SCENARIO,
        visitorHeader,
        effectiveVisitorHeader: stores.get(tenantId)?.enabled === true ? visitorHeader : null,
        wafOn: DEMO_SOURCES[tenantId]?.waf === 'collecting',
      } satisfies DetectionTuningWafSignal);
    }),
    http.get(url('/v1/detection-tunings'), () => {
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('cloud_accounts:read') || !canReadDetectionRules(me.role)) {
        return problem(403, 'Sem permissão');
      }
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      return HttpResponse.json({
        items: [itemOf(tenantId)],
        canWrite: canWriteDetectionRules(me.role),
      } satisfies DetectionTuningList);
    }),
    http.put(url('/v1/detection-tunings/:scenarioId'), async ({ request, params }) => {
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('cloud_accounts:write')) return problem(403, 'Sem permissão');
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      if (!detectionTuningScenarioSchema.safeParse(params['scenarioId']).success) {
        return problem(400, 'Dados inválidos');
      }
      const input = detectionTuningWriteSchema.safeParse(await request.json().catch(() => undefined));
      if (!input.success) return problem(400, 'Dados inválidos');
      if (!canWriteDetectionRules(me.role)) return problem(403, 'Sem permissão');
      const now = new Date().toISOString();
      const current = stores.get(tenantId);
      const stored: DetectionTuningStored = {
        values: input.data.values,
        enabled: input.data.enabled,
        createdAt: current?.createdAt ?? now,
        createdBy: current?.createdBy ?? me.userId,
        updatedAt: now,
        updatedBy: me.userId,
      };
      stores.set(tenantId, stored);
      // Ausente (o painel de antes), fica o gravado; null apaga.
      if (input.data.visitorHeader !== undefined) headers.set(tenantId, input.data.visitorHeader);
      return HttpResponse.json(stored);
    }),
  ];
}
