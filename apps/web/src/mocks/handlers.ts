import { type CaseMode, type Me, CREDENTIAL_CHANGE_REQUIRED_CODE, towerQuerySchema } from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { createAccessReviewHandlers } from './access-reviews-handlers';
import { createAdminHandlers, demoAdminStore } from './admin';
import { createAgentsHandlers } from './agents-handlers';
import { createAuditHandlers } from './audit-handlers';
import { createAuthHandlers } from './auth-handlers';
import { createExceptionOpenAlertHandlers } from './exception-open-alerts';
import { createExportHandlers } from './export-handlers';
import { type CloudflareOauthScenario, createCloudflareOauthHandlers } from './cloudflare-oauth';
import { keyOf } from './case-store';
import { addCaseFindings, createCaseHandlers, createCaseWorlds } from './cases-handlers';
import { createDetectionAiHandlers, type MockDetectionAi } from './detection-ai-handlers';
import { createDetectionCoverageHandlers } from './detection-coverage-handlers';
import { createDetectionRulesHandlers, type DetectionStore } from './detection-rules-handlers';
import { createDetectionTuningHandlers } from './detection-tunings-handlers';
import { demoTower } from './fixtures';
import { demoFindings } from './findings-fixtures';
import { createFindingHandlers } from './findings-handlers';
import { createIncidentHandlers, incidentSummaries, initialIncidents } from './incidents-handlers';
import { createReportHandlers, demoMitre } from './reports-handlers';
import { createInventoryHandlers } from './inventory';
import { createPlanHandlers } from './plan-handlers';
import { createPostureHandlers } from './posture';
import { createRemediationHandlers, demoRemediation } from './remediation-handlers';
import { createRiskHandlers } from './risks-handlers';
import type { TriageScenario } from './triage-engine';
import { createUnownedHandlers, demoUnownedAlerts } from './unowned-handlers';
import { createWafBlocksHandlers } from './waf-blocks-handlers';
import { createWebTrafficHandlers, type MockTrafficMode } from './web-traffic';
import { createAlbAddressHandlers } from './alb-addresses';

/** Estado em memória do modo mock: quem está logado e qual cliente está selecionado. */
export interface MockState {
  me: Me | null;
  /** Login com MFA: devolve só o desafio do código (padrão). */
  mfa?: boolean;
  pendingCode?: boolean;
  /** Chave do site do Turnstile que a configuração pública devolve. Sem informar, vem do `localStorage` (ou nada). */
  turnstileSiteKey?: string | null;
  /**
   * O endereço do console (o "Admin master") que a configuração pública devolve. Sem informar, vem do `localStorage` (ou
   * nada: a demonstração não tem console).
   */
  adminMasterUrl?: string | null;
  /** Onde o nó roda, como a configuração pública devolve (`vm`: a VM própria do cliente). Sem informar, `gcp`. */
  nodePlatform?: 'gcp' | 'vm';
  /**
   * Histórico do plano do nó, como o ajuste `PLAN_HISTORY_DAYS` (`null` é sem limite). Sem informar, o do plano da
   * demonstração (Profissional, 365 dias).
   */
  historyDays?: number | null;
  /**
   * A demonstração da Plataforma, com o contador da franquia (CE-10). Sem informar, vem do
   * `localStorage['verax.mock.plan']` (`plataforma`).
   */
  platform?: boolean;
  /** Os casos no nó. Sem informar, `localStorage['verax.mock.cases']` ou ligados. Vale o da montagem dos handlers. */
  cases?: CaseMode;
  /** O que dá errado na triagem em massa (`triage-engine.ts`). Sem informar, `localStorage['verax.mock.triage']` ou nada. */
  triage?: TriageScenario;
  /** Quantos alertas de vulnerabilidade existem. Sem informar, `localStorage['verax.mock.cases.volume']` ou o padrão. */
  caseVolume?: number;
  /**
   * Os ataques web pelos logs do ALB neste nó. Sem informar, ligados, a não ser com
   * `localStorage['verax.mock.web-logs'] = 'off'`.
   */
  webLogs?: boolean;
  /**
   * O mapa de origens da Alfa. Sem informar, vem do `localStorage['verax.mock.traffic']` (ou em dia, com os dados que andam
   * com o relógio).
   */
  traffic?: MockTrafficMode;
  /**
   * O "Conectar com Cloudflare" no nó (`cloudflare-oauth.ts`): o que o Cloudflare de mentira autoriza, ou `null` (o nó sem
   * OAuth). Sem informar, `localStorage['verax.mock.cloudflare-oauth']` ou desligado.
   */
  cloudflareOauth?: CloudflareOauthScenario | null;
  /** A tentativa vence no retorno (`return`) ou na escolha (`choosing`). Sem informar, vem do `localStorage`. */
  cloudflareOauthExpire?: string | null;
  /** A IA nos casos de uso (`detection-ai-handlers.ts`). Sem informar, `localStorage['verax.mock.detection-ai']` ou ligada. */
  detectionAi?: MockDetectionAi;
}

const url = (path: string): string => `${API_URL}${path}`;

/**
 * O que a sessão aberta com a senha temporária alcança, como na API: a identidade, o token CSRF, sair e trocar a senha.
 * Entrar e redefinir a senha pelo link não usam a sessão.
 */
const ALLOWED_WITH_TEMPORARY_PASSWORD = new Set([
  'GET /v1/me',
  'GET /v1/csrf-token',
  'POST /v1/auth/sign-out',
  'GET /v1/auth/get-session',
  'POST /v1/auth/change-password',
  'POST /v1/auth/sign-in/email',
  'POST /v1/auth/request-password-reset',
  'POST /v1/auth/reset-password',
  'GET /v1/auth/client-config',
]);

/**
 * Handlers do Mock Service Worker com o mesmo contrato da API. No navegador, o estado sai de `browserMockState()`
 * (`demo-session.ts`): a demonstração começa fora da sessão, e quem entra recebe o papel de
 * `localStorage['verax.mock.role']` (padrão: admin_verax). Os testes unitários passam o próprio estado.
 */
export function createHandlers(state: MockState) {
  // Alertas, incidentes e Torre compartilham o mesmo estado: a validação aparece em todas as telas.
  const findings = demoFindings();
  addCaseFindings(state, findings);
  const admin = demoAdminStore();
  const incidents = initialIncidents();
  // O plano de correções é um só: a tela Correções e a exportação do incidente veem as mesmas ações.
  const remediations = demoRemediation();
  const worlds = createCaseWorlds(state, findings, incidents, admin);
  const unowned = demoUnownedAlerts();
  // A Torre conta a fila sem dono dos últimos 7 dias, como a API.
  const recentUnowned = () =>
    unowned.filter((alert) => Date.parse(alert.createdAt) >= Date.now() - 7 * 24 * 3_600_000).length;
  const towerCounts = (tenantId: string) => {
    const open = incidentSummaries(tenantId, findings, incidents).filter(
      (incident) => incident.status !== 'resolved',
    );
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const incident of open) bySeverity[incident.severity] += 1;
    return {
      openIncidents: bySeverity,
      openIncidentIds: new Set(open.map((incident) => incident.id)),
      unassignedIncidents: open.filter((incident) => incident.assignee === null).length,
      // A vulnerabilidade fica fora da contagem e do semáforo, como na API (#231).
      untriagedFindings: (findings.get(tenantId) ?? []).filter(
        (finding) =>
          (finding.severity === 'critical' || finding.severity === 'high') &&
          finding.status === 'new' &&
          keyOf(finding).queue !== 'vulnerability',
      ).length,
    };
  };
  // As regras e as listas de cada empresa: as mesmas na tela delas e na cobertura (as sugestões mudam com elas).
  const detectionStores = new Map<string, DetectionStore>();
  return [
    // Antes de todos: sessão com senha temporária só passa para as rotas da troca (as demais seguem adiante).
    http.all(url('/v1/*'), ({ request }) => {
      if (!state.me?.mustChangePassword) return undefined;
      const path = request.url.slice(API_URL.length).split('?')[0] ?? '';
      if (ALLOWED_WITH_TEMPORARY_PASSWORD.has(`${request.method} ${path}`)) return undefined;
      return HttpResponse.json(
        {
          statusCode: 403,
          code: CREDENTIAL_CHANGE_REQUIRED_CODE,
          message: 'Troque a senha temporária para continuar',
        },
        { status: 403 },
      );
    }),
    ...createAuthHandlers(state),
    ...createExceptionOpenAlertHandlers(state, findings),
    ...createAdminHandlers(state, admin, findings),
    ...createCloudflareOauthHandlers(state, admin),
    ...createFindingHandlers(state, findings),
    ...createCaseHandlers(state, findings, incidents, worlds),
    ...createIncidentHandlers(state, findings, incidents, remediations),
    ...createExportHandlers(state, findings, incidents),
    ...createPostureHandlers(state),
    ...createRemediationHandlers(state, remediations),
    ...createRiskHandlers(state),
    ...createInventoryHandlers(state),
    ...createReportHandlers(state, findings, incidents, admin, worlds),
    ...createAuditHandlers(state),
    ...createUnownedHandlers(state, admin, unowned),
    ...createAgentsHandlers(state),
    ...createPlanHandlers(state, admin),
    ...createWebTrafficHandlers(state, findings),
    ...createAlbAddressHandlers(state, findings),
    ...createDetectionRulesHandlers(state, detectionStores),
    ...createDetectionCoverageHandlers(state, detectionStores),
    ...createDetectionTuningHandlers(state),
    ...createDetectionAiHandlers(state, {
      worlds,
      openIncidents: (tenantId) =>
        incidentSummaries(tenantId, findings, incidents).filter((incident) => incident.status !== 'resolved'),
    }),
    ...createWafBlocksHandlers(state, findings),
    ...createAccessReviewHandlers(state),
    http.get(url('/v1/me'), () =>
      state.me
        ? HttpResponse.json(state.me)
        : HttpResponse.json({ statusCode: 401, message: 'Não autenticado' }, { status: 401 }),
    ),
    http.get(url('/v1/csrf-token'), () => HttpResponse.json({ token: 'token-csrf-ficticio' })),
    http.get(url('/v1/tower'), ({ request }) => {
      if (!state.me)
        return HttpResponse.json({ statusCode: 401, message: 'Não autenticado' }, { status: 401 });
      if (!state.me.scopeTenantId) {
        return HttpResponse.json(
          { statusCode: 400, code: 'TENANT_REQUIRED', message: 'Escolha um cliente' },
          { status: 400 },
        );
      }
      const query = towerQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!query.success) return HttpResponse.json({ statusCode: 400, message: 'Inválido' }, { status: 400 });
      const tenantId = state.me.scopeTenantId;
      const now = new Date();
      const cases = worlds.requested(tenantId, query.data);
      const counts = towerCounts(tenantId);
      return HttpResponse.json(
        demoTower(tenantId, {
          includeUnowned: state.me.role === 'admin_verax',
          unownedAlerts: recentUnowned(),
          ...counts,
          mitre: demoMitre(tenantId, findings, incidents, now, cases),
          // O pulso e o radar das últimas 24 horas acompanham os achados do mock (e a triagem feita nas outras telas).
          findings: findings.get(tenantId) ?? [],
          now,
          ...(cases && {
            cases: {
              pending: cases.pendingByQueue(),
              radar: cases.radar(
                incidentSummaries(tenantId, findings, incidents).map(({ id, status, severity }) => ({
                  id,
                  open: status !== 'resolved',
                  severity,
                })),
                now,
              ),
              // Na medição, as decisões continuam contando alertas.
              validation: worlds.mode === 'on' ? cases.validation() : null,
            },
          }),
        }),
      );
    }),
    http.post(url('/v1/session/tenant'), async ({ request }) => {
      if (!state.me || state.me.role !== 'admin_verax')
        return HttpResponse.json({ statusCode: 403, message: 'Sem permissão' }, { status: 403 });
      if (request.headers.get('X-CSRF-Token') === null) {
        return HttpResponse.json({ statusCode: 403, code: 'CSRF_INVALID', message: 'CSRF' }, { status: 403 });
      }
      const body = (await request.json()) as { tenantId?: string };
      const tenant = admin.tenants.find(
        (candidate) => candidate.id === body.tenantId && candidate.status === 'active',
      );
      if (!tenant)
        return HttpResponse.json(
          { statusCode: 404, message: 'Cliente não encontrado ou inativo' },
          { status: 404 },
        );
      state.me = { ...state.me, activeTenantId: tenant.id, scopeTenantId: tenant.id };
      return HttpResponse.json({ activeTenantId: tenant.id });
    }),
    http.delete(url('/v1/session/tenant'), () => {
      if (state.me) state.me = { ...state.me, activeTenantId: null, scopeTenantId: null };
      return new HttpResponse(null, { status: 204 });
    }),
    http.post(url('/v1/auth/sign-out'), () => {
      state.me = null;
      return HttpResponse.json({ success: true });
    }),
    // Por último, o pedido à API que nenhum handler respondeu (uma tela nova sem mock). Ele segue adiante como sempre (na
    // demonstração não há API, e a tela mostra o erro); o aviso no console é o que `e2e/mock-coverage.mock.spec.ts` junta.
    // O MSW não avisa sozinho: o primeiro handler (`/v1/*`, a senha temporária) casa com todos os pedidos.
    http.all(url('/v1/*'), ({ request }) => {
      console.warn(`${MOCK_UNHANDLED_PREFIX} ${request.method} ${new URL(request.url).pathname}`);
      return undefined;
    }),
  ];
}

/** O começo do aviso de pedido à API sem handler no mock (o teste de navegador procura por ele). */
export const MOCK_UNHANDLED_PREFIX = '[verax-mock] sem handler:';
