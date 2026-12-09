import {
  type CatalogScenarioWithState,
  type CoverageSourceState,
  coverageByTactic,
  coverageRequestSchema,
  coverageScenarios,
  coverageSuggestions,
  type DetectionCoverage,
  detectionCoverageSchema,
  type DetectionScenario,
  detectionScenarioSchema,
  FINDING_SOURCES,
  type FindingSource,
  isDetectionRuleObserving,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { type DetectionStore, demoDetectionStore } from './detection-rules-handlers';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/**
 * O catálogo da Cobertura de detecção na demonstração: o mesmo do repositório (`detections/catalog/`), lido no build do
 * painel. Sem a fingerprint das regras (que é do build da API), o estado declarado vale como efetivo.
 */
const RAW_CATALOG = import.meta.glob<unknown>('../../../../detections/catalog/*.json', {
  eager: true,
  import: 'default',
});
export const DEMO_CATALOG: readonly DetectionScenario[] = Object.entries(RAW_CATALOG)
  .sort(([a], [b]) => a.localeCompare(b))
  .map(([, raw]) => detectionScenarioSchema.parse(raw));

const CATALOG: readonly CatalogScenarioWithState[] = DEMO_CATALOG.map((scenario) => ({
  scenario,
  effective: { state: scenario.state, reasons: [] },
}));

/** As regras por cliente (990600 a 990602), como em `apps/api/src/detection-rules/tenant-rules.ts`. */
const CUSTOMER_RULES = new Set(['990600', '990601', '990602']);
const isPerCustomer = (scenario: DetectionScenario) =>
  scenario.rules.length > 0 && scenario.rules.every((rule) => CUSTOMER_RULES.has(rule));

const [ALFA, BETA] = DEMO_TENANTS;

/**
 * As fontes de cada empresa da demonstração. A Alfa tem quase tudo (o Security Hub com a coleta parada, o CloudWatch
 * Logs esperando o primeiro dado), sem Inspector, Access Analyzer nem GCP; a Beta só tem o CloudTrail e o GuardDuty.
 */
export const DEMO_SOURCES: Readonly<Record<string, Partial<Record<FindingSource, CoverageSourceState>>>> = {
  [ALFA?.id ?? '']: {
    cloudtrail: 'collecting',
    guardduty: 'collecting',
    waf: 'collecting',
    vpc_flow: 'collecting',
    alb: 'collecting',
    cloudwatch_logs: 'pending',
    security_hub: 'problem',
    cloudflare_audit: 'collecting',
    cloudflare_waf: 'collecting',
    wazuh_agent: 'collecting',
  },
  [BETA?.id ?? '']: { cloudtrail: 'collecting', guardduty: 'pending' },
};

/**
 * As rotas de login que o motor do ALB viu na Alfa (fictícias): a primeira já tem regra própria na demonstração; a última
 * vem mascarada, como o motor grava (o "Implementar" troca o `{num}` por `*`).
 */
const DEMO_LOGIN_ROUTES: Readonly<Record<string, readonly string[]>> = {
  [ALFA?.id ?? '']: ['/login', '/api/v1/auth/token', '/minha-conta/entrar', '/api/v2/lojas/{num}/entrar'],
};

/** O caminho com curingas casa com a rota (o `*` vale um trecho; o `**`, vários), como na API. */
function globMatches(glob: string, route: string): boolean {
  const split = (path: string) => (path === '/' ? [] : path.slice(1).split('/'));
  const pattern = split(glob);
  const segments = split(route);
  const at = pattern.indexOf('**');
  const same = (p: string | undefined, s: string | undefined) => s !== undefined && (p === '*' || p === s);
  if (at < 0) return pattern.length === segments.length && pattern.every((p, i) => same(p, segments[i]));
  const head = pattern.slice(0, at);
  const tail = pattern.slice(at + 1);
  if (segments.length < head.length + tail.length) return false;
  const offset = segments.length - tail.length;
  return head.every((p, i) => same(p, segments[i])) && tail.every((p, i) => same(p, segments[offset + i]));
}

/** A cobertura de uma empresa da demonstração, pelo mesmo contrato e pelas mesmas funções da API. */
export function demoCoverage(
  tenantId: string,
  role: string,
  store: DetectionStore,
  requests: ReadonlyMap<string, string>,
  now: Date = new Date(),
): DetectionCoverage {
  const known = DEMO_SOURCES[tenantId] ?? {};
  const states = new Map<FindingSource, CoverageSourceState>(
    FINDING_SOURCES.map((source) => [source, known[source] ?? 'missing']),
  );
  const verax = role === 'admin_verax';
  const admin = role === 'admin_verax' || role === 'admin_cliente';
  const scenarios = coverageScenarios(CATALOG, states, verax, isPerCustomer);
  const rules = store.rules;
  const routePaths = rules.flatMap((rule) =>
    rule.enabled && rule.kind === 'route_rate' ? [rule.spec.path] : [],
  );
  const observing = rules.filter((rule) => rule.enabled && isDetectionRuleObserving(rule, now)).length;
  const disabled = rules.filter((rule) => !rule.enabled).length;
  return detectionCoverageSchema.parse({
    catalog: { available: true },
    scenarios,
    customRules: admin
      ? { total: rules.length, alerting: rules.length - observing - disabled, observing, disabled }
      : null,
    suggestions: admin
      ? coverageSuggestions({
          scenarios,
          states,
          routeCovered: (route) => routePaths.some((glob) => globMatches(glob, route)),
          iocRules: rules.filter((rule) => rule.kind === 'ioc_match').length,
          iocLists: store.lists
            .filter((list) => list.purpose === 'ioc')
            .map((list) => ({
              id: list.id,
              name: list.name,
              active: list.values.filter((value) => value.active).length,
            })),
          loginRoutes: DEMO_LOGIN_ROUTES[tenantId] ?? [],
          requests,
          verax,
        })
      : null,
    mitre: coverageByTactic(
      scenarios,
      rules.filter((rule) => rule.enabled).map((rule) => rule.mitre),
    ),
  });
}

/**
 * `/v1/detection-coverage` na demonstração, com o contrato da API (`detection-coverage.controller.ts`): ler é de todos os
 * papéis (as sugestões e o resumo das regras, só de quem administra); o "Pedir à Verax" (do painel de antes de 08/12/2026,
 * que a API segue aceitando), só do administrador do cliente, de uma sugestão que ele vê agora. Os pedidos ficam em
 * memória até recarregar a página.
 */
export function createDetectionCoverageHandlers(
  state: MockState,
  stores: Map<string, DetectionStore>,
  requests: Map<string, Map<string, string>> = new Map(),
) {
  const storeOf = (tenantId: string): DetectionStore => {
    let store = stores.get(tenantId);
    if (store === undefined) {
      store = demoDetectionStore(tenantId);
      stores.set(tenantId, store);
    }
    return store;
  };
  const requestsOf = (tenantId: string): Map<string, string> => {
    let map = requests.get(tenantId);
    if (map === undefined) {
      map = new Map();
      requests.set(tenantId, map);
    }
    return map;
  };
  return [
    http.get(url('/v1/detection-coverage'), () => {
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('reports:read')) return problem(403, 'Sem permissão');
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      return HttpResponse.json(demoCoverage(tenantId, me.role, storeOf(tenantId), requestsOf(tenantId)));
    }),
    http.post(url('/v1/detection-coverage/requests'), async ({ request }) => {
      const me = state.me;
      if (!me) return problem(401, 'Não autenticado');
      if (!me.permissions.includes('cloud_accounts:write')) return problem(403, 'Sem permissão');
      if (request.headers.get('X-CSRF-Token') === null) return problem(403, 'CSRF', 'CSRF_INVALID');
      // Quem pede é o cliente: a Verax cria a regra.
      if (me.role !== 'admin_cliente') return problem(403, 'Sem permissão');
      const tenantId = me.scopeTenantId;
      if (!tenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      const input = coverageRequestSchema.safeParse(await request.json().catch(() => undefined));
      if (!input.success) return problem(400, 'Dados inválidos');
      // O caso de uso novo (a proposta da IA): fica com a Verax, sem sugestão a conferir.
      if ('newCase' in input.data) {
        return HttpResponse.json({ newCase: input.data.newCase, requestedAt: new Date().toISOString() });
      }
      const { key } = input.data;
      const current = demoCoverage(tenantId, me.role, storeOf(tenantId), requestsOf(tenantId));
      if (!(current.suggestions ?? []).some((item) => item.key === key)) {
        return problem(404, 'Sugestão não encontrada');
      }
      const requestedAt = new Date().toISOString();
      requestsOf(tenantId).set(key, requestedAt);
      return HttpResponse.json({ key, requestedAt });
    }),
  ];
}
