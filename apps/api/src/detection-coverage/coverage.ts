import {
  type AwsSourceKind,
  type AwsSourceState,
  type CatalogScenarioWithState,
  type CoverageSourceState,
  type DetectionScenario,
  FINDING_SOURCES,
  type FindingSource,
} from '@verax/shared';
import { TENANT_RULES } from '../detection-rules/tenant-rules.js';
import { compileRouteGlob, matchesRouteGlob } from '../weblogs/routes.js';

/**
 * A cobertura de detecção para um cliente (UC-3), a parte que depende do nó: o estado de cada fonte pelo que o banco sabe
 * dela, o detector das regras do cliente e a rota coberta por uma regra de limite. A situação dos cenários e as sugestões
 * são do contrato (`coverageScenarios` e `coverageSuggestions`, em `@verax/shared`), as mesmas na demonstração.
 */

/** O cenário do catálogo embutido, com o estado efetivo já calculado. */
export type CatalogScenario = CatalogScenarioWithState;

/** A fonte do achado de cada tipo de fonte da AWS (o `config` não gera achado). */
const AWS_KIND_SOURCE: Readonly<Partial<Record<AwsSourceKind, FindingSource>>> = {
  cloudtrail: 'cloudtrail',
  vpc_flow_logs: 'vpc_flow',
  waf: 'waf',
  guardduty_export: 'guardduty',
  guardduty: 'guardduty',
  security_hub: 'security_hub',
  inspector: 'inspector',
  access_analyzer: 'access_analyzer',
  cloudwatch_log_group: 'cloudwatch_logs',
  elb_logs: 'alb',
};

/** O estado da fonte da AWS para a cobertura: antes de autorizar, ou revogada, ela não está ligada. */
const AWS_STATE: Readonly<Record<AwsSourceState, CoverageSourceState>> = {
  available: 'missing',
  needs_permission: 'missing',
  unavailable: 'missing',
  revoked: 'missing',
  authorized: 'pending',
  configuring: 'pending',
  waiting_events: 'pending',
  collecting: 'collecting',
  stalled: 'problem',
  permission_error: 'problem',
  ingestion_error: 'problem',
  source_missing: 'problem',
};

const CONNECTION_STATE: Readonly<Record<string, CoverageSourceState>> = {
  connected: 'collecting',
  waiting: 'pending',
  error: 'problem',
};

const AGENT_STATE: Readonly<Record<string, CoverageSourceState>> = {
  active: 'collecting',
  pending: 'pending',
  never_connected: 'pending',
  disconnected: 'problem',
};

const RANK: Readonly<Record<CoverageSourceState, number>> = {
  collecting: 3,
  pending: 2,
  problem: 1,
  missing: 0,
};

export interface SourceFacts {
  /** As fontes das contas AWS ativas. */
  awsSources: readonly { kind: string; state: string }[];
  /** As contas ativas da GCP e do Cloudflare. */
  accounts: readonly { provider: string; connection: string }[];
  agents: readonly { status: string }[];
}

/** O estado de cada fonte do achado no cliente: a melhor entre as contas (basta uma coletando). */
export function sourceStates(facts: SourceFacts): Map<FindingSource, CoverageSourceState> {
  const states = new Map<FindingSource, CoverageSourceState>(
    FINDING_SOURCES.map((source) => [source, 'missing']),
  );
  const offer = (source: FindingSource, state: CoverageSourceState | undefined) => {
    if (state === undefined) return;
    if (RANK[state] > RANK[states.get(source) ?? 'missing']) states.set(source, state);
  };
  for (const row of facts.awsSources) {
    const source = AWS_KIND_SOURCE[row.kind as AwsSourceKind];
    if (source !== undefined) offer(source, AWS_STATE[row.state as AwsSourceState]);
  }
  for (const account of facts.accounts) {
    const state = CONNECTION_STATE[account.connection];
    if (account.provider === 'gcp') offer('gcp_audit', state);
    if (account.provider === 'cloudflare') {
      offer('cloudflare_audit', state);
      offer('cloudflare_waf', state);
    }
  }
  for (const agent of facts.agents) offer('wazuh_agent', AGENT_STATE[agent.status]);
  return states;
}

/** O detector das regras exclusivas do cliente (990600 a 990602): só dispara com uma regra cadastrada. */
export const isPerCustomerScenario = (scenario: Pick<DetectionScenario, 'rules'>): boolean =>
  scenario.rules.length > 0 && scenario.rules.every((rule) => rule in TENANT_RULES);

/** A rota já tem uma regra de limite ligada: o caminho com curingas dela casa com a rota (como no motor do ALB). */
export function routeCoveredBy(rulePaths: readonly string[]): (route: string) => boolean {
  const globs = rulePaths.map(compileRouteGlob);
  return (route) => {
    const segments = route === '/' ? [] : route.slice(1).split('/');
    return globs.some((glob) => matchesRouteGlob(glob, segments));
  };
}
