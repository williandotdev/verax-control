import { ForbiddenException, HttpStatus, Injectable } from '@nestjs/common';
import {
  canReadDetectionRules,
  COVERAGE_NEW_CASE_DAILY_LIMIT,
  COVERAGE_REQUEST_DAYS,
  type CoverageNewCase,
  type CoverageNewCaseResult,
  type CoverageRequestResult,
  coverageByTactic,
  coverageScenarios,
  coverageSuggestions,
  type DetectionCoverage,
  detectionCoverageSchema,
  isDetectionRuleObserving,
  WEB_ROUTE_KINDS,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { DetectionCatalog } from './catalog.js';
import { isPerCustomerScenario, routeCoveredBy, sourceStates } from './coverage.js';

const DAY_MS = 24 * 60 * 60 * 1000;
/** A ação do "Pedir à Verax" na trilha do cliente: é dela que sai o "pedido em". */
export const COVERAGE_REQUEST_ACTION = 'detection_coverage.request';
/** As regras do motor do ALB cuja evidência traz a rota de login (a força bruta e o acesso depois das falhas). */
const LOGIN_ROUTE_RULES = ['990405', '990406', '990407'];
/** Quanto tempo uma rota vista pelo motor vale como sugestão, e quantas evidências são lidas. */
const ROUTE_LOOKBACK_DAYS = 30;
const ROUTE_EVIDENCE_LIMIT = 200;
/** Os tipos de rota declarada que são de autenticação (o `ignore` diz que a rota não é de login). */
const AUTH_ROUTE_KINDS = WEB_ROUTE_KINDS.filter((kind) => kind !== 'ignore');

/**
 * A cobertura de detecção do cliente da sessão (UC-3): os cenários do catálogo embutido com o estado efetivo e a
 * situação para este cliente, a cobertura por tática e, para quem administra, o resumo das regras exclusivas e as
 * sugestões. Só leitura do banco do nó; o "Pedir à Verax" só grava na trilha do cliente.
 */
@Injectable()
export class DetectionCoverageService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    private readonly catalog: DetectionCatalog,
  ) {}

  async coverage(auth: RequestAuth, now = new Date()): Promise<DetectionCoverage> {
    const db = this.prisma.scoped();
    const verax = auth.role === 'admin_verax';
    const admin = canReadDetectionRules(auth.role);
    const [catalog, awsSources, accounts, agents, rules] = await Promise.all([
      this.catalog.load(),
      db.awsSource.findMany({
        where: { cloudAccount: { status: 'active' } },
        select: { kind: true, state: true },
      }),
      db.cloudAccount.findMany({
        where: { status: 'active', provider: { in: ['gcp', 'cloudflare'] } },
        select: { provider: true, connection: true },
      }),
      db.wazuhAgent.findMany({ select: { status: true } }),
      db.detectionRule.findMany({
        select: { kind: true, spec: true, mitre: true, enabled: true, mode: true, observeUntil: true },
      }),
    ]);
    const states = sourceStates({ awsSources, accounts, agents });
    const scenarios = coverageScenarios(catalog.scenarios, states, verax, isPerCustomerScenario);
    const mitre = coverageByTactic(
      scenarios,
      rules.filter((rule) => rule.enabled).map((rule) => rule.mitre),
    );

    let customRules: DetectionCoverage['customRules'] = null;
    let suggestions: DetectionCoverage['suggestions'] = null;
    if (admin) {
      const observing = rules.filter(
        (rule) =>
          rule.enabled &&
          isDetectionRuleObserving(
            { mode: rule.mode as 'observe' | 'alert', observeUntil: rule.observeUntil },
            now,
          ),
      ).length;
      const disabled = rules.filter((rule) => !rule.enabled).length;
      customRules = {
        total: rules.length,
        alerting: rules.length - observing - disabled,
        observing,
        disabled,
      };
      suggestions = coverageSuggestions({
        scenarios,
        states,
        routeCovered: routeCoveredBy(
          rules.flatMap((rule) => {
            const path = routePathOf(rule);
            return rule.enabled && path !== null ? [path] : [];
          }),
        ),
        iocRules: rules.filter((rule) => rule.kind === 'ioc_match').length,
        iocLists: await this.iocLists(now),
        loginRoutes: await this.loginRoutes(now),
        requests: await this.requests(now),
        verax,
      });
    }
    return detectionCoverageSchema.parse({
      catalog: { available: catalog.available },
      scenarios,
      customRules,
      suggestions,
      mitre,
    });
  }

  /**
   * O "Pedir à Verax" de uma sugestão: só o administrador do cliente, e só de uma sugestão que ele vê agora (a chave não é
   * texto livre). Grava na trilha do cliente; a Verax vê o pedido na própria sugestão e na Auditoria.
   */
  async request(auth: RequestAuth, key: string, now = new Date()): Promise<CoverageRequestResult> {
    if (auth.role !== 'admin_cliente') throw new ForbiddenException();
    const tenantId = this.prisma.scopeTenantId();
    this.audit.describe({ action: COVERAGE_REQUEST_ACTION, resourceType: 'tenant', resourceId: tenantId });
    const current = await this.coverage(auth, now);
    if (!(current.suggestions ?? []).some((suggestion) => suggestion.key === key)) {
      throw new ApiError(HttpStatus.NOT_FOUND, 'Sugestão não encontrada');
    }
    const result = { key, requestedAt: now.toISOString() };
    this.audit.describe({ after: result });
    return result;
  }

  /**
   * O pedido de um caso de uso novo à Verax (a proposta da IA que precisa de lógica nova no motor, revisada pela pessoa):
   * só grava na trilha do cliente, como o "Pedir à Verax" de uma sugestão, com o título e a descrição. Do administrador do
   * cliente (a equipe da Verax já é quem implementa), com teto por dia.
   */
  async requestNewCase(
    auth: RequestAuth,
    newCase: CoverageNewCase,
    now = new Date(),
  ): Promise<CoverageNewCaseResult> {
    if (auth.role !== 'admin_cliente') throw new ForbiddenException();
    const tenantId = this.prisma.scopeTenantId();
    this.audit.describe({ action: COVERAGE_REQUEST_ACTION, resourceType: 'tenant', resourceId: tenantId });
    const rows = await this.prisma.scoped().auditLog.findMany({
      where: {
        action: COVERAGE_REQUEST_ACTION,
        outcome: 'success',
        occurredAt: { gte: new Date(now.getTime() - DAY_MS) },
      },
      select: { after: true },
      take: 500,
    });
    const recent = rows.filter(
      ({ after }) => typeof after === 'object' && after !== null && 'newCase' in after,
    ).length;
    if (recent >= COVERAGE_NEW_CASE_DAILY_LIMIT) {
      throw new ApiError(HttpStatus.TOO_MANY_REQUESTS, 'Muitos pedidos de caso novo hoje; tente amanhã');
    }
    const result = { newCase, requestedAt: now.toISOString() };
    this.audit.describe({ after: result });
    return result;
  }

  /** As listas de IOCs do cliente com quantos valores ainda valem (o vencido não acusa nada). */
  private async iocLists(now: Date): Promise<{ id: string; name: string; active: number }[]> {
    const lists = await this.prisma.scoped().detectionList.findMany({
      where: { purpose: 'ioc' },
      select: {
        id: true,
        name: true,
        _count: {
          select: { entries: { where: { OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] } } },
        },
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    return lists.map((list) => ({ id: list.id, name: list.name, active: list._count.entries }));
  }

  /** As rotas de login declaradas e as vistas pelo motor do ALB nos últimos 30 dias, das declaradas às mais recentes. */
  private async loginRoutes(now: Date): Promise<string[]> {
    const db = this.prisma.scoped();
    const [declared, evidence] = await Promise.all([
      db.webRoute.findMany({
        where: { kind: { in: AUTH_ROUTE_KINDS } },
        select: { path: true },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      }),
      db.findingEvidence.findMany({
        where: {
          lastSeenAt: { gte: new Date(now.getTime() - ROUTE_LOOKBACK_DAYS * DAY_MS) },
          finding: { ruleId: { in: LOGIN_ROUTE_RULES } },
        },
        select: { data: true },
        orderBy: { lastSeenAt: 'desc' },
        take: ROUTE_EVIDENCE_LIMIT,
      }),
    ]);
    return [
      ...declared.map((route) => route.path),
      ...evidence.flatMap(({ data }) => {
        // A evidência foi conferida pelo schema ao gravar; aqui só a rota, e só se for texto.
        const route = typeof data === 'object' && data !== null ? (data as { route?: unknown }).route : null;
        return typeof route === 'string' ? [route] : [];
      }),
    ];
  }

  /** O último "Pedir à Verax" de cada sugestão, pela trilha do cliente (90 dias). */
  private async requests(now: Date): Promise<Map<string, string>> {
    const rows = await this.prisma.scoped().auditLog.findMany({
      where: {
        action: COVERAGE_REQUEST_ACTION,
        outcome: 'success',
        occurredAt: { gte: new Date(now.getTime() - COVERAGE_REQUEST_DAYS * DAY_MS) },
      },
      select: { after: true, occurredAt: true },
      orderBy: { occurredAt: 'desc' },
      take: 500,
    });
    const requests = new Map<string, string>();
    for (const row of rows) {
      const key =
        typeof row.after === 'object' && row.after !== null ? (row.after as { key?: unknown }).key : null;
      if (typeof key === 'string' && !requests.has(key)) requests.set(key, row.occurredAt.toISOString());
    }
    return requests;
  }
}

/** O caminho de uma regra de limite (o resto da configuração não importa aqui). */
function routePathOf(rule: { kind: string; spec: unknown }): string | null {
  if (rule.kind !== 'route_rate' || typeof rule.spec !== 'object' || rule.spec === null) return null;
  const path = (rule.spec as { path?: unknown }).path;
  return typeof path === 'string' ? path : null;
}
