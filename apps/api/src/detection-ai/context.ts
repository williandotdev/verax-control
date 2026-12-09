import { Injectable } from '@nestjs/common';
import {
  DETECTION_AI_CONTEXT_LIMITS,
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_RULE_KINDS,
  DETECTION_RULE_MODES,
  DETECTION_RULE_SPEC_SCHEMAS,
  DETECTION_TUNING_SCENARIOS,
  type DetectionAiContext,
  type DetectionListKind,
  type DetectionListPurpose,
  type DetectionRuleKind,
  findingAnyEvidenceSchema,
  type IocMatchSpec,
  LOGIN_TUNING_GROUPS,
  LOGIN_TUNING_RULES,
  type LoginTuning,
  type RouteRateSpec,
} from '@verax/shared';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { DetectionCatalog } from '../detection-coverage/catalog.js';
import { DetectionCoverageService } from '../detection-coverage/detection-coverage.service.js';
import { DetectionTuningsService } from '../detection-rules/detection-tunings.service.js';
import { TENANT_RULES } from '../detection-rules/tenant-rules.js';
import type { ProposalState } from './proposals.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const LIMITS = DETECTION_AI_CONTEXT_LIMITS;
/** Quantas evidências recentes são lidas para escolher as amostras (no máximo 3 por regra). */
const EVIDENCE_READ = 60;
const SAMPLES_PER_RULE = 3;

/** Corta o texto no teto, sem deixar meio caractere (o JSON da evidência é só ASCII; o título pode ter acento). */
const cut = (value: string, max: number): string => (value.length > max ? value.slice(0, max) : value);
/** Uma linha só: as quebras viram espaço. */
const oneLine = (value: string, max: number): string => cut(value.replace(/\s+/g, ' ').trim(), max);

interface ActivityRow {
  ruleId: string;
  day: string;
  alerts: number;
  falsePositives: number;
  incidents: number;
}

/** A configuração de uma regra exclusiva em uma linha, para a IA (sem os valores das listas, só os ids). */
export function ruleSpecSummary(kind: DetectionRuleKind, spec: unknown): string {
  const parsed = DETECTION_RULE_SPEC_SCHEMAS[kind].safeParse(spec);
  if (!parsed.success) return 'configuração fora do formato';
  if (kind === 'route_rate') {
    const rate = parsed.data as RouteRateSpec;
    return cut(
      [
        `rota ${rate.path}`,
        rate.host === null ? null : `host ${rate.host}`,
        rate.methods.length > 0 ? `métodos ${rate.methods.join('/')}` : null,
        rate.statusClasses.length > 0 ? `status ${rate.statusClasses.join('/')}` : null,
        rate.userAgents.length > 0 ? `user-agents ${rate.userAgents.join(',')}` : null,
        `${rate.threshold} em ${rate.windowMinutes} min por ${rate.key === 'client' ? 'endereço' : 'user-agent'}`,
        rate.allowListIds.length > 0 ? `isenção nas listas ${rate.allowListIds.join(',')}` : null,
      ]
        .filter((part): part is string => part !== null)
        .join('; '),
      400,
    );
  }
  const ioc = parsed.data as IocMatchSpec;
  const where = [
    ioc.albTraffic ? 'tráfego do balanceador' : null,
    ioc.findings ? 'alertas das outras fontes' : null,
  ]
    .filter((part): part is string => part !== null)
    .join(' e ');
  return cut(`listas ${ioc.listIds.join(',')}; procura no ${where}`, 400);
}

/**
 * Uma amostra da evidência já mascarada (`FindingEvidence`, conferida pelo contrato): sem os ponteiros para o bucket do
 * cliente, e, se passar do teto, sem as amostras de requisição e a lista de endereços; por fim, cortada. Nada além do que
 * a evidência já traz.
 */
export function sampleOf(data: unknown): string | null {
  const parsed = findingAnyEvidenceSchema.safeParse(data);
  if (!parsed.success) return null;
  const evidence: Record<string, unknown> = { ...parsed.data };
  delete evidence['pointers'];
  let text = JSON.stringify(evidence);
  for (const key of ['samples', 'clients', 'routes', 'statuses']) {
    if (text.length <= LIMITS.sampleLength) break;
    delete evidence[key];
    text = JSON.stringify(evidence);
  }
  return cut(text, LIMITS.sampleLength);
}

/**
 * O contexto do cliente da sessão que vai à IA com a conversa (`detectionAiContextSchema`, com teto em tudo): o catálogo
 * (o título e o objetivo de cada caso de uso, a situação neste cliente e os parâmetros com os limites), as regras e as
 * listas exclusivas (sem os valores das listas), os alertas por regra e por dia dos últimos 14 dias (com os descartados
 * como falso positivo e os que viraram incidente) e poucas amostras da evidência já mascarada. Nada de log bruto. Junto,
 * o que o nó usa para conferir as propostas (`ProposalState`). Só leitura, tudo no cliente da sessão.
 */
@Injectable()
export class DetectionAiContextBuilder {
  constructor(
    private readonly prisma: PrismaService,
    private readonly catalog: DetectionCatalog,
    private readonly coverage: DetectionCoverageService,
    private readonly tunings: DetectionTuningsService,
  ) {}

  async build(auth: RequestAuth, now: Date): Promise<{ context: DetectionAiContext; state: ProposalState }> {
    const tenantId = this.prisma.scopeTenantId();
    const db = this.prisma.scoped();
    const since = new Date(now.getTime() - LIMITS.days * DAY_MS);
    const [catalog, coverage, tuningList, rules, lists, activity, evidence] = await Promise.all([
      this.catalog.load(),
      this.coverage.coverage(auth, now),
      this.tunings.list(auth),
      db.detectionRule.findMany({
        select: { id: true, name: true, kind: true, level: true, mode: true, enabled: true, spec: true },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: LIMITS.rules,
      }),
      db.detectionList.findMany({
        select: { id: true, name: true, kind: true, purpose: true, _count: { select: { entries: true } } },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: LIMITS.lists,
      }),
      // Um agregado por regra e por dia (UTC), no cliente da sessão: dezenas de linhas, nunca os alertas.
      this.prisma.db().$queryRaw<ActivityRow[]>`
        SELECT "ruleId",
               to_char(date_trunc('day', "occurredAt", 'UTC'), 'YYYY-MM-DD') AS "day",
               count(*)::int AS "alerts",
               (count(*) FILTER (WHERE "closeReason" = 'false_positive'))::int AS "falsePositives",
               (count(*) FILTER (WHERE "incidentId" IS NOT NULL))::int AS "incidents"
        FROM "Finding"
        WHERE "tenantId" = ${tenantId}::uuid AND "occurredAt" >= ${since}
        GROUP BY 1, 2`,
      db.findingEvidence.findMany({
        where: { lastSeenAt: { gte: since } },
        select: { data: true, finding: { select: { ruleId: true } } },
        orderBy: { lastSeenAt: 'desc' },
        take: EVIDENCE_READ,
      }),
    ]);

    const tunable = new Map(tuningList.items.map((item) => [item.scenarioId as string, item]));
    const scenarios = coverage.scenarios
      .filter((scenario) => !scenario.perCustomer && scenario.situation !== 'retired')
      .slice(0, LIMITS.scenarios)
      .map((scenario) => {
        const tuning = tunable.get(scenario.id);
        return {
          id: scenario.id,
          title: oneLine(scenario.title, 160),
          summary: cut(scenario.goal, 800),
          tunable: (DETECTION_TUNING_SCENARIOS as readonly string[]).includes(scenario.id),
          enabled: scenario.situation === 'active',
          params: tuning === undefined ? [] : paramsOf(tuning.effective),
        };
      });

    const titles = new Map<string, string>();
    for (const { scenario } of catalog.scenarios) {
      for (const rule of scenario.rules) if (!titles.has(rule)) titles.set(rule, scenario.title);
    }
    for (const [rule, { title }] of Object.entries(TENANT_RULES)) titles.set(rule, title);
    const byRule = new Map<string, ActivityRow[]>();
    for (const row of activity) byRule.set(row.ruleId, [...(byRule.get(row.ruleId) ?? []), row]);
    const total = (rows: readonly ActivityRow[]) => rows.reduce((sum, row) => sum + row.alerts, 0);
    const activityItems = [...byRule.entries()]
      .sort(([a, rowsA], [b, rowsB]) => total(rowsB) - total(rowsA) || a.localeCompare(b))
      .slice(0, LIMITS.activity)
      .map(([ruleId, rows]) => ({
        ruleId,
        title: oneLine(titles.get(ruleId) ?? `Regra ${ruleId}`, 200),
        days: [...rows]
          .sort((a, b) => a.day.localeCompare(b.day))
          .slice(-LIMITS.days)
          .map(({ day, alerts, falsePositives, incidents }) => ({ day, alerts, falsePositives, incidents })),
      }));

    const perRule = new Map<string, number>();
    const samples: DetectionAiContext['samples'] = [];
    for (const row of evidence) {
      if (samples.length >= LIMITS.samples) break;
      const ruleId = row.finding.ruleId;
      if ((perRule.get(ruleId) ?? 0) >= SAMPLES_PER_RULE) continue;
      const text = sampleOf(row.data);
      if (text === null) continue;
      perRule.set(ruleId, (perRule.get(ruleId) ?? 0) + 1);
      samples.push({ ruleId, evidence: text });
    }

    const ruleItems = rules.flatMap((rule) =>
      isRuleKind(rule.kind)
        ? [
            {
              id: rule.id,
              name: oneLine(rule.name, 80),
              kind: rule.kind,
              level: rule.level,
              mode: (DETECTION_RULE_MODES as readonly string[]).includes(rule.mode)
                ? (rule.mode as (typeof DETECTION_RULE_MODES)[number])
                : 'alert',
              enabled: rule.enabled,
              summary: ruleSpecSummary(rule.kind, rule.spec),
            },
          ]
        : [],
    );
    const listItems = lists.flatMap((list) =>
      isListKind(list.kind) && isListPurpose(list.purpose)
        ? [
            {
              id: list.id,
              name: oneLine(list.name, 80),
              kind: list.kind,
              purpose: list.purpose,
              entries: list._count.entries,
            },
          ]
        : [],
    );

    return {
      context: {
        generatedAt: now.toISOString(),
        scenarios,
        rules: ruleItems,
        lists: listItems,
        activity: activityItems,
        samples,
      },
      state: {
        tunings: new Map(
          tuningList.items.map((item) => [
            item.scenarioId as string,
            { base: item.tuning?.values ?? item.defaults, enabled: item.tuning?.enabled ?? true },
          ]),
        ),
        lists: new Map(listItems.map((list) => [list.id, { kind: list.kind, purpose: list.purpose }])),
      },
    };
  }
}

const isRuleKind = (value: string): value is DetectionRuleKind =>
  (DETECTION_RULE_KINDS as readonly string[]).includes(value);
const isListKind = (value: string): value is DetectionListKind =>
  (DETECTION_LIST_KINDS as readonly string[]).includes(value);
const isListPurpose = (value: string): value is DetectionListPurpose =>
  (DETECTION_LIST_PURPOSES as readonly string[]).includes(value);

/**
 * Os parâmetros do caso de uso de login com o valor de agora, o padrão e os limites (o passo vai no rótulo): lidos do
 * contrato (`LOGIN_TUNING_RULES`), então um parâmetro novo lá aparece aqui sem mudar este arquivo.
 */
export function paramsOf(effective: LoginTuning): DetectionAiContext['scenarios'][number]['params'] {
  return LOGIN_TUNING_GROUPS.flatMap((group) => {
    const rule = LOGIN_TUNING_RULES[group];
    const values = effective[group] as Record<string, number>;
    return Object.entries(
      rule.params as Record<
        string,
        { label: string; default: number; min: number; max: number; step: number }
      >,
    ).map(([param, def]) => ({
      group,
      param,
      label: oneLine(`${rule.title}: ${def.label}${def.step > 1 ? ` (múltiplo de ${def.step})` : ''}`, 160),
      value: values[param] ?? def.default,
      default: def.default,
      min: def.min,
      max: def.max,
    }));
  }).slice(0, LIMITS.paramsPerScenario);
}
