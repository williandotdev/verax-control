import { z } from 'zod';
import { WAF_LOG_BUCKET_PREFIX } from './cloud-accounts.js';
import { usageMonthSchema } from './plan-usage.js';

/**
 * O log do WAF lido de passagem (`docs/ARQUITETURA.md`, "Log do WAF de passagem"): o grupo `aws-waf-logs-*` do CloudWatch
 * Logs que o cliente autoriza não vai para o Wazuh. O worker roda, na conta do cliente, consultas agregadas do CloudWatch
 * Logs Insights sobre o intervalo novo e só traz contagens (por impressão JA4, rota mascarada, família de User-Agent,
 * ação e regra gerenciada) e poucas amostras mascaradas. Nenhuma linha de log sai da conta do cliente, e nada do log
 * bruto é guardado no nó.
 *
 * O custo das consultas (o volume varrido) é cobrado pela AWS na conta do cliente: o nó mede e mostra quanto varreu, à
 * parte do volume do plano ("analisado"), que não conta na franquia nem no volume do mês.
 */

/** A AWS só entrega o log do WAF em grupo com este prefixo (o mesmo do bucket). */
export const AWS_WAF_LOG_GROUP_PREFIX = WAF_LOG_BUCKET_PREFIX;

/**
 * A fonte é o log de um WAF no CloudWatch Logs: lida pelo worker (consultas agregadas), nunca pelo Wazuh. O nome basta: a
 * AWS recusa o logging do WAF em grupo sem o prefixo.
 */
export function isAwsWafLogGroup(source: { kind: string; resourceId: string }): boolean {
  return source.kind === 'cloudwatch_log_group' && source.resourceId.startsWith(AWS_WAF_LOG_GROUP_PREFIX);
}

/**
 * As regras das consultas agregadas do log do WAF (faixa 990700 a 990709; a tabela com os títulos fica na API,
 * `waf-insights/rules.ts`):
 * - 990700: cliente de script ou ferramenta com requisições liberadas em rota que não é pública;
 * - 990701: sondagem de caminhos sensíveis ou de administração que o WAF deixou passar;
 * - 990702: a mesma impressão JA4 espalhada em muitos endereços (um por requisição) ou com muitos User-Agents;
 * - 990703: impressão JA4 nova para o cliente numa rota de autenticação ou sensível;
 * - 990704: muitos identificadores diferentes numa mesma rota com parâmetro (enumeração);
 * - 990705: regra gerenciada da AWS que casou em contagem (COUNT) e deixou a requisição passar.
 */
export const WAF_INSIGHTS_RULE_IDS = ['990700', '990701', '990702', '990703', '990704', '990705'] as const;
export type WafInsightsRuleId = (typeof WAF_INSIGHTS_RULE_IDS)[number];

/** A impressão JA4 de uma lista de IOCs do cliente no log do WAF (regra por cliente, `ioc_match`). */
export const WAF_IOC_JA4_RULE = '990603';

const OWN_EVIDENCE_WAF_RULES: ReadonlySet<string> = new Set([...WAF_INSIGHTS_RULE_IDS, WAF_IOC_JA4_RULE]);

/**
 * O achado tem evidência própria (`GET /v1/findings/:id/evidence`) no lugar do evento bruto, que não existe: os ataques
 * web do ALB e as consultas agregadas do log do WAF. Os do WAF lidos pelo Wazuh (o bucket) têm o evento bruto.
 */
export function findingHasOwnEvidence(finding: { source: string; ruleId: string }): boolean {
  return finding.source === 'alb' || (finding.source === 'waf' && OWN_EVIDENCE_WAF_RULES.has(finding.ruleId));
}

/** O preço do CloudWatch Logs Insights por GB varrido (US$, a tabela pública da AWS), para a estimativa no painel. */
export const WAF_INSIGHTS_USD_PER_GB_SCANNED = 0.005;

// --- A evidência (versão 2 do `FindingEvidence`) ---

const instant = z.iso.datetime();
const count = z.int().min(0).max(Number.MAX_SAFE_INTEGER);
/** Um código do dicionário do nó: aberto no painel (o código novo só não tem texto). */
const code = z.string().regex(/^[a-z0-9_]{1,32}$/);
const asciiText = (max: number) =>
  z
    .string()
    .max(max)
    .regex(/^[\x20-\x7e]*$/);
const address = z.string().regex(/^[0-9a-f.:/]{1,49}$/);
const maskedPath = z.string().regex(/^\/[a-z0-9._~{}*/-]{0,255}$/);
/** A impressão JA4 do TLS (`t13d1516h2_8daaf6152771_02713d6af862`). */
export const JA4_PATTERN = /^[tqd]\d{2}[di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/;
/** A regra gerenciada que casou: o grupo e a regra do rótulo `awswaf:managed:aws:<grupo>:<regra>`. */
export const WAF_MANAGED_RULE_PATTERN = /^[a-z0-9-]{1,40}:[A-Za-z0-9_:-]{1,80}$/;
/** O nome de um grupo do log do WAF. */
const logGroup = z
  .string()
  .max(512)
  .regex(/^aws-waf-logs-[A-Za-z0-9_./#-]{1,499}$/);

/**
 * A evidência de um achado das consultas agregadas do log do WAF. Contagens da janela, a rota mascarada, a impressão JA4,
 * a regra gerenciada e poucas amostras (o último endereço e o último User-Agent de cada grupo, mascarado). Nunca a linha
 * do log, a query, os cabeçalhos nem o corpo. As amostras e os ponteiros (o grupo e o minuto, na conta do cliente) saem
 * em 30 dias, como as do ALB; as contagens ficam com o achado.
 */
export const findingWafEvidenceSchema = z.strictObject({
  version: z.literal(2),
  ruleId: z.string().regex(/^\d{6}$/),
  windowFrom: instant,
  windowTo: instant,
  firstSeenAt: instant,
  lastSeenAt: instant,
  /** O grupo do log do WAF, na conta do cliente: onde estão as linhas originais. */
  logGroup,
  ja4: z.string().regex(JA4_PATTERN).nullable(),
  /** O endereço único da detecção; null quando ela é de muitos. */
  client: address.nullable(),
  route: maskedPath.nullable(),
  routeKind: code.nullable(),
  managedRule: z.string().regex(WAF_MANAGED_RULE_PATTERN).nullable(),
  counters: z.strictObject({
    requests: count,
    allowed: count,
    clients: count,
    userAgents: count,
    countries: count,
    identifiers: count,
    routes: count,
  }),
  probeFamilies: z.array(code).max(32),
  routes: z
    .array(z.strictObject({ path: maskedPath, action: code, requests: count, clients: count }))
    .max(10),
  userAgents: z.strictObject({
    families: z.array(code).max(64),
    sample: asciiText(120).nullable(),
  }),
  /** O que a linha de base do cliente diz: a impressão já vista nas horas dos últimos dias. */
  baseline: z.strictObject({ ja4SeenHours: count.nullable(), learning: z.boolean() }),
  samples: z
    .array(
      z.strictObject({
        at: instant,
        client: address.nullable(),
        path: maskedPath,
        action: code,
      }),
    )
    .max(10),
  pointers: z.array(z.strictObject({ logGroup, minute: instant })).max(5),
  /** Bytes que a consulta da janela varreu na conta do cliente (o custo dela é da AWS). */
  scannedBytes: count,
  /** As contagens são um piso: a consulta chegou ao teto de linhas. */
  truncated: z.boolean(),
  notes: z.array(code).max(32),
});
export type FindingWafEvidence = z.infer<typeof findingWafEvidenceSchema>;

// --- O volume analisado (`GET /v1/plan/analyzed`) ---

/**
 * O que as consultas do log do WAF varreram na conta do cliente: à parte do plano (não conta na franquia nem no volume do
 * mês), para o cliente ver o custo que elas têm na AWS dele. Rota à parte do `GET /v1/plan` (o contrato dele é estrito):
 * o painel novo num nó de antes recebe 404 e não mostra o quadro.
 */
const analyzedTotals = {
  /** Bytes varridos (`bytesScanned` das consultas). */
  bytesScanned: count,
  /** Eventos do log analisados (`recordsScanned`). */
  records: count,
  queries: count,
};

export const analyzedUsageSchema = z.strictObject({
  /** O mês, no calendário de Brasília (o do medidor). */
  month: usageMonthSchema,
  totals: z.strictObject(analyzedTotals),
  /** Os dias do mês com consulta, do mais antigo ao mais novo. */
  days: z.array(z.strictObject({ day: z.iso.date(), ...analyzedTotals })).max(31),
  /** Cada grupo do WAF analisado no mês. */
  sources: z
    .array(
      z.strictObject({
        sourceId: z.uuid(),
        accountId: z.string().regex(/^\d{12}$/),
        region: z.string().max(32),
        logGroup,
        ...analyzedTotals,
      }),
    )
    .max(200),
  /** O preço por GB varrido usado na estimativa do custo (US$). */
  usdPerGbScanned: z.number().min(0),
});
export type AnalyzedUsage = z.infer<typeof analyzedUsageSchema>;
