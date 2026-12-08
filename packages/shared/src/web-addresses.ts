import { z } from 'zod';
import { FINDING_SEVERITIES, FINDING_STATUSES } from './findings.js';
import {
  IP_NETWORK_TYPES,
  IP_REPUTATION_LISTS,
  ipReputationSchema,
  type IpNetworkType,
  type IpReputationList,
} from './ip-reputation.js';
import { WEB_TRAFFIC_WINDOWS, type WebTrafficWindow } from './web-traffic.js';

/**
 * Os relatórios padrão do balanceador (ALB), por endereço (pedido do responsável de 07/12/2026: "relatórios padrões do Load
 * Balance como principais IPs que fazem requisições; analisar um a um a fim de identificar possíveis requisições fora do
 * padrão"). `GET /v1/web-logs/addresses` (os principais endereços, já analisados), `GET /v1/web-logs/addresses/detail` (um
 * endereço) e `GET /v1/web-logs/report` (rotas, status no tempo, user agents e erros 5xx por rota).
 *
 * **Só o agregado, nunca a linha** (regra de 04/12/2026: a Verax não guarda o log bruto do cliente). Por balanceador e hora, o
 * nó guarda, de cada endereço (o IPv4 ou o /64 do IPv6), as contagens, o pico em 5 minutos, até 5 rotas mascaradas, até 3
 * famílias de user agent e a primeira e a última vez; só os `WEB_ADDRESSES_PER_HOUR` maiores por requisições e os
 * `WEB_ADDRESSES_SUSPECT_PER_HOUR` maiores por suspeita (sonda, ferramenta, falha de login e 404) de cada hora; por 35 dias.
 *
 * O log do ALB não traz o `X-Forwarded-For`: atrás de uma CDN ou de um proxy, o "endereço" é o da borda. Esse tráfego fica
 * numa linha só ("CDN ou proxy", `throughProxy`) e nunca é apontado como fora do padrão. A fonte confiável cadastrada
 * (monitor, escritório, parceiro, pentest) aparece marcada e fica fora da análise.
 *
 * A análise (`analyzeAddresses`) é pura e roda igual na API e no modo de demonstração.
 */

export const WEB_ADDRESS_WINDOWS = WEB_TRAFFIC_WINDOWS;
export type WebAddressWindow = WebTrafficWindow;

/** Por balanceador e hora, os maiores endereços por requisições que ficam guardados. */
export const WEB_ADDRESSES_PER_HOUR = 100;
/** E os maiores por suspeita (sonda, ferramenta, falha de login e 404), além deles. */
export const WEB_ADDRESSES_SUSPECT_PER_HOUR = 50;
/** Os principais endereços da lista. */
export const WEB_ADDRESS_LIST_LIMIT = 50;
/** O histórico de cada endereço: os dias antes da janela. */
export const WEB_ADDRESS_HISTORY_DAYS = 7;
/** Por quanto tempo as contagens por endereço ficam guardadas (as mesmas horas do tráfego por país). */
export const WEB_ADDRESS_RETENTION_DAYS = 35;

/**
 * A classe do endereço: `direct` (o visitante), `private` (rede interna), `unverified` (endereço público lido sem a lista
 * das CDNs: pode ser uma borda). `proxy` (CDN ou proxy do cliente) nunca aparece na lista por endereço: fica agrupado.
 */
export const WEB_ADDRESS_CLASSES = ['direct', 'private', 'unverified'] as const;
export type WebAddressClass = (typeof WEB_ADDRESS_CLASSES)[number];

/** `203.0.113.7` ou `2001:db8:0:1::/64`. */
export const WEB_ADDRESS_KINDS = ['ipv4', 'ipv6_64'] as const;
export type WebAddressKind = (typeof WEB_ADDRESS_KINDS)[number];

const OCTET = /^(0|[1-9]\d{0,2})$/;
const IPV6_64 = /^[0-9a-f:]{2,45}\/64$/;

const isIpv4 = (address: string): boolean => {
  const parts = address.split('.');
  return parts.length === 4 && parts.every((part) => OCTET.test(part) && Number(part) <= 255);
};

/** O tipo de um endereço da lista; null fora do formato (o IPv4 ou o /64 do IPv6 em minúsculas). */
export function webAddressKind(address: string): WebAddressKind | null {
  if (address.length > 49) return null;
  if (isIpv4(address)) return 'ipv4';
  if (IPV6_64.test(address) && address.includes(':')) return 'ipv6_64';
  return null;
}

export const webAddressValueSchema = z
  .string()
  .min(2)
  .max(49)
  .refine((value) => webAddressKind(value) !== null, { error: 'endereço fora do formato' });

// --- Os limites da análise ---

/**
 * Os limites de "fora do padrão". Conservadores de propósito: a lista mostra os principais endereços de qualquer jeito, e a
 * marca só aparece com sinal forte (nota `outlierScore` ou mais). Cada motivo soma o próprio peso; o forte (3) basta sozinho,
 * o médio (2) precisa de mais um, o fraco (1) nunca marca sozinho.
 */
export const WEB_ADDRESS_LIMITS = {
  /** Abaixo disto, as taxas (4xx, 5xx, 404, sem user agent) não dizem nada: só sonda, ferramenta e login contam. */
  minRequests: 100,
  /** Volume contra o conjunto: 10× a mediana dos principais endereços, com ao menos 1.000 requisições e 5% do total. */
  volumeSetFactor: 10,
  volumeMin: 1_000,
  volumeShare: 0.05,
  /** Os principais endereços que a mediana precisa para valer. */
  volumeSetMinAddresses: 5,
  /** Volume contra o próprio histórico: 5× a média por hora ativa dos 7 dias antes, com 24 horas ativas nele. */
  historyFactor: 5,
  historyMinHours: 24,
  /** Rajada: o pico em 5 minutos passa de 6× a média por 5 minutos das horas ativas, com ao menos 300 (1 por segundo). */
  burstFactor: 6,
  burstMin: 300,
  /** Erros 4xx: metade das requisições ou mais, com ao menos 100. */
  clientErrorRate: 0.5,
  clientErrorMin: 100,
  /** Varredura: 60% ou mais de 404, em 50 rotas distintas ou mais. */
  scanRate: 0.6,
  scanRoutes: 50,
  /** Erros 5xx: 20% ou mais, com ao menos 50. */
  serverErrorRate: 0.2,
  serverErrorMin: 50,
  /** Enumeração: 300 rotas distintas ou mais. */
  enumerationRoutes: 300,
  /** Sonda a caminho sensível: a partir de 5 é forte; menos que isso, só soma. */
  probeStrong: 5,
  /** Tentativa de senha em massa: 20 falhas de login ou mais. */
  loginFailures: 20,
  /** Sem user agent: metade das requisições ou mais. */
  noAgentRate: 0.5,
  /** User agent trocando: 20 diferentes ou mais. */
  agentRotation: 20,
  /** Fora do horário: 80% ou mais das requisições nas horas de pouco movimento do cliente, com ao menos 500. */
  offHoursShare: 0.8,
  offHoursMin: 500,
  /** A hora de pouco movimento: menos de 10% da média por hora do cliente nos últimos 30 dias. */
  quietHourShare: 0.1,
  /** Hospedagem com volume de navegador: rede de nuvem, 80% ou mais de user agent de navegador, ao menos 1.000. */
  hostingBrowserShare: 0.8,
  hostingBrowserMin: 1_000,
  /** A nota a partir da qual o endereço está fora do padrão. */
  outlierScore: 3,
  /** A nota mostrada para no 10. */
  maxScore: 10,
} as const;

/** Os motivos, cada um com o peso. */
export const WEB_ADDRESS_REASONS = {
  tool: 3,
  probe: 3,
  probe_few: 1,
  login: 3,
  scan: 3,
  blocklist: 3,
  enumeration: 2,
  burst: 2,
  volume_set: 2,
  volume_history: 2,
  server_errors: 2,
  agent_rotation: 2,
  client_errors: 1,
  no_agent: 1,
  off_hours: 1,
  tor: 1,
  hosting_browser: 1,
} as const;
export type WebAddressReasonCode = keyof typeof WEB_ADDRESS_REASONS;
const REASON_CODES = Object.keys(WEB_ADDRESS_REASONS) as [WebAddressReasonCode, ...WebAddressReasonCode[]];

/** As famílias de user agent de navegador (`weblogs/user-agent.ts`). */
export const BROWSER_AGENT_FAMILIES: ReadonlySet<string> = new Set(['chrome', 'firefox', 'safari', 'edge']);

// --- O contrato ---

const count = z.int().min(0);
const family = z.string().regex(/^[a-z0-9_-]{1,24}$/);
const toolName = z.string().regex(/^[a-z0-9-]{1,24}$/);
const routePath = z.string().min(1).max(200);
const method = z.string().regex(/^[A-Z]{1,8}$/);

export const webAddressStatusSchema = z.strictObject({
  s2xx: count,
  s3xx: count,
  s4xx: count,
  /** Dos 4xx, os 404. */
  s404: count,
  s5xx: count,
});
export type WebAddressStatus = z.infer<typeof webAddressStatusSchema>;

/** As contagens de um endereço (ou do grupo "CDN ou proxy") no período. */
export const webAddressCountsSchema = z.strictObject({
  requests: count,
  status: webAddressStatusSchema,
  /** Barradas pelo WAF. */
  blocked: count,
  /** Sem como saber se o WAF barrou (a linha ambígua). */
  ambiguous: count,
  /** Falhas de login que não são ataque. */
  loginFailures: count,
  /** Sonda a caminho sensível. */
  probes: count,
  /** User agent de ferramenta de ataque. */
  tools: count,
  /** Sem user agent. */
  noAgent: count,
  /** Rotas distintas (estimativa, mascaradas). */
  routesDistinct: count,
  /** User agents distintos (estimativa). */
  agentsDistinct: count,
  /** O maior número de requisições num intervalo de 5 minutos. */
  peak5m: count,
  /** As horas com alguma requisição. */
  activeHours: count,
  firstSeenAt: z.iso.datetime(),
  lastSeenAt: z.iso.datetime(),
  methods: z.array(z.strictObject({ method, count })).max(10),
  /** As rotas mais pedidas, mascaradas (`/api/clientes/{num}`), da maior para a menor. */
  routes: z.array(z.strictObject({ path: routePath, count })).max(5),
  /** As famílias de user agent mais vistas (`chrome`, `curl`, `empty`). */
  agents: z.array(z.strictObject({ family, count })).max(3),
  toolNames: z.array(toolName).max(3),
});
export type WebAddressCounts = z.infer<typeof webAddressCountsSchema>;

export const WEB_ADDRESS_STATES = ['outlier', 'normal', 'skipped'] as const;
export type WebAddressState = (typeof WEB_ADDRESS_STATES)[number];
/** Por que ficou fora da análise: fonte confiável ou endereço que pode ser uma CDN (sem a lista delas). */
export const WEB_ADDRESS_SKIPS = ['trusted', 'unverified'] as const;
export type WebAddressSkip = (typeof WEB_ADDRESS_SKIPS)[number];

export const webAddressReasonSchema = z.strictObject({
  code: z.enum(REASON_CODES),
  weight: z.int().min(1).max(3),
  /** Curto, em português: "varredura: 92% de 404 em 340 rotas". */
  text: z.string().min(1).max(200),
});
export type WebAddressReason = z.infer<typeof webAddressReasonSchema>;

export const webAddressAnalysisSchema = z.strictObject({
  state: z.enum(WEB_ADDRESS_STATES),
  /** De 0 a 10: a soma dos pesos dos motivos. */
  score: z.int().min(0).max(WEB_ADDRESS_LIMITS.maxScore),
  /** Do mais forte para o mais fraco. Com `skipped`, vazio. */
  reasons: z.array(webAddressReasonSchema).max(REASON_CODES.length),
  skip: z.enum(WEB_ADDRESS_SKIPS).nullable(),
});
export type WebAddressAnalysis = z.infer<typeof webAddressAnalysisSchema>;

/** A reputação resumida que a análise usa. */
export const webAddressReputationSchema = z.strictObject({
  lists: z.array(z.enum(IP_REPUTATION_LISTS)).max(IP_REPUTATION_LISTS.length),
  network: z.enum(IP_NETWORK_TYPES),
});

export const webAddressSchema = webAddressCountsSchema.extend({
  address: webAddressValueSchema,
  kind: z.enum(WEB_ADDRESS_KINDS),
  clientClass: z.enum(WEB_ADDRESS_CLASSES),
  /** ISO 3166-1 alfa-2; `ZZ` sem país. */
  country: z.string().regex(/^[A-Z]{2}$/),
  /** Numa fonte confiável em vigor: marcada e fora da análise. */
  trusted: z.boolean(),
  /** O tipo de rede e as listas (null sem a tabela de reputação, ou no endereço privado). */
  reputation: webAddressReputationSchema.nullable(),
  analysis: webAddressAnalysisSchema,
  /** Os alertas do período com o endereço (só IPv4: a busca é por endereço). */
  alerts: count,
  /** O alerta mais recente dos logs do balanceador com o endereço: é dele que sai o "Bloquear no WAF". */
  latestAlertId: z.uuid().nullable(),
});
export type WebAddress = z.infer<typeof webAddressSchema>;

export const webAddressSourceSchema = z.strictObject({
  id: z.uuid(),
  /** O nome do balanceador (`app/<nome>/<id>` sem o prefixo e o id). */
  name: z.string().min(1).max(64),
  region: z.string().min(1).max(32),
});
export type WebAddressSource = z.infer<typeof webAddressSourceSchema>;

const windowShape = {
  window: z.enum(WEB_ADDRESS_WINDOWS),
  windowHours: z.int().min(1),
  /** O fim da janela. */
  generatedAt: z.iso.datetime(),
  /** O balanceador escolhido; null: todos. */
  source: z.uuid().nullable(),
  /** Os balanceadores do cliente com a leitura autorizada (para o seletor). */
  sources: z.array(webAddressSourceSchema).max(100),
  /** A primeira hora com contagem por endereço (ela começa na versão que a trouxe); null sem nenhuma. */
  since: z.iso.datetime().nullable(),
};

/** `GET /v1/web-logs/addresses` e `GET /v1/web-logs/report`. */
export const webAddressesQuerySchema = z.strictObject({
  window: z.enum(WEB_ADDRESS_WINDOWS).default('24h'),
  /** Um balanceador; sem ele, todos os do cliente. */
  source: z.uuid().optional(),
});
export type WebAddressesQuery = z.infer<typeof webAddressesQuerySchema>;

export const webAddressesSchema = z.strictObject({
  ...windowShape,
  /** Os totais do período (só os endereços guardados: os pequenos de cada hora saem no corte). */
  totals: z.strictObject({
    requests: count,
    blocked: count,
    status: webAddressStatusSchema,
    /** Endereços distintos na janela (os guardados). */
    addresses: count,
    /** Dos da lista, os fora do padrão. */
    outliers: count,
  }),
  /** Os principais endereços, por requisições, com a análise de cada um. */
  addresses: z.array(webAddressSchema).max(WEB_ADDRESS_LIST_LIMIT),
  /** O tráfego por CDN ou proxy, numa linha só: o endereço é o da borda, e não o de quem acessou. */
  throughProxy: webAddressCountsSchema.nullable(),
  limit: z.literal(WEB_ADDRESS_LIST_LIMIT),
  perHour: z.literal(WEB_ADDRESSES_PER_HOUR),
});
export type WebAddresses = z.infer<typeof webAddressesSchema>;

/** `GET /v1/web-logs/addresses/detail`. */
export const webAddressDetailQuerySchema = z.strictObject({
  window: z.enum(WEB_ADDRESS_WINDOWS).default('24h'),
  source: z.uuid().optional(),
  address: webAddressValueSchema,
});
export type WebAddressDetailQuery = z.infer<typeof webAddressDetailQuerySchema>;

export const webAddressHourSchema = z.strictObject({
  hourStart: z.iso.datetime(),
  requests: count,
  status: webAddressStatusSchema,
  blocked: count,
  peak5m: count,
});
export type WebAddressHour = z.infer<typeof webAddressHourSchema>;

export const webAddressAlertSchema = z.strictObject({
  id: z.uuid(),
  title: z.string().max(500),
  severity: z.enum(FINDING_SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  occurredAt: z.iso.datetime(),
  caseId: z.uuid().nullable(),
});
export type WebAddressAlert = z.infer<typeof webAddressAlertSchema>;

export const webAddressDetailSchema = z.strictObject({
  ...windowShape,
  /** O endereço pedido, no formato da lista. */
  address: webAddressValueSchema,
  /** As contagens e a análise; null sem nenhuma contagem dele na janela. */
  summary: webAddressSchema.nullable(),
  /** Por hora, do mais antigo ao mais recente (só as horas com requisição). */
  timeline: z.array(webAddressHourSchema).max(31 * 24),
  /** Os 7 dias antes da janela. */
  history: z.strictObject({ requests: count, activeHours: count, days: z.int().min(1) }),
  /** A reputação completa (null sem a tabela ou no endereço privado). */
  reputation: ipReputationSchema.nullable(),
  /** Os alertas do período com o endereço, do mais recente (até 20; `alertsTotal` diz quantos). */
  alerts: z.array(webAddressAlertSchema).max(20),
  alertsTotal: count,
  /** Os casos desses alertas (até 10). */
  cases: z.array(z.strictObject({ id: z.uuid(), title: z.string().max(200), open: z.boolean() })).max(10),
});
export type WebAddressDetail = z.infer<typeof webAddressDetailSchema>;

// --- Os demais relatórios do balanceador ---

export const webReportBucketSchema = z.strictObject({
  at: z.iso.datetime(),
  requests: count,
  /** 4xx. */
  clientErrors: count,
  /** 5xx. */
  serverErrors: count,
  blocked: count,
});
export type WebReportBucket = z.infer<typeof webReportBucketSchema>;

export const webReportRouteSchema = z.strictObject({
  path: routePath,
  requests: count,
  clientErrors: count,
  serverErrors: count,
  blocked: count,
});
export type WebReportRoute = z.infer<typeof webReportRouteSchema>;

export const webReportAgentSchema = z.strictObject({
  family,
  requests: count,
  clientErrors: count,
  serverErrors: count,
  blocked: count,
});
export type WebReportAgent = z.infer<typeof webReportAgentSchema>;

export const WEB_REPORT_ROUTES_LIMIT = 50;
export const WEB_REPORT_AGENTS_LIMIT = 40;
/** O tamanho de cada ponto do gráfico de status, em horas. */
export const WEB_REPORT_BUCKET_HOURS: Readonly<Record<WebAddressWindow, number>> = {
  '24h': 1,
  '7d': 6,
  '30d': 24,
};

export const webReportSchema = z.strictObject({
  ...windowShape,
  /** Requisições, 4xx, 5xx e barradas no tempo (todo o tráfego do balanceador, de todos os endereços). */
  bucketHours: z.int().min(1),
  timeline: z.array(webReportBucketSchema).max(31 * 24),
  /** As rotas mais pedidas (mascaradas), da maior para a menor. */
  routes: z.array(webReportRouteSchema).max(WEB_REPORT_ROUTES_LIMIT),
  /** As rotas com mais erros 5xx. */
  serverErrorRoutes: z.array(webReportRouteSchema).max(WEB_REPORT_ROUTES_LIMIT),
  /** As famílias de user agent. */
  agents: z.array(webReportAgentSchema).max(WEB_REPORT_AGENTS_LIMIT),
});
export type WebReport = z.infer<typeof webReportSchema>;

/** O que o relatório executivo usa: o ALB no período (`WebAddressReportService.periodSummary`). */
export interface WebAlbPeriodSummary {
  from: string;
  to: string;
  totals: WebAddresses['totals'];
  /** Os 10 principais endereços. */
  top: WebAddress[];
  /** Os fora do padrão, da maior nota para a menor (até 10). */
  outliers: WebAddress[];
  throughProxy: WebAddressCounts | null;
  /** As 10 rotas mais pedidas (mascaradas), da maior para a menor. */
  routes: WebReportRoute[];
  /** As 10 rotas com mais requisições barradas pelo WAF (só as com alguma). */
  blockedRoutes: WebReportRoute[];
}

// --- A análise ---

/** O que a análise recebe de cada endereço: as contagens do período, o histórico e o que se sabe dele. */
export interface WebAddressInput extends WebAddressCounts {
  address: string;
  clientClass: WebAddressClass;
  trusted: boolean;
  reputation: { lists: readonly IpReputationList[]; network: IpNetworkType } | null;
  /** Os 7 dias antes da janela; null sem histórico. */
  history: { requests: number; activeHours: number } | null;
  /** As requisições nas horas de pouco movimento do cliente; null sem o perfil dele. */
  offHoursRequests: number | null;
}

/** O conjunto: o que compara um endereço com os demais. */
export interface WebAddressSet {
  /** A mediana das requisições dos endereços analisados; null com poucos endereços. */
  median: number | null;
  /** Todas as requisições do período (com as de CDN e proxy). */
  total: number;
}

const LIMITS = WEB_ADDRESS_LIMITS;
const nf = new Intl.NumberFormat('pt-BR');
const fmt = (value: number): string => nf.format(Math.round(value));
const pct = (value: number): string => `${Math.round(value * 100)}%`;
const times = (value: number): string =>
  `${value >= 10 ? Math.round(value) : Math.round(value * 10) / 10}×`.replace('.', ',');

/** As horas do dia (0 a 23, UTC) de pouco movimento do cliente: menos de 10% da média por hora. Vazio sem movimento. */
export function quietHours(byHourOfDay: readonly number[]): Set<number> {
  const total = byHourOfDay.reduce((sum, value) => sum + value, 0);
  const out = new Set<number>();
  if (total <= 0 || byHourOfDay.length !== 24) return out;
  const mean = total / 24;
  byHourOfDay.forEach((value, hour) => {
    if (value < mean * LIMITS.quietHourShare) out.add(hour);
  });
  return out;
}

/** O conjunto dos endereços: a mediana das requisições dos que são analisados (`direct` e `private`, fora os confiáveis). */
export function addressSet(addresses: readonly WebAddressInput[], total: number): WebAddressSet {
  const values = addresses
    .filter((address) => analyzable(address) === null)
    .map((address) => address.requests)
    .sort((a, b) => a - b);
  if (values.length < LIMITS.volumeSetMinAddresses) return { median: null, total };
  const middle = Math.floor(values.length / 2);
  const median =
    values.length % 2 === 1 ? (values[middle] ?? 0) : ((values[middle - 1] ?? 0) + (values[middle] ?? 0)) / 2;
  return { median, total };
}

function analyzable(address: WebAddressInput): WebAddressSkip | null {
  if (address.trusted) return 'trusted';
  if (address.clientClass === 'unverified') return 'unverified';
  return null;
}

const reason = (code: WebAddressReasonCode, text: string): WebAddressReason => ({
  code,
  weight: WEB_ADDRESS_REASONS[code],
  text,
});

/**
 * Um endereço, contra o próprio histórico e contra o conjunto: fora do padrão (nota `outlierScore` ou mais), normal ou
 * fora da análise (fonte confiável, ou endereço que pode ser uma CDN). Os motivos vêm do mais forte para o mais fraco.
 */
export function analyzeAddress(address: WebAddressInput, set: WebAddressSet): WebAddressAnalysis {
  const skip = analyzable(address);
  if (skip !== null) return { state: 'skipped', score: 0, reasons: [], skip };
  const out: WebAddressReason[] = [];
  const { requests, status } = address;
  const rated = requests >= LIMITS.minRequests;

  if (address.tools > 0) {
    const names = address.toolNames.length > 0 ? address.toolNames.join(', ') : 'user agent de ferramenta';
    out.push(reason('tool', `ferramenta de ataque: ${names} (${fmt(address.tools)})`));
  }
  if (address.probes >= LIMITS.probeStrong) {
    out.push(reason('probe', `sonda a caminho sensível: ${fmt(address.probes)} requisições`));
  } else if (address.probes > 0) {
    out.push(reason('probe_few', `sonda a caminho sensível: ${fmt(address.probes)}`));
  }
  if (address.loginFailures >= LIMITS.loginFailures) {
    out.push(reason('login', `tentativa de senha em massa: ${fmt(address.loginFailures)} falhas de login`));
  }
  const scan =
    rated && status.s404 / requests >= LIMITS.scanRate && address.routesDistinct >= LIMITS.scanRoutes;
  if (scan) {
    out.push(
      reason(
        'scan',
        `varredura: ${pct(status.s404 / requests)} de 404 em ${fmt(address.routesDistinct)} rotas`,
      ),
    );
  } else if (address.routesDistinct >= LIMITS.enumerationRoutes) {
    out.push(reason('enumeration', `enumeração: ${fmt(address.routesDistinct)} rotas distintas`));
  }
  if (address.reputation?.lists.includes('spamhaus_drop') === true) {
    out.push(reason('blocklist', 'reputação: em lista pública de bloqueio (Spamhaus DROP)'));
  }

  // Volume contra o conjunto e contra o próprio histórico.
  if (
    set.median !== null &&
    requests >= LIMITS.volumeMin &&
    requests >= set.median * LIMITS.volumeSetFactor &&
    set.total > 0 &&
    requests / set.total >= LIMITS.volumeShare
  ) {
    const factor = set.median > 0 ? requests / set.median : Infinity;
    out.push(
      reason(
        'volume_set',
        `volume: ${fmt(requests)} requisições, ${Number.isFinite(factor) ? times(factor) : 'muito acima de'} a mediana dos principais`,
      ),
    );
  }
  const history = address.history;
  if (
    history !== null &&
    history.activeHours >= LIMITS.historyMinHours &&
    requests >= LIMITS.volumeMin &&
    address.activeHours > 0
  ) {
    const before = history.requests / history.activeHours;
    const now = requests / address.activeHours;
    if (before > 0 && now >= before * LIMITS.historyFactor) {
      out.push(
        reason(
          'volume_history',
          `volume: ${times(now / before)} a média dele nos ${WEB_ADDRESS_HISTORY_DAYS} dias anteriores`,
        ),
      );
    }
  }
  // Rajada: o pico em 5 minutos contra a média por 5 minutos das horas ativas.
  if (address.activeHours > 0 && address.peak5m >= LIMITS.burstMin) {
    const average = requests / (address.activeHours * 12);
    if (average > 0 && address.peak5m >= average * LIMITS.burstFactor) {
      out.push(
        reason(
          'burst',
          `rajada: ${fmt(address.peak5m)} requisições em 5 minutos (${times(address.peak5m / average)} a média)`,
        ),
      );
    }
  }
  if (rated && status.s5xx >= LIMITS.serverErrorMin && status.s5xx / requests >= LIMITS.serverErrorRate) {
    out.push(
      reason(
        'server_errors',
        `erros 5xx: ${pct(status.s5xx / requests)} das requisições (${fmt(status.s5xx)})`,
      ),
    );
  }
  if (address.agentsDistinct >= LIMITS.agentRotation) {
    out.push(reason('agent_rotation', `user agent trocando: ${fmt(address.agentsDistinct)} diferentes`));
  }
  if (
    !scan &&
    rated &&
    status.s4xx >= LIMITS.clientErrorMin &&
    status.s4xx / requests >= LIMITS.clientErrorRate
  ) {
    out.push(reason('client_errors', `erros 4xx: ${pct(status.s4xx / requests)} das requisições`));
  }
  if (rated && address.noAgent / requests >= LIMITS.noAgentRate) {
    out.push(reason('no_agent', `sem user agent: ${pct(address.noAgent / requests)} das requisições`));
  }
  if (
    address.offHoursRequests !== null &&
    requests >= LIMITS.offHoursMin &&
    address.offHoursRequests / requests >= LIMITS.offHoursShare
  ) {
    out.push(
      reason(
        'off_hours',
        `fora do horário: ${pct(address.offHoursRequests / requests)} nas horas de pouco movimento`,
      ),
    );
  }
  if (address.reputation?.lists.includes('tor_exit') === true) {
    out.push(reason('tor', 'reputação: saída da rede Tor'));
  }
  if (address.reputation?.network === 'hosting' && requests >= LIMITS.hostingBrowserMin) {
    const browser = address.agents
      .filter((agent) => BROWSER_AGENT_FAMILIES.has(agent.family))
      .reduce((sum, agent) => sum + agent.count, 0);
    if (browser / requests >= LIMITS.hostingBrowserShare) {
      out.push(
        reason(
          'hosting_browser',
          `hospedagem com volume de navegador: ${fmt(requests)} requisições de rede de nuvem`,
        ),
      );
    }
  }

  out.sort((a, b) => b.weight - a.weight);
  const sum = out.reduce((total, item) => total + item.weight, 0);
  const score = Math.min(LIMITS.maxScore, sum);
  return { state: sum >= LIMITS.outlierScore ? 'outlier' : 'normal', score, reasons: out, skip: null };
}

/** Todos de uma vez: o conjunto sai deles mesmos. */
export function analyzeAddresses(addresses: readonly WebAddressInput[], total: number): WebAddressAnalysis[] {
  const set = addressSet(addresses, total);
  return addresses.map((address) => analyzeAddress(address, set));
}

/** O texto curto de um endereço da lista: "CDN ou proxy" no grupo, o endereço nos demais. */
export const WEB_ADDRESS_PROXY_LABEL = 'CDN ou proxy';
