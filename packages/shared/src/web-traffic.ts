import { z } from 'zod';

/**
 * De onde vêm as requisições que chegam aos balanceadores do cliente (o mapa da tela Detecções): `GET /v1/web-logs/traffic`.
 * Só contagens por país, nunca endereço, caminho nem host.
 *
 * - Como tudo em `/v1/web-logs`, só existe no nó com `AWS_WEB_LOGS_ENABLED` ligado: desligado, 404 `WEB_LOGS_DISABLED`; num
 *   nó de antes, 404 sem código. Nos dois, o painel não mostra o mapa.
 * - Cada requisição está num grupo só: um país (só o cliente direto), origem desconhecida, CDN e proxy, rede interna ou não
 *   verificada.
 */

/**
 * As janelas. Todas cabem no histórico de qualquer plano (o menor é de 30 dias) e nos 35 dias que o tráfego fica guardado.
 * Até 48 h atrás a conta é por intervalo de 5 minutos; antes disso, por hora inteira.
 */
export const WEB_TRAFFIC_WINDOWS = ['24h', '7d', '30d'] as const;
export type WebTrafficWindow = (typeof WEB_TRAFFIC_WINDOWS)[number];
export const WEB_TRAFFIC_WINDOW_HOURS: Readonly<Record<WebTrafficWindow, number>> = {
  '24h': 24,
  '7d': 7 * 24,
  '30d': 30 * 24,
};

/** O "agora" do mapa: os minutos antes de `lastClosedAt`. */
export const WEB_TRAFFIC_RECENT_MINUTES = 15;

/**
 * Sem ler um intervalo novo por este tempo, o mapa está parado. Em dia, o último intervalo lido acabou de 10 a 20 minutos
 * atrás (a AWS entrega com atraso, e cada balanceador é lido a cada 5 minutos); uma falha passageira soma de 5 a 15.
 */
export const WEB_TRAFFIC_STALE_MS = 45 * 60_000;

/**
 * - `ok`: a leitura está em dia;
 * - `stale`: nenhum balanceador foi lido há mais de `WEB_TRAFFIC_STALE_MS`;
 * - `waiting`: há balanceador autorizado, e nenhum log dele chegou ainda;
 * - `no_source`: nenhum balanceador com a leitura autorizada.
 */
export const WEB_TRAFFIC_STATES = ['ok', 'stale', 'waiting', 'no_source'] as const;
export type WebTrafficState = (typeof WEB_TRAFFIC_STATES)[number];

/** `GET /v1/web-logs/traffic`. */
export const webTrafficQuerySchema = z.strictObject({
  window: z.enum(WEB_TRAFFIC_WINDOWS).default('24h'),
});
export type WebTrafficQuery = z.infer<typeof webTrafficQuerySchema>;

/** Um inteiro seguro do JSON: o banco soma em 64 bits, e quem passa disso fica no teto. */
const count = z.int().min(0);

export const webTrafficCountsSchema = z.strictObject({
  requests: count,
  /** Barradas pelo WAF (a última ação do balanceador foi o WAF). */
  blocked: count,
  /**
   * As suspeitas: sondagem de caminho sensível ou ferramenta de ataque. Até 04/12/2026, a falha de login também entrava
   * aqui (o que ficou gravado antes continua assim até sair, em 35 dias).
   */
  flagged: count,
  /** Falhas de login, à parte desde 04/12/2026. Ausente no nó de antes (lá, elas estão em `flagged`). */
  loginFailures: count.optional(),
});
export type WebTrafficCounts = z.infer<typeof webTrafficCountsSchema>;

export const webTrafficCountrySchema = webTrafficCountsSchema.extend({
  /** ISO 3166-1 alfa-2, mais `XK`. Sem país (`ZZ`), conta em `unknown`. */
  code: z
    .string()
    .regex(/^[A-Z]{2}$/)
    .refine((code) => code !== 'ZZ', { error: 'sem país conta em unknown' }),
  /** Nos `recentMinutes` antes de `lastClosedAt`. */
  recentRequests: count,
  recentFlagged: count,
});
export type WebTrafficCountry = z.infer<typeof webTrafficCountrySchema>;

export const webTrafficSchema = z.strictObject({
  state: z.enum(WEB_TRAFFIC_STATES),
  window: z.enum(WEB_TRAFFIC_WINDOWS),
  windowHours: z.int().min(1),
  /** Quando os números foram calculados: o fim da janela. */
  generatedAt: z.iso.datetime(),
  recentMinutes: z.int().min(1),
  /**
   * O fim do último intervalo lido e fechado, do balanceador mais em dia: o "agora" do mapa. Null sem nenhum lido desde a
   * autorização.
   */
  lastClosedAt: z.iso.datetime().nullable(),
  /** O registro de log mais novo. */
  lastLogAt: z.iso.datetime().nullable(),
  /** Do maior volume ao menor. Duas letras: nunca mais de 675. */
  countries: z.array(webTrafficCountrySchema).max(675),
  /** Cliente direto, de endereço público sem país na tabela. */
  unknown: webTrafficCountsSchema,
  /** Por CDN ou proxy: o log tem o endereço dela, e não o de quem acessou. */
  throughProxy: webTrafficCountsSchema,
  /** Endereço privado. */
  internal: webTrafficCountsSchema,
  /** Endereço público lido sem a lista das CDNs: pode ser o visitante ou uma CDN, e o país não diz nada. */
  unverified: webTrafficCountsSchema,
  /** Os balanceadores com a leitura autorizada: só quantos. */
  sources: z.strictObject({
    authorized: count,
    /** Com a leitura em dia. */
    collecting: count,
    /** Só contam, sem abrir achado. */
    observing: count,
    /** Com a leitura recusada, parada ou com arquivo que ficou para trás (o motivo está em Contas cloud). */
    failing: count,
  }),
});
export type WebTraffic = z.infer<typeof webTrafficSchema>;

// --- Origens suspeitas de um país (a lista que o mapa abre) ---

/**
 * `GET /v1/web-logs/traffic/origins`: quem mandou as suspeitas e as falhas de login de um país, na janela. Só o agregado por
 * hora que o nó guarda (de cada país em cada hora, as `WEB_SUSPECT_ORIGINS_PER_HOUR` maiores por ataques e as maiores por
 * falhas de login, por 35 dias): nenhuma linha de log. Num nó de antes, 404 sem código: o painel não abre a lista.
 */
export const WEB_SUSPECT_ORIGINS_PER_HOUR = 20;
export const WEB_SUSPECT_ORIGINS_LIMIT = 50;
/** Todas, só as com ataque (sondagem ou ferramenta) ou só as com falha de login: muda quem entra e a ordem. */
export const WEB_SUSPECT_FOCUSES = ['all', 'attack', 'login'] as const;
export type WebSuspectFocus = (typeof WEB_SUSPECT_FOCUSES)[number];
/** Por endereço (o IPv4 ou o /64 do IPv6) ou por rede (o /24 do IPv4; o IPv6 continua no /64). */
export const WEB_SUSPECT_GROUPINGS = ['address', 'network'] as const;
export type WebSuspectGrouping = (typeof WEB_SUSPECT_GROUPINGS)[number];

export const webSuspectOriginsQuerySchema = z.strictObject({
  window: z.enum(WEB_TRAFFIC_WINDOWS).default('24h'),
  /** O país do mapa, ou `ZZ` para a origem desconhecida (o endereço público sem país na tabela). */
  country: z.string().regex(/^[A-Z]{2}$/),
  focus: z.enum(WEB_SUSPECT_FOCUSES).default('all'),
  group: z.enum(WEB_SUSPECT_GROUPINGS).default('address'),
});
export type WebSuspectOriginsQuery = z.infer<typeof webSuspectOriginsQuerySchema>;

/** As famílias de ferramenta que o motor reconhece pelo User-Agent: só nomes curtos. */
const toolName = z.string().regex(/^[a-z0-9-]{1,24}$/);

export const webSuspectOriginSchema = z.strictObject({
  /** `203.0.113.7`, `203.0.113.0/24` (agrupado) ou `2001:db8:0:1::/64`. */
  origin: z.string().min(2).max(49),
  kind: z.enum(['ipv4', 'ipv4_24', 'ipv6_64']),
  /** No agrupado por rede, quantos endereços guardados entraram nela. */
  members: count,
  /** Linhas contadas, cada uma uma vez e num motivo só: `attacks + loginFailures`. */
  requests: count,
  /** Sondagem ou ferramenta: a suspeita do mapa. */
  attacks: count,
  probes: count,
  tools: count,
  /** Falhas de login que não são ataque (a falha com ferramenta de ataque conta em `attacks`). */
  loginFailures: count,
  /** Das contadas, as barradas pelo WAF. */
  blocked: count,
  /**
   * Das contadas, as que não dá para saber se o WAF barrou: o registro tinha aspas ou barra invertida no texto que o
   * visitante manda (como o User-Agent), e o servidor não confia no resto dele. Nunca entram em `blocked`.
   */
  ambiguous: count,
  firstSeenAt: z.iso.datetime(),
  lastSeenAt: z.iso.datetime(),
  /** As rotas mais tocadas, mascaradas (`/api/clientes/{num}`), da maior para a menor. */
  routes: z.array(z.strictObject({ path: z.string().min(1).max(200), count })).max(5),
  toolNames: z.array(toolName).max(3),
  /** Os alertas da janela com o endereço (no agrupado, nenhum: a busca é por endereço). */
  alerts: count,
  /**
   * O alerta mais recente dos logs do balanceador com o endereço: é dele que sai o "Bloquear IP", com as travas e a
   * aprovação (e a Web ACL da conta dele). Null sem nenhum, mesmo com alertas de outras fontes em `alerts`.
   */
  latestAlertId: z.uuid().nullable(),
  /** Já está numa fonte confiável em vigor (marcada como esperada). */
  expected: z.boolean(),
});
export type WebSuspectOrigin = z.infer<typeof webSuspectOriginSchema>;

export const webSuspectOriginsSchema = z.strictObject({
  window: z.enum(WEB_TRAFFIC_WINDOWS),
  windowHours: z.int().min(1),
  country: z.string().regex(/^[A-Z]{2}$/),
  focus: z.enum(WEB_SUSPECT_FOCUSES),
  group: z.enum(WEB_SUSPECT_GROUPINGS),
  generatedAt: z.iso.datetime(),
  origins: z.array(webSuspectOriginSchema).max(WEB_SUSPECT_ORIGINS_LIMIT),
  /** Quantas origens há na janela, antes do limite da lista. */
  total: count,
  limit: z.literal(WEB_SUSPECT_ORIGINS_LIMIT),
  perHour: z.literal(WEB_SUSPECT_ORIGINS_PER_HOUR),
});
export type WebSuspectOrigins = z.infer<typeof webSuspectOriginsSchema>;
