import { z } from 'zod';
import { IP_NETWORK_TYPES, MAX_IP_ORG_LENGTH } from './ip-reputation.js';
import { withPagination } from './pagination.js';

/**
 * Bloqueios do WAF (tela Bloqueios e selo no alerta). Só leitura: a tarefa `waf-blocks` do worker lê, pelo papel de
 * leitura de cada conta AWS, as Web ACLs (as regras, na ordem, com a ação de cada uma), as listas de IPs (IP sets) que
 * as regras usam e as impressões digitais de TLS (JA4/JA3) das regras que as comparam. Guarda o que está em cada lista
 * e calcula a diferença de uma leitura para a outra: "na lista desde" e "saiu da lista em".
 *
 * A Verax nunca altera as regras nem as listas do cliente. O papel só tem `wafv2:GetWebACL` e `wafv2:GetIPSet`
 * a mais (modelo 5 da pilha), e a negação explícita de toda escrita no WAF continua.
 */

export const WAF_SCOPES = ['REGIONAL', 'CLOUDFRONT'] as const;
export type WafScope = (typeof WAF_SCOPES)[number];

/** A ação de uma regra da Web ACL. `none`: a regra que só usa um grupo de regras (a ação é a de cada regra dele). */
export const WAF_RULE_ACTIONS = ['allow', 'block', 'count', 'challenge', 'captcha', 'none'] as const;
export type WafRuleAction = (typeof WAF_RULE_ACTIONS)[number];

/** O que guarda os valores: uma lista de IPs, ou uma regra que compara impressões digitais de TLS. */
export const WAF_LIST_KINDS = ['ip_set', 'fingerprint_rule'] as const;
export type WafListKind = (typeof WAF_LIST_KINDS)[number];

/** O tipo de cada valor: endereço ou faixa, JA4 ou JA3. */
export const WAF_ENTRY_KINDS = ['ip', 'ja4', 'ja3'] as const;
export type WafEntryKind = (typeof WAF_ENTRY_KINDS)[number];

/**
 * Para que a lista serve, pelo uso nas Web ACLs: bloqueio (uma regra Block a usa), liberação (Allow; ou Block com a
 * lista negada, "bloqueia quem não está nela"), desafio (Challenge ou CAPTCHA), só contagem (Count), ou sem uso. Com
 * usos diferentes em regras diferentes, vale o mais conservador: liberação antes de bloqueio (um IP liberado nunca é
 * tratado como contido), bloqueio antes de desafio, desafio antes de contagem.
 */
export const WAF_LIST_USAGES = ['allow', 'block', 'challenge', 'count', 'unused'] as const;
export type WafListUsage = (typeof WAF_LIST_USAGES)[number];

/**
 * De quem é a lista: da automação do cliente (o nome ou a descrição falam em automação, ou a lista muda muito: entradas
 * que saem sozinhas), manual do cliente, ou da Verax (o nome começa com `verax-`, as listas da pilha).
 */
export const WAF_LIST_ORIGINS = ['customer_automation', 'customer_manual', 'verax'] as const;
export type WafListOrigin = (typeof WAF_LIST_ORIGINS)[number];

/**
 * A leitura de uma conta:
 * - `ok`: tudo lido;
 * - `partial`: alguma região ou lista não respondeu (o resto vale);
 * - `permission_missing`: o papel não tem as leituras novas (a pilha é anterior ao modelo 5: atualizar a pilha);
 * - `failed`: a leitura não terminou (a AWS fora, a sessão recusada); vale a anterior;
 * - `pending`: ainda não lida.
 */
export const WAF_READ_STATES = ['ok', 'partial', 'permission_missing', 'failed', 'pending'] as const;
export type WafReadState = (typeof WAF_READ_STATES)[number];

/** Tetos do que a leitura guarda (por conta): o resto entra como leitura parcial. */
export const WAF_LIMITS = {
  webAclsPerAccount: 50,
  rulesPerWebAcl: 200,
  ipSetsPerAccount: 100,
  /** O teto da AWS por IP set é 10.000 endereços. */
  entriesPerList: 10_000,
  fingerprintsPerRule: 200,
} as const;

/** Nome de recurso do WAF (Web ACL, regra, IP set): letras, números, `_` e `-`, até 128. */
const wafName = z.string().regex(/^[\w-]{1,128}$/);
/** Endereço ou faixa (IPv4/IPv6, já normalizada) ou impressão digital de TLS (JA4 tem 36 caracteres, JA3 32). */
const entryValue = z.string().regex(/^[0-9A-Za-z_.:/]{1,64}$/);
const isoDate = z.iso.datetime({ offset: true });

/** Uma regra da Web ACL, como a tela a mostra (na ordem de prioridade). */
export const wafRuleSummarySchema = z.strictObject({
  name: wafName,
  priority: z.number().int().min(0),
  action: z.enum(WAF_RULE_ACTIONS),
  /** As listas de IPs que a regra usa (nome), e se alguma está negada (`NOT`). */
  ipSets: z.array(z.strictObject({ name: wafName, negated: z.boolean() })).max(20),
  /** Quantas impressões digitais de TLS a regra compara. */
  fingerprints: z.number().int().min(0),
  rateBased: z.boolean(),
  ruleGroup: z.boolean(),
});
export type WafRuleSummary = z.infer<typeof wafRuleSummarySchema>;

export const wafWebAclSummarySchema = z.strictObject({
  name: wafName,
  region: z.string().min(1).max(32),
  scope: z.enum(WAF_SCOPES),
  defaultAction: z.enum(['allow', 'block']),
  rules: z.array(wafRuleSummarySchema).max(WAF_LIMITS.rulesPerWebAcl),
  readAt: isoDate,
});
export type WafWebAclSummary = z.infer<typeof wafWebAclSummarySchema>;

export const wafListSummarySchema = z.strictObject({
  id: z.uuid(),
  kind: z.enum(WAF_LIST_KINDS),
  name: wafName,
  description: z.string().max(256).nullable(),
  region: z.string().min(1).max(32),
  scope: z.enum(WAF_SCOPES),
  usage: z.enum(WAF_LIST_USAGES),
  origin: z.enum(WAF_LIST_ORIGINS),
  /** A descrição pede para não bloquear automaticamente ("Do not auto-block"). */
  protected: z.boolean(),
  entryCount: z.number().int().min(0),
  /** As regras que usam a lista: `<Web ACL>/<regra>`. */
  usedBy: z.array(z.string().max(260)).max(20),
  /** A conta AWS da lista. O nó de antes (08/12/2026) não manda. */
  accountId: z
    .string()
    .regex(/^\d{12}$/)
    .optional(),
});
export type WafListSummary = z.infer<typeof wafListSummarySchema>;

export const wafAccountReadSchema = z.strictObject({
  accountId: z.string().regex(/^\d{12}$/),
  state: z.enum(WAF_READ_STATES),
  readAt: isoDate.nullable(),
  /** A leitura recusada pelo papel (`wafv2:GetWebACL`), quando é isso. */
  deniedAction: z.string().max(64).nullable(),
  webAcls: z.array(wafWebAclSummarySchema).max(WAF_LIMITS.webAclsPerAccount),
});
export type WafAccountRead = z.infer<typeof wafAccountReadSchema>;

/** `GET /v1/waf-blocks/overview`: o estado da leitura de cada conta, as Web ACLs e as listas. */
export const wafBlocksOverviewSchema = z.strictObject({
  accounts: z.array(wafAccountReadSchema).max(100),
  lists: z.array(wafListSummarySchema).max(WAF_LIMITS.ipSetsPerAccount * 10),
});
export type WafBlocksOverview = z.infer<typeof wafBlocksOverviewSchema>;

export const WAF_ENTRY_STATES = ['active', 'removed'] as const;
export type WafEntryState = (typeof WAF_ENTRY_STATES)[number];

/** `GET /v1/waf-blocks`: os valores das listas, filtrados. */
export const wafBlocksQuerySchema = withPagination({
  /** Para que a lista serve; o padrão é bloqueio. */
  usage: z.enum(WAF_LIST_USAGES).default('block'),
  kind: z.enum(WAF_ENTRY_KINDS).optional(),
  origin: z.enum(WAF_LIST_ORIGINS).optional(),
  state: z.enum(WAF_ENTRY_STATES).default('active'),
  /** Começo do endereço ou da impressão digital. */
  q: entryValue.optional(),
  /** Uma lista só (o `id` de `overview.lists`). O nó de antes (08/12/2026) recusa o filtro (400). */
  listId: z.uuid().optional(),
});
export type WafBlocksQuery = z.infer<typeof wafBlocksQuerySchema>;

/** Quantos dias a contagem das requisições barradas cobre (a tela soma o período; o banco guarda um dia a mais). */
export const WAF_BLOCKED_DAYS = 7;

/**
 * O lugar e a rede de um endereço bloqueado (10/12/2026), calculados no nó com as tabelas embutidas na versão (nenhum
 * endereço sai dele). Só para o endereço único (`/32`, `/128`); a faixa fica sem.
 * - `country`: do `user-country` (o país de todas as telas); sem ele, o da DB-IP.
 * - `state` e `city`: da base DB-IP Lite (CC BY 4.0: a tela leva o crédito "IP Geolocation by DB-IP" com o link). Só
 *   quando o país da DB-IP é o mesmo mostrado.
 * - `asn`, `org` e `network`: o sistema autônomo, a operadora e o tipo de rede (`ip-reputation.ts`).
 */
export const wafBlockLocationSchema = z.strictObject({
  country: z
    .string()
    .regex(/^[A-Z]{2}$/)
    .nullable(),
  state: z.string().min(1).max(200).nullable(),
  city: z.string().min(1).max(200).nullable(),
  asn: z.number().int().min(1).max(4_294_967_295).nullable(),
  org: z.string().min(1).max(MAX_IP_ORG_LENGTH).nullable(),
  network: z.enum(IP_NETWORK_TYPES).nullable(),
});
export type WafBlockLocation = z.infer<typeof wafBlockLocationSchema>;

/** O alerta mais recente da Verax com o endereço como origem, do cliente da sessão. */
export const wafBlockAlertSchema = z.strictObject({
  findingId: z.uuid(),
  ruleId: z.string().min(1).max(16),
  title: z.string().max(500),
  occurredAt: isoDate,
});
export type WafBlockAlert = z.infer<typeof wafBlockAlertSchema>;

/**
 * As requisições do endereço que o WAF barrou nos últimos `WAF_BLOCKED_DAYS` dias, pelo log do WAF que a Verax lê (a
 * contagem agregada por IP e regra, `terminatingRuleId` com a ação BLOCK; nenhuma linha de log). Só nas listas de
 * bloqueio, e só onde há log do WAF lido na conta e na região da lista.
 */
export const wafBlockedCountSchema = z.strictObject({
  requests: z.number().int().min(0),
  /** O começo do período somado. */
  since: isoDate,
  /** A última requisição barrada contada; null sem nenhuma. */
  lastAt: isoDate.nullable(),
  /** false: alguma janela do período não foi contada (o teto do dia, uma falha, a versão nova): o total é piso. */
  complete: z.boolean(),
  /** As regras que mais barraram (até 3), da que mais barrou para a que menos. */
  rules: z.array(z.strictObject({ rule: wafName, requests: z.number().int().min(0) })).max(3),
});
export type WafBlockedCount = z.infer<typeof wafBlockedCountSchema>;

export const wafBlockEntrySchema = z.strictObject({
  id: z.uuid(),
  kind: z.enum(WAF_ENTRY_KINDS),
  value: entryValue,
  listId: z.uuid(),
  listName: wafName,
  listKind: z.enum(WAF_LIST_KINDS),
  usage: z.enum(WAF_LIST_USAGES),
  origin: z.enum(WAF_LIST_ORIGINS),
  accountId: z.string().regex(/^\d{12}$/),
  region: z.string().min(1).max(32),
  usedBy: z.array(z.string().max(260)).max(20),
  /** Na lista desde (a primeira leitura que a viu; antes da primeira leitura da Verax, a data é a dessa leitura). */
  since: isoDate,
  /** Saiu da lista em (a primeira leitura que não a viu mais). */
  removedAt: isoDate.nullable(),
  /** Requisições barradas nos últimos 7 dias (`blocked.requests`); null sem a contagem (sem log do WAF, lista que não bloqueia). */
  blockedRequests: z.number().int().min(0).nullable(),
  /** Desde 10/12/2026; o nó de antes não manda, e a tela esconde o que falta. null: não se aplica (faixa, impressão). */
  location: wafBlockLocationSchema.nullable().optional(),
  lastAlert: wafBlockAlertSchema.nullable().optional(),
  blocked: wafBlockedCountSchema.nullable().optional(),
});
export type WafBlockEntry = z.infer<typeof wafBlockEntrySchema>;

/** Uma lista que contém o IP. */
export const ipContainmentMatchSchema = z.strictObject({
  listName: wafName,
  listKind: z.enum(WAF_LIST_KINDS),
  usage: z.enum(WAF_LIST_USAGES),
  origin: z.enum(WAF_LIST_ORIGINS),
  /** O valor da lista que contém o IP (o próprio endereço ou uma faixa). */
  value: entryValue,
  since: isoDate,
  webAclName: wafName,
  ruleName: wafName,
  priority: z.number().int().min(0),
  /** Uma regra Allow de prioridade anterior, na mesma Web ACL, libera o IP antes desta (o bloqueio não vale). */
  shadowedBy: wafName.nullable(),
});
export type IpContainmentMatch = z.infer<typeof ipContainmentMatchSchema>;

/**
 * `GET /v1/findings/:id/containment` (à parte do detalhe, que é estrito): se o IP de origem do alerta já está barrado
 * no WAF, e se está numa lista de liberação. `contained` só quando há um bloqueio que vale (não encoberto por uma
 * liberação anterior na mesma Web ACL).
 */
export const ipContainmentSchema = z.strictObject({
  ip: z.string().max(64).nullable(),
  contained: z.boolean(),
  blocked: z.array(ipContainmentMatchSchema).max(50),
  allowed: z.array(ipContainmentMatchSchema).max(50),
  /** A leitura mais recente do WAF do cliente (null: nunca lido). */
  readAt: isoDate.nullable(),
});
export type IpContainment = z.infer<typeof ipContainmentSchema>;

/** Nome que indica uma lista da Verax (as da pilha: `verax-bloqueio-v4`, `verax-desafio-v6`...). */
export const WAF_VERAX_LIST_PREFIX = 'verax-';

/** "Não bloquear automaticamente" na descrição da lista (inglês ou português, sem acento, espaço nem hífen). */
const PROTECTED_PHRASES = [
  'donotautoblock',
  'donotblock',
  'dontautoblock',
  'dontblock',
  'neverautoblock',
  'neverblock',
  'naobloquear',
  'naobloqueie',
];

export function isProtectedWafListDescription(description: string | null | undefined): boolean {
  if (description === null || description === undefined) return false;
  const compact = description
    .slice(0, 256)
    .normalize('NFD')
    .toLowerCase()
    .replace(/[^a-z]/g, '');
  return PROTECTED_PHRASES.some((phrase) => compact.includes(phrase));
}
