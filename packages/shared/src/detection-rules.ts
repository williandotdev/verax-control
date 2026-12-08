import { z } from 'zod';
import { MITRE_TECHNIQUE_PATTERN } from './mitre.js';
import { paginatedSchema, withPagination } from './pagination.js';
import type { Role } from './permissions.js';

/**
 * Regras de detecção por cliente (fatia 1): o contrato de `/v1/detection-rules` e de `/v1/detection-lists`.
 *
 * - O produto traz detectores **genéricos** (os tipos abaixo); o que é do cliente (a rota, o limite, os endereços de uma
 *   lista de IOCs) é **dado** do banco do nó. Nada do cliente vai para o código.
 * - Os administradores (do cliente e da Verax) leem e cadastram (`canReadDetectionRules`, `canWriteDetectionRules`); até
 *   08/12/2026, só a Verax cadastrava. Não há permissão nova: a lista de `/v1/me` é um enum fechado no painel de antes.
 * - Nenhuma expressão regular do cliente: rota com curingas de segmento inteiro, listas de valores literais.
 * - O worker relê tudo a cada passagem (sem reiniciar). Regra nova observa por 24 h antes de alertar (`observeHours`).
 *
 * Os tipos desta fatia:
 * - `route_rate`: requisições a uma rota nos logs de acesso do ALB, contadas por endereço do cliente (o IPv4, ou o /64 do
 *   IPv6) ou pela família do User-Agent, numa janela de 1 a 60 min; passou do limite, achado 990600;
 * - `ioc_match`: endereço de uma lista de IOCs (`ip_cidr`, finalidade `ioc`) no tráfego do ALB (990601) ou num achado de
 *   outra fonte (990602); impressão JA4 de uma lista `ja4` de finalidade `ioc` no log do WAF lido de passagem (990603).
 */

// --- Os tipos e os tetos ---

export const DETECTION_RULE_KINDS = ['route_rate', 'ioc_match'] as const;
export type DetectionRuleKind = (typeof DETECTION_RULE_KINDS)[number];

/** `observe` só conta; `alert` gera achado, depois da observação (`observeUntil`). */
export const DETECTION_RULE_MODES = ['observe', 'alert'] as const;
export type DetectionRuleMode = (typeof DETECTION_RULE_MODES)[number];

export const DETECTION_LIST_KINDS = ['ip_cidr', 'ja4', 'domain', 'string'] as const;
export type DetectionListKind = (typeof DETECTION_LIST_KINDS)[number];

/** `ioc`: o que acusa (`ioc_match`); `allow`: o que a regra de limite não conta (`route_rate`). */
export const DETECTION_LIST_PURPOSES = ['ioc', 'allow'] as const;
export type DetectionListPurpose = (typeof DETECTION_LIST_PURPOSES)[number];

/** Por cliente. */
export const DETECTION_RULES_LIMIT = 50;
export const DETECTION_LISTS_LIMIT = 20;
/** Por lista. */
export const DETECTION_LIST_ENTRIES_LIMIT = 5_000;
/** Valores por pedido de inclusão. */
export const DETECTION_ENTRIES_PER_REQUEST = 500;
/** Listas por regra. */
export const DETECTION_RULE_LISTS_MAX = 5;

/** A escala do Wazuh: 12 ou mais é crítica, 10 alta, 7 média e abaixo disso baixa. */
export const DETECTION_RULE_LEVEL_MIN = 5;
export const DETECTION_RULE_LEVEL_MAX = 12;
/** A observação da regra nova e o máximo que se pode pedir. 0 alerta já. */
export const DETECTION_OBSERVE_DEFAULT_HOURS = 24;
export const DETECTION_OBSERVE_MAX_HOURS = 168;
/** A validade de um valor de lista, a partir de agora. */
export const DETECTION_ENTRY_MAX_VALIDITY_DAYS = 365;

export const DETECTION_RATE_THRESHOLD_MAX = 1_000_000;
export const DETECTION_RATE_WINDOW_MAX_MINUTES = 60;

export const DETECTION_HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
export type DetectionHttpMethod = (typeof DETECTION_HTTP_METHODS)[number];
export const DETECTION_STATUS_CLASSES = ['2xx', '3xx', '4xx', '5xx'] as const;
export type DetectionStatusClass = (typeof DETECTION_STATUS_CLASSES)[number];

/** O que é contado junto: o endereço do cliente, ou a família do User-Agent (o ataque espalhado em muitos endereços). */
export const DETECTION_RATE_KEYS = ['client', 'user_agent'] as const;
export type DetectionRateKey = (typeof DETECTION_RATE_KEYS)[number];

/**
 * As famílias de User-Agent do motor dos logs do ALB (`apps/api/src/weblogs/user-agent.ts`, conferidas por teste): as
 * ferramentas de ataque e as outras. O User-Agent é escolhido por quem pede: aqui ele só filtra o que conta, nunca isenta.
 */
export const DETECTION_UA_FAMILIES = [
  'sqlmap',
  'nikto',
  'nuclei',
  'wpscan',
  'ffuf',
  'gobuster',
  'dirbuster',
  'feroxbuster',
  'wfuzz',
  'acunetix',
  'nessus',
  'openvas',
  'zgrab',
  'masscan',
  'hydra',
  'arachni',
  'googlebot',
  'bingbot',
  'curl',
  'wget',
  'python',
  'go',
  'okhttp',
  'java',
  'node',
  'php',
  'postman',
  'other_bot',
  'edge',
  'firefox',
  'chrome',
  'safari',
  'empty',
  'other',
] as const;
export type DetectionUaFamily = (typeof DETECTION_UA_FAMILIES)[number];

/** Grupos de famílias: o grupo vale pelas famílias que tem hoje e pelas que entrarem nele. */
export const DETECTION_UA_GROUPS = {
  /** Scripts e bibliotecas HTTP: o cliente que não é navegador. */
  script: ['curl', 'wget', 'python', 'go', 'okhttp', 'java', 'node', 'php', 'postman'],
  browser: ['edge', 'firefox', 'chrome', 'safari'],
  bot: ['googlebot', 'bingbot', 'other_bot'],
  tool: [
    'sqlmap',
    'nikto',
    'nuclei',
    'wpscan',
    'ffuf',
    'gobuster',
    'dirbuster',
    'feroxbuster',
    'wfuzz',
    'acunetix',
    'nessus',
    'openvas',
    'zgrab',
    'masscan',
    'hydra',
    'arachni',
  ],
} as const satisfies Record<string, readonly DetectionUaFamily[]>;
export type DetectionUaGroup = keyof typeof DETECTION_UA_GROUPS;
export const DETECTION_UA_GROUP_NAMES = Object.keys(DETECTION_UA_GROUPS) as DetectionUaGroup[];

/** O que o filtro de User-Agent aceita: um grupo ou uma família. */
export const DETECTION_UA_SELECTORS = [...DETECTION_UA_GROUP_NAMES, ...DETECTION_UA_FAMILIES] as const;
export type DetectionUaSelector = DetectionUaGroup | DetectionUaFamily;

/** As famílias de uma seleção (grupos abertos), sem repetição. */
export function detectionUaFamilies(selectors: readonly DetectionUaSelector[]): DetectionUaFamily[] {
  const families = new Set<DetectionUaFamily>();
  for (const selector of selectors) {
    if (selector in DETECTION_UA_GROUPS) {
      for (const family of DETECTION_UA_GROUPS[selector as DetectionUaGroup]) families.add(family);
    } else families.add(selector as DetectionUaFamily);
  }
  return [...families];
}

/**
 * Os códigos das recusas (o `code` do erro da API):
 * - `DETECTION_RULE_LIMIT_REACHED`, `DETECTION_LIST_LIMIT_REACHED` e `DETECTION_ENTRY_LIMIT_REACHED`: os tetos;
 * - `DETECTION_LIST_INVALID`: a regra cita uma lista que não existe, ou de outro tipo ou finalidade;
 * - `DETECTION_LIST_IN_USE`: a lista é citada por uma regra e não pode sair;
 * - `DETECTION_SOURCE_INVALID`: o balanceador da regra não existe no cliente;
 * - `DETECTION_KIND_MISMATCH`: a alteração traz a configuração de outro tipo de regra;
 * - `DETECTION_ENTRY_INVALID`: um valor fora do formato do tipo da lista (`details.position`, o primeiro, contando de 1).
 */
export const DETECTION_ERROR_CODES = [
  'DETECTION_RULE_LIMIT_REACHED',
  'DETECTION_LIST_LIMIT_REACHED',
  'DETECTION_ENTRY_LIMIT_REACHED',
  'DETECTION_LIST_INVALID',
  'DETECTION_LIST_IN_USE',
  'DETECTION_SOURCE_INVALID',
  'DETECTION_KIND_MISMATCH',
  'DETECTION_ENTRY_INVALID',
] as const;
export type DetectionErrorCode = (typeof DETECTION_ERROR_CODES)[number];

// --- Quem pode ---

/** Ler as regras e as listas: os administradores (o limite de uma regra ensinaria a quem ataca como passar por baixo). */
export function canReadDetectionRules(role: Role): boolean {
  return role === 'admin_verax' || role === 'admin_cliente';
}

/**
 * Cadastrar, implementar uma sugestão, mudar e desligar as regras, as listas e os parâmetros dos casos de uso
 * (`detection-tuning.ts`): o administrador do cliente e a equipe da Verax (pedido do responsável de 08/12/2026: o "Pedir à
 * Verax" virou "Implementar"). A rota pede `cloud_accounts:write` (os administradores) e o service confere o papel.
 */
export function canWriteDetectionRules(role: Role): boolean {
  return role === 'admin_verax' || role === 'admin_cliente';
}

/** A regra está observando agora: só conta, nenhum achado. */
export function isDetectionRuleObserving(
  rule: { mode: DetectionRuleMode; observeUntil: string | Date | null },
  now: Date,
): boolean {
  if (rule.mode === 'observe') return true;
  if (rule.observeUntil === null) return false;
  return new Date(rule.observeUntil).getTime() > now.getTime();
}

// --- A rota ---

export const DETECTION_ROUTE_MAX_SEGMENTS = 12;
const ROUTE_SEGMENT = /^[a-z0-9._~-]{1,128}$/;

/**
 * Um caminho com curingas, em minúsculas e sem expressão regular: `*` vale um segmento inteiro e `**`, nenhum ou mais
 * (um só por caminho). `/` é a página inicial; `/**`, qualquer caminho. O caminho é comparado depois da normalização do
 * motor (decodificado, minúsculo, sem `.` e `..`): a regra nunca precisa prever a grafia de quem ataca.
 */
export function isDetectionRouteGlob(path: string): boolean {
  if (path === '/') return true;
  if (!path.startsWith('/') || path.length > 256) return false;
  const segments = path.slice(1).split('/');
  if (segments.length > DETECTION_ROUTE_MAX_SEGMENTS) return false;
  let doubles = 0;
  for (const segment of segments) {
    if (segment === '**') doubles += 1;
    else if (segment !== '*' && (!ROUTE_SEGMENT.test(segment) || segment === '.' || segment === '..'))
      return false;
  }
  return doubles <= 1;
}

const ROUTE_ERROR =
  'caminho inválido: minúsculas, até 12 segmentos, `*` no lugar de um segmento e um `**` no máximo';
const routeGlobSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(256)
  .refine(isDetectionRouteGlob, { error: ROUTE_ERROR });
const hostSchema = z
  .string()
  .trim()
  .toLowerCase()
  .pipe(z.string().regex(/^[a-z0-9.-]{1,253}$/, { error: 'host inválido' }));

// --- Os valores das listas ---

const IPV4_OCTET = /^(?:0|[1-9]\d{0,2})$/;

function ipv4Words(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((part) => IPV4_OCTET.test(part) && Number(part) <= 255)) return null;
  return parts.map(Number);
}

/** Os oito grupos de um IPv6 em minúsculas, com o IPv4 embutido no fim (`::ffff:192.0.2.1`). */
function ipv6Groups(text: string): number[] | null {
  let address = text;
  const lastColon = address.lastIndexOf(':');
  const last = address.slice(lastColon + 1);
  if (last.includes('.')) {
    const v4 = ipv4Words(last);
    if (v4 === null) return null;
    const [a = 0, b = 0, c = 0, d = 0] = v4;
    address = `${address.slice(0, lastColon + 1)}${(a * 256 + b).toString(16)}:${(c * 256 + d).toString(16)}`;
  }
  const halves = address.split('::');
  if (halves.length > 2) return null;
  const [head = [], rest = []] = halves.map((half) => (half === '' ? [] : half.split(':')));
  const groups = [...head, ...rest];
  if (!groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))) return null;
  const missing = 8 - groups.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  return [...head, ...new Array<string>(missing).fill('0'), ...rest].map((group) =>
    Number.parseInt(group, 16),
  );
}

/** O IPv6 na forma curta (RFC 5952): minúsculas, sem zero à esquerda, a maior sequência de zeros como `::`. */
function formatIpv6(groups: readonly number[]): string {
  let best = { start: -1, length: 0 };
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i += 1;
      continue;
    }
    let end = i;
    while (end < 8 && groups[end] === 0) end += 1;
    if (end - i > best.length && end - i > 1) best = { start: i, length: end - i };
    i = end;
  }
  const hex = groups.map((group) => group.toString(16));
  if (best.start < 0) return hex.join(':');
  const head = hex.slice(0, best.start).join(':');
  const tail = hex.slice(best.start + best.length).join(':');
  return `${head}::${tail}`;
}

/** A faixa não tem bit de máquina. */
function isNetwork(words: readonly number[], bits: number, prefix: number): boolean {
  return words.every((word, i) => {
    const kept = Math.min(bits, Math.max(0, prefix - i * bits));
    return word % 2 ** (bits - kept) === 0;
  });
}

/**
 * Endereço ou faixa, na forma em que é guardada (o mesmo endereço escrito de dois jeitos é um só): IPv4 de /8 a /32 e
 * IPv6 de /16 a /128, sem bit de máquina; o endereço sozinho vira o /32 (ou /128). O IPv4 mapeado em IPv6 vira IPv4.
 */
export function normalizeDetectionCidr(text: string): string | null {
  const [address = '', prefixText, ...rest] = text.trim().toLowerCase().split('/');
  if (rest.length > 0 || (prefixText !== undefined && !/^(?:0|[1-9]\d{0,2})$/.test(prefixText))) return null;
  const v4 = ipv4Words(address);
  if (v4 !== null) {
    const prefix = prefixText === undefined ? 32 : Number(prefixText);
    if (prefix < 8 || prefix > 32 || !isNetwork(v4, 8, prefix)) return null;
    return `${v4.join('.')}/${prefix}`;
  }
  const v6 = address.length <= 45 ? ipv6Groups(address) : null;
  if (v6 === null) return null;
  const prefix = prefixText === undefined ? 128 : Number(prefixText);
  // O IPv4 mapeado (`::ffff:0:0/96`): o endereço é o IPv4, e o prefixo sai da escala dele.
  if (v6.slice(0, 5).every((group) => group === 0) && v6[5] === 0xffff && prefix >= 104) {
    const [g6 = 0, g7 = 0] = v6.slice(6);
    return normalizeDetectionCidr(`${g6 >> 8}.${g6 & 255}.${g7 >> 8}.${g7 & 255}/${prefix - 96}`);
  }
  if (prefix < 16 || prefix > 128 || !isNetwork(v6, 16, prefix)) return null;
  return `${formatIpv6(v6)}/${prefix}`;
}

/** A impressão JA4 do TLS: `t13d1516h2_8daaf6152771_02713d6af862`. */
const JA4 = /^[tqd]\d{2}[di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/;
const DOMAIN_LABEL = /^[a-z0-9-]{1,63}$/;

/** Um nome de domínio literal (sem curinga), com pelo menos dois rótulos, nenhum começando ou terminando em hífen. */
function isDomain(value: string): boolean {
  const labels = value.split('.');
  return (
    value.length <= 253 &&
    labels.length >= 2 &&
    labels.every((label) => DOMAIN_LABEL.test(label) && !label.startsWith('-') && !label.endsWith('-'))
  );
}

const hasControl = (value: string): boolean =>
  [...value].some((char) => {
    const code = char.charCodeAt(0);
    return code < 32 || code === 127;
  });

/** Um valor da lista, na forma em que é guardado e comparado; null fora do formato do tipo. */
export function normalizeDetectionValue(kind: DetectionListKind, raw: string): string | null {
  const text = raw.trim();
  switch (kind) {
    case 'ip_cidr':
      return normalizeDetectionCidr(text);
    case 'ja4': {
      const value = text.toLowerCase();
      return JA4.test(value) ? value : null;
    }
    case 'domain': {
      const value = text.toLowerCase().replace(/\.$/, '');
      return isDomain(value) ? value : null;
    }
    case 'string':
      return text.length >= 1 && text.length <= 200 && !hasControl(text) ? text : null;
  }
}

// --- Os campos ---

/** Uma linha de texto: sem caractere de controle e sem espaço nas pontas. */
const line = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((value) => !hasControl(value), { error: 'caractere de controle não é permitido' });

const uniqueList = <T extends z.ZodType>(item: T, max: number) =>
  z
    .array(item)
    .max(max)
    .refine((list) => new Set(list).size === list.length, { error: 'valor repetido' });

const levelSchema = z.int().min(DETECTION_RULE_LEVEL_MIN).max(DETECTION_RULE_LEVEL_MAX);
const mitreSchema = z.string().regex(MITRE_TECHNIQUE_PATTERN, { error: 'técnica inválida' }).nullable();
const observeHoursSchema = z.int().min(0).max(DETECTION_OBSERVE_MAX_HOURS);
const listIdsSchema = (min: number) =>
  uniqueList(z.uuid(), DETECTION_RULE_LISTS_MAX).refine((ids) => ids.length >= min, {
    error: 'informe ao menos uma lista',
  });
const userId = z.string().max(64).nullable();
const instant = z.iso.datetime();

/** A configuração de uma regra `route_rate`, versão 1. */
export const routeRateSpecSchema = z.strictObject({
  specVersion: z.literal(1),
  /** O balanceador (a fonte `elb_logs`); null: todos os do cliente. */
  sourceId: z.uuid().nullable(),
  /** O host exato (o SNI que casou com o certificado); null: qualquer um. */
  host: hostSchema.nullable(),
  path: routeGlobSchema,
  /** Vazios: todos. */
  methods: uniqueList(z.enum(DETECTION_HTTP_METHODS), DETECTION_HTTP_METHODS.length),
  statusClasses: uniqueList(z.enum(DETECTION_STATUS_CLASSES), DETECTION_STATUS_CLASSES.length),
  userAgents: uniqueList(z.enum(DETECTION_UA_SELECTORS), 20),
  key: z.enum(DETECTION_RATE_KEYS),
  threshold: z.int().min(1).max(DETECTION_RATE_THRESHOLD_MAX),
  windowMinutes: z.int().min(1).max(DETECTION_RATE_WINDOW_MAX_MINUTES),
  /** Listas `ip_cidr` de finalidade `allow`: o endereço delas não conta. */
  allowListIds: listIdsSchema(0),
});
export type RouteRateSpec = z.infer<typeof routeRateSpecSchema>;

/** A configuração de uma regra `ioc_match`, versão 1. */
export const iocMatchSpecSchema = z
  .strictObject({
    specVersion: z.literal(1),
    /** Listas de finalidade `ioc`: `ip_cidr` (endereços) ou `ja4` (impressões do TLS). */
    listIds: listIdsSchema(1),
    /**
     * Procurar no tráfego: os endereços nos logs dos balanceadores (990601) e as impressões JA4 no log do WAF lido de
     * passagem (990603).
     */
    albTraffic: z.boolean(),
    /** Procurar no endereço de origem dos achados das outras fontes (990602). */
    findings: z.boolean(),
  })
  .refine((spec) => spec.albTraffic || spec.findings, { error: 'escolha onde procurar', path: ['findings'] });
export type IocMatchSpec = z.infer<typeof iocMatchSpecSchema>;

export const DETECTION_RULE_SPEC_SCHEMAS = {
  route_rate: routeRateSpecSchema,
  ioc_match: iocMatchSpecSchema,
} as const;
export type DetectionRuleSpec = RouteRateSpec | IocMatchSpec;

/** Uma lista que a configuração cita: os tipos que ela pode ter e a finalidade. */
export interface DetectionListNeed {
  id: string;
  kinds: readonly DetectionListKind[];
  purpose: DetectionListPurpose;
}

/**
 * Os tipos de lista de cada uso: a isenção da regra de limite é de endereços; a lista de IOCs é de endereços ou de
 * impressões JA4 (procuradas no log do WAF lido de passagem, 990603).
 */
const ALLOW_LIST_KINDS: readonly DetectionListKind[] = ['ip_cidr'];
const IOC_LIST_KINDS: readonly DetectionListKind[] = ['ip_cidr', 'ja4'];

/** As listas que uma configuração cita, com os tipos e a finalidade que cada uma tem de ter. */
export function detectionSpecLists(kind: DetectionRuleKind, spec: DetectionRuleSpec): DetectionListNeed[] {
  if (kind === 'route_rate') {
    return (spec as RouteRateSpec).allowListIds.map((id) => ({
      id,
      kinds: ALLOW_LIST_KINDS,
      purpose: 'allow',
    }));
  }
  return (spec as IocMatchSpec).listIds.map((id) => ({ id, kinds: IOC_LIST_KINDS, purpose: 'ioc' }));
}

/** A lista serve ao que a configuração pede: um dos tipos e a finalidade. */
export function detectionListFits(
  need: Pick<DetectionListNeed, 'kinds' | 'purpose'>,
  list: { kind: string; purpose: string },
): boolean {
  return (need.kinds as readonly string[]).includes(list.kind) && list.purpose === need.purpose;
}

// --- As regras ---

const ruleFields = {
  name: line(80),
  level: levelSchema,
  mitre: mitreSchema.optional(),
  /** Padrão `alert`: alerta depois da observação. `observe` observa até alguém mudar. */
  mode: z.enum(DETECTION_RULE_MODES).optional(),
  /** Horas de observação a partir de agora (padrão 24; 0 alerta já). */
  observeHours: observeHoursSchema.optional(),
  enabled: z.boolean().optional(),
};

/** `POST /v1/detection-rules`. */
export const detectionRuleCreateSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('route_rate'), spec: routeRateSpecSchema, ...ruleFields }),
  z.strictObject({ kind: z.literal('ioc_match'), spec: iocMatchSpecSchema, ...ruleFields }),
]);
export type DetectionRuleCreate = z.infer<typeof detectionRuleCreateSchema>;

/** `PATCH /v1/detection-rules/:id`: o tipo não muda (é outra regra), e a configuração nova é do mesmo tipo. */
export const detectionRuleUpdateSchema = z
  .strictObject({
    name: line(80).optional(),
    spec: z.union([routeRateSpecSchema, iocMatchSpecSchema]).optional(),
    level: levelSchema.optional(),
    mitre: mitreSchema.optional(),
    mode: z.enum(DETECTION_RULE_MODES).optional(),
    observeHours: observeHoursSchema.optional(),
    enabled: z.boolean().optional(),
  })
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    error: 'informe ao menos um campo',
  });
export type DetectionRuleUpdate = z.infer<typeof detectionRuleUpdateSchema>;

const ruleBase = {
  id: z.uuid(),
  name: z.string().min(1).max(80),
  level: levelSchema,
  mitre: mitreSchema,
  mode: z.enum(DETECTION_RULE_MODES),
  /** Até quando observa; null: sem observação marcada. */
  observeUntil: instant.nullable(),
  /** Observando agora: nada vira achado, só a contagem. */
  observing: z.boolean(),
  enabled: z.boolean(),
  /** Detecções vistas desde a criação (aproximado: um reinício do worker pode contar a mesma de novo). */
  matchCount: z.int().min(0),
  lastMatchAt: instant.nullable(),
  createdAt: instant,
  createdBy: userId,
  updatedAt: instant,
  updatedBy: userId,
};

export const detectionRuleSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...ruleBase, kind: z.literal('route_rate'), spec: routeRateSpecSchema }),
  z.strictObject({ ...ruleBase, kind: z.literal('ioc_match'), spec: iocMatchSpecSchema }),
]);
export type DetectionRule = z.infer<typeof detectionRuleSchema>;

export const detectionRuleListSchema = z.strictObject({
  items: z.array(detectionRuleSchema).max(DETECTION_RULES_LIMIT),
  limit: z.literal(DETECTION_RULES_LIMIT),
});
export type DetectionRuleList = z.infer<typeof detectionRuleListSchema>;

// --- As listas ---

export const detectionListSchema = z.strictObject({
  id: z.uuid(),
  name: z.string().min(1).max(80),
  kind: z.enum(DETECTION_LIST_KINDS),
  purpose: z.enum(DETECTION_LIST_PURPOSES),
  description: z.string().max(200).nullable(),
  /** Valores na lista, vencidos inclusive. */
  entries: z.int().min(0),
  createdAt: instant,
  createdBy: userId,
  updatedAt: instant,
  updatedBy: userId,
});
export type DetectionList = z.infer<typeof detectionListSchema>;

export const detectionListListSchema = z.strictObject({
  items: z.array(detectionListSchema).max(DETECTION_LISTS_LIMIT),
  limit: z.literal(DETECTION_LISTS_LIMIT),
});
export type DetectionListList = z.infer<typeof detectionListListSchema>;

/** `POST /v1/detection-lists`. */
export const detectionListCreateSchema = z.strictObject({
  name: line(80),
  kind: z.enum(DETECTION_LIST_KINDS),
  purpose: z.enum(DETECTION_LIST_PURPOSES),
  description: line(200).nullable().optional(),
});
export type DetectionListCreate = z.infer<typeof detectionListCreateSchema>;

/** `PATCH /v1/detection-lists/:id`: o tipo e a finalidade não mudam (os valores e as regras dependem deles). */
export const detectionListUpdateSchema = z
  .strictObject({
    name: line(80).optional(),
    description: line(200).nullable().optional(),
  })
  .refine((body) => body.name !== undefined || body.description !== undefined, {
    error: 'informe ao menos um campo',
  });
export type DetectionListUpdate = z.infer<typeof detectionListUpdateSchema>;

export const detectionListEntrySchema = z.strictObject({
  id: z.uuid(),
  value: z.string().min(1).max(256),
  note: z.string().max(120).nullable(),
  expiresAt: instant.nullable(),
  /** Vencido, não vale mais (e continua na lista até ser tirado). */
  active: z.boolean(),
  createdAt: instant,
  createdBy: userId,
});
export type DetectionListEntry = z.infer<typeof detectionListEntrySchema>;

/** `GET /v1/detection-lists/:id/entries`: em páginas, dos mais novos. */
export const detectionListEntriesQuerySchema = withPagination({});
export type DetectionListEntriesQuery = z.infer<typeof detectionListEntriesQuerySchema>;
export const detectionListEntriesSchema = paginatedSchema(detectionListEntrySchema);
export type DetectionListEntries = z.infer<typeof detectionListEntriesSchema>;

/** `POST /v1/detection-lists/:id/entries`: até 500 de uma vez; o valor que já está na lista fica como estava. */
export const detectionListEntriesAddSchema = z.strictObject({
  entries: z
    .array(
      z.strictObject({
        value: z.string().trim().min(1).max(256),
        note: line(120).optional(),
        expiresAt: instant.optional(),
      }),
    )
    .min(1)
    .max(DETECTION_ENTRIES_PER_REQUEST),
});
export type DetectionListEntriesAdd = z.infer<typeof detectionListEntriesAddSchema>;

export const detectionListEntriesAddResultSchema = z.strictObject({
  added: z.int().min(0),
  /** Já estavam na lista (ou vieram repetidos no pedido). */
  duplicates: z.int().min(0),
});
export type DetectionListEntriesAddResult = z.infer<typeof detectionListEntriesAddResultSchema>;

/** A validade de um valor: no futuro, e até 365 dias a partir de agora. */
export function isDetectionEntryExpiryValid(expiresAt: Date, now: Date): boolean {
  const ahead = expiresAt.getTime() - now.getTime();
  return ahead > 0 && ahead <= DETECTION_ENTRY_MAX_VALIDITY_DAYS * 24 * 60 * 60 * 1000;
}
