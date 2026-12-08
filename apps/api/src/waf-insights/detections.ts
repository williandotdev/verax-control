import { DETECTION_UA_GROUPS, WAF_IOC_JA4_RULE, type WafInsightsRuleId } from '@verax/shared';
import { loginRouteLength } from '../weblogs/login-paths.js';
import { maskPath, normalizePath } from '../weblogs/path.js';
import { matchProbe, type ProbeFamily } from '../weblogs/probes.js';
import { classifyUserAgent, TOOL_FAMILIES, type UaFamily } from '../weblogs/user-agent.js';
import { WAF_INSIGHTS_RULES } from './rules.js';
import type { Ja4Row, RouteRow, WafAction } from './rows.js';

/**
 * As regras do log do WAF sobre as contagens de uma janela (5 minutos): funções puras, sem banco e sem AWS. Quem chama
 * (`waf-insights-job.ts`) traz as linhas das duas consultas, o que a linha de base do cliente sabe de cada impressão JA4
 * e as listas de IOCs; o que volta são as detecções, cada uma com o que a evidência precisa.
 *
 * O User-Agent é escolhido por quem pede: ele acusa (cliente de script) e descreve, e sozinho nunca isenta. A impressão JA4
 * é do TLS do cliente; a de um navegador comum é a mesma para milhões de pessoas, e por isso a linha de base importa: a
 * impressão já estabelecida no cliente (vista em muitas horas de vários dias) pede limites maiores, e a nova é o sinal.
 *
 * A impressão estabelecida nunca cala o cliente de script nem a ferramenta: a JA4 do python-requests ou do Go é a mesma
 * para todo programa da mesma biblioteca, e o atacante ativo por dias a deixaria estabelecida. Ela só vale junto com o que
 * o script não é: o navegador na administração (990701) e a biblioteca do app móvel (okhttp, Dart) na API (990700). A
 * integração legítima de script entra como exceção do cliente. E a impressão que gerou achado na janela não é aprendida
 * (`holdBaseline`): o ataque que dura não vira a linha de base.
 */

/** Os limites, por janela de 5 minutos. É aqui que se ajustam (e o teste e a tabela da arquitetura junto). */
export const WAF_THRESHOLDS = {
  /** 990700: requisições liberadas de um cliente de script numa rota da aplicação. Ferramenta de ataque: 1 basta. */
  scriptRequests: 20,
  /** 990701: rotas de administração ou de sonda diferentes, ou requisições a elas, liberadas para a mesma impressão. */
  probeRoutes: 3,
  probeRequests: 10,
  /** 990702: um endereço por requisição (requisições até 1,5 vez os endereços), com pelo menos estes endereços. */
  spreadClients: 30,
  spreadRatio: 1.5,
  /**
   * 990702: User-Agents distintos, e pelo menos esta fração das requisições (um User-Agent quase por requisição). Pela
   * fração dos endereços, a população pequena e variada de madrugada (versões de iOS e Chrome, navegadores dentro de apps)
   * passaria do limite; a troca de User-Agent de um ator pesa nas requisições.
   */
  rotationAgents: 10,
  rotationShare: 0.5,
  /** A impressão estabelecida no cliente multiplica os limites da 990702. */
  establishedFactor: 3,
  /** 990703: requisições ou endereços da impressão nova numa rota de autenticação ou sensível; e o nível alto. */
  newJa4Requests: 5,
  newJa4Clients: 3,
  newJa4High: 50,
  /** 990704: identificadores distintos na mesma rota, e pelo menos esta fração das requisições; e o crítico. */
  enumIdentifiers: 30,
  enumShare: 0.5,
  enumCritical: 300,
  /**
   * 990704: com até estes endereços, ou com pelo menos estes identificadores por endereço, a enumeração vale de qualquer
   * impressão. Fora disso (a multidão, cada usuário lendo o próprio registro, identificadores perto dos endereços), só vale
   * de impressão nova depois do aprendizado, ou de cliente de script.
   */
  enumFewClients: 3,
  enumPerClient: 10,
  /** 990705: requisições das listas de reputação que passaram (as de assinatura de ataque: 1 basta). */
  reputationRequests: 50,
  /** Achados de cada regra por janela; o resto é contado e fica de fora. */
  maxPerRule: 10,
} as const;

/** Horas distintas em que a impressão precisa ter sido vista, e há quantos dias, para ser estabelecida no cliente. */
export const JA4_ESTABLISHED_HOURS = 48;
export const JA4_ESTABLISHED_DAYS = 3;
/** Uma impressão é nova enquanto a primeira vez dela for de menos de um dia, ou se não for vista há 7 dias. */
export const JA4_YOUNG_MS = 24 * 60 * 60 * 1000;
export const JA4_FORGET_MS = 7 * 24 * 60 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

// --- As rotas ---

/**
 * O tipo da rota, do mais específico ao mais geral: sonda conhecida, administração, autenticação, sensível (de aplicações
 * financeiras), arquivo estático, a página inicial, API (com `api`, versão ou identificador) e o resto (página).
 */
export type WafRouteKind = 'probe' | 'admin' | 'auth' | 'sensitive' | 'static' | 'root' | 'api' | 'page';

export interface RouteInfo {
  /** A rota mascarada pelo nó (`weblogs/path.ts`): a única forma que sai daqui. */
  masked: string;
  kind: WafRouteKind;
  probe: ProbeFamily | null;
  /** A sonda é de segredo (`.env`, `.git`, chaves, dumps): nunca é tráfego legítimo. */
  secret: boolean;
  /** Tem um identificador (a consulta o trocou por `0`). */
  parametrized: boolean;
}

const ADMIN_WORDS: ReadonlySet<string> = new Set([
  'admin',
  'administrator',
  'administracao',
  'backoffice',
  'console',
  'manager',
  'management',
  'internal',
  'private',
  'debug',
  'metrics',
  'server-status',
  'swagger',
  'swagger-ui',
  'api-docs',
  'openapi',
  'jenkins',
  'cgi-bin',
  'phpmyadmin',
  'wp-admin',
]);
const AUTH_WORDS: ReadonlySet<string> = new Set([
  'auth',
  'oauth',
  'oauth2',
  'token',
  'tokens',
  'session',
  'sessions',
  'password',
  'senha',
  'otp',
  'mfa',
  '2fa',
  'reset',
  'register',
  'signup',
  'cadastro',
]);
const SENSITIVE_WORDS: ReadonlySet<string> = new Set([
  'balance',
  'saldo',
  'wallet',
  'carteira',
  'payment',
  'payments',
  'pagamento',
  'pagamentos',
  'transfer',
  'transferencia',
  'pix',
  'withdraw',
  'saque',
  'statement',
  'extrato',
]);
const STATIC_SUFFIXES = [
  '.js',
  '.mjs',
  '.css',
  '.map',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.svg',
  '.ico',
  '.webp',
  '.avif',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.txt',
  '.xml',
  '.webmanifest',
];
const VERSION = /^v\d{1,3}$/;

export function routeInfo(route: string): RouteInfo {
  const path = normalizePath(route);
  const segments = path.segments;
  const masked = maskPath(path);
  const parametrized = segments.includes('0');
  const probe = matchProbe(segments);
  const base = { masked, probe: probe?.family ?? null, secret: probe?.secret === true, parametrized };
  const last = segments.at(-1) ?? '';
  const words = (set: ReadonlySet<string>) =>
    segments.some((segment) => set.has(segment) || set.has(segment.split('.')[0] ?? ''));
  if (probe !== null) return { ...base, kind: 'probe' };
  if (words(ADMIN_WORDS)) return { ...base, kind: 'admin' };
  if (loginRouteLength(segments) > 0 || words(AUTH_WORDS)) return { ...base, kind: 'auth' };
  if (words(SENSITIVE_WORDS)) return { ...base, kind: 'sensitive' };
  if (STATIC_SUFFIXES.some((suffix) => last.endsWith(suffix))) return { ...base, kind: 'static' };
  if (segments.length === 0) return { ...base, kind: 'root' };
  if (
    parametrized ||
    segments.some((segment) => segment === 'api' || segment === 'graphql' || VERSION.test(segment))
  ) {
    return { ...base, kind: 'api' };
  }
  return { ...base, kind: 'page' };
}

/** A rota que não é da vitrine pública: a da aplicação (API, autenticação, sensível) e a de administração ou sonda. */
export function isApplicationRoute(kind: WafRouteKind): boolean {
  return kind !== 'static' && kind !== 'root' && kind !== 'page';
}

// --- Os clientes ---

const SCRIPT_FAMILIES: ReadonlySet<string> = new Set([
  ...DETECTION_UA_GROUPS.script,
  ...TOOL_FAMILIES,
  'empty',
]);
const TOOLS: ReadonlySet<string> = new Set(TOOL_FAMILIES);

/**
 * Bibliotecas HTTP e ferramentas que o classificador do ALB (`weblogs/user-agent.ts`) não nomeia: a família fica `other`
 * (o `undici`, cliente HTTP do Node.js, vira `node`), mas o cliente é de script. As mesmas palavras levam a requisição à
 * consulta das rotas (`SCRIPT_AGENT_WORDS`).
 */
const EXTRA_SCRIPT_AGENTS = [
  'httpx',
  'aiohttp',
  'libwww',
  'perl',
  'ruby',
  'scrapy',
  'httpie',
  'insomnia',
  'powershell',
  'restsharp',
  'reqwest',
  'dart',
] as const;

const uaText = (row: Pick<RouteRow, 'uaSample' | 'agent'>): string => row.uaSample ?? row.agent ?? '';

/** A família do User-Agent da linha: pela amostra; sem ela, pela primeira palavra; sem nada, `empty`. */
export function familyOf(row: Pick<RouteRow, 'uaSample' | 'agent'>): UaFamily {
  const text = uaText(row);
  const { family } = classifyUserAgent(text);
  return family === 'other' && text.toLowerCase().includes('undici') ? 'node' : family;
}

export function isScriptFamily(family: string): boolean {
  return SCRIPT_FAMILIES.has(family);
}

/** A linha é de cliente de script: pela família, ou pelas bibliotecas que o classificador não nomeia. */
export function isScriptRow(row: Pick<RouteRow, 'uaSample' | 'agent'>): boolean {
  const family = familyOf(row);
  if (isScriptFamily(family)) return true;
  if (family !== 'other') return false;
  const text = uaText(row).toLowerCase();
  return EXTRA_SCRIPT_AGENTS.some((word) => text.includes(word));
}

/**
 * A biblioteca HTTP dos apps móveis (okhttp no Android, Dart no Flutter): é cliente de script para as regras, mas é também
 * o app do próprio cliente, com a impressão TLS do sistema do celular. Só ela, e só com a impressão já conhecida do cliente,
 * deixa de acusar na 990700; nas outras regras é script como as demais.
 */
export function isAppStackRow(row: Pick<RouteRow, 'uaSample' | 'agent'>): boolean {
  if (familyOf(row) === 'okhttp') return true;
  const text = uaText(row).toLowerCase();
  return text.startsWith('dart') || text.includes('dart:io');
}

/** O script que não é a biblioteca de app móvel: a ferramenta e a biblioteca de programa (python, curl, Go, Node.js). */
export function isToolingRow(row: Pick<RouteRow, 'uaSample' | 'agent'>): boolean {
  return isScriptRow(row) && !isAppStackRow(row);
}

// --- O que a linha de base sabe ---

/** O que a linha de base do cliente sabe de uma impressão. */
export interface Ja4Seen {
  firstSeenAt: Date;
  lastSeenAt: Date;
  seenHours: number;
}

export interface Ja4Knowledge {
  /** A linha de base do tipo ainda aprende (menos de 7 dias): nenhuma impressão é dita nova. */
  learning: boolean;
  /** A impressão, se já vista (pelo valor em claro: quem resume é a leitura). */
  seen(ja4: string): Ja4Seen | null;
}

export function isEstablished(seen: Ja4Seen | null, nowMs: number): boolean {
  return (
    seen !== null &&
    seen.seenHours >= JA4_ESTABLISHED_HOURS &&
    nowMs - seen.firstSeenAt.getTime() >= JA4_ESTABLISHED_DAYS * DAY_MS &&
    nowMs - seen.lastSeenAt.getTime() < JA4_FORGET_MS
  );
}

export function isNewJa4(seen: Ja4Seen | null, nowMs: number): boolean {
  if (seen === null) return true;
  if (nowMs - seen.lastSeenAt.getTime() >= JA4_FORGET_MS) return true;
  return nowMs - seen.firstSeenAt.getTime() < JA4_YOUNG_MS;
}

// --- As detecções ---

/** Uma lista de IOCs do cliente com impressões JA4, já compilada (`detection-rules/compile.ts`). */
export interface Ja4Ioc {
  /** O id da regra do cliente. */
  id: string;
  name: string;
  level: number;
  technique: string | null;
  alerting: boolean;
  ja4s: ReadonlySet<string>;
}

export type WafHitRule = WafInsightsRuleId | typeof WAF_IOC_JA4_RULE;

export interface WafHitCounters {
  requests: number;
  allowed: number;
  clients: number;
  userAgents: number;
  countries: number;
  identifiers: number;
  routes: number;
}

export interface WafHit {
  rule: WafHitRule;
  level: number;
  ja4: string | null;
  /** A família do User-Agent que separa os achados da 990700; null nas outras. */
  family: UaFamily | null;
  /** A rota principal (a mais pedida), mascarada. */
  route: RouteInfo | null;
  managed: string | null;
  /** As linhas das rotas que contaram, da mais pedida para a menos. */
  rows: RouteRow[];
  /** A linha da impressão, quando a regra é dela. */
  ja4Row: Ja4Row | null;
  counters: WafHitCounters;
  firstMs: number;
  lastMs: number;
  /** O endereço único da detecção (um só endereço contou); null quando é de muitos. */
  client: string | null;
  uaSample: string | null;
  families: UaFamily[];
  probeFamilies: ProbeFamily[];
  /** Horas em que a linha de base viu a impressão; null se nunca. */
  ja4SeenHours: number | null;
  notes: Set<string>;
  techniques: string[];
  /**
   * A impressão desta detecção não é aprendida pela linha de base nesta janela (o achado que virou exceção é aprendido:
   * quem decide é quem grava). Vale nas regras de ator (990700, fora a biblioteca de app móvel, 990701, 990702, 990704 e
   * 990603). A 990703 não segura: a JA4 nova legítima (a versão nova do navegador) precisa deixar de ser nova; e a 990705
   * acusa o conteúdo da requisição, e não o cliente TLS.
   */
  holdBaseline: boolean;
  /** Só na 990603: a regra do cliente. */
  ioc?: { id: string; name: string; alerting: boolean };
}

export interface DetectionInput {
  window: { fromMs: number; toMs: number };
  ja4Rows: readonly Ja4Row[];
  ja4Truncated: boolean;
  routeRows: readonly RouteRow[];
  routesTruncated: boolean;
  knowledge: Ja4Knowledge;
  iocs: readonly Ja4Ioc[];
  nowMs: number;
}

export interface DetectionOutput {
  hits: WafHit[];
  /** Detecções além do teto por regra, que ficaram de fora. */
  dropped: number;
  /** As impressões das detecções de ator que ficaram além do teto: também não são aprendidas (`holdBaseline`). */
  droppedJa4s: ReadonlySet<string>;
}

const ALLOWED: ReadonlySet<WafAction> = new Set(['allow']);
const ATTACK_GROUPS: ReadonlySet<string> = new Set([
  'core-rule-set',
  'sql-database',
  'known-bad-inputs',
  'linux-os',
  'unix-os',
  'windows-os',
  'php-app',
  'wordpress-app',
  'admin-protection',
  'atp',
  'acfp',
]);
/**
 * Regras do conjunto básico que o próprio cliente costuma deixar em contagem por falso positivo: não acusam sozinhas. Pelo
 * rótulo que a AWS grava (`core-rule-set:NoUserAgent_Header`, `core-rule-set:SizeRestrictions_Body`), sem diferenciar
 * maiúsculas. A consulta já não as traz (`queries.ts`, `CORE_RULE_SET_ATTACKS`); aqui é a segunda trava.
 */
const NOISY_MANAGED = [/^core-rule-set:SizeRestrictions_/i, /^core-rule-set:NoUserAgent_Header$/i];

/** As regras cujo achado segura o aprendizado da impressão (`WafHit.holdBaseline`). */
const HOLDING_RULES: ReadonlySet<WafHitRule> = new Set([
  '990700',
  '990701',
  '990702',
  '990704',
  WAF_IOC_JA4_RULE,
]);

function sumRows(rows: readonly RouteRow[], pick: (row: RouteRow) => number): number {
  return rows.reduce((sum, row) => Math.min(Number.MAX_SAFE_INTEGER, sum + pick(row)), 0);
}

function span(rows: readonly { firstMs: number; lastMs: number }[]): { firstMs: number; lastMs: number } {
  if (rows.length === 0) return { firstMs: 0, lastMs: 0 };
  return {
    firstMs: Math.min(...rows.map((row) => row.firstMs)),
    lastMs: Math.max(...rows.map((row) => row.lastMs)),
  };
}

function byRequests<T extends { requests: number }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => b.requests - a.requests);
}

function groupBy<T>(items: readonly T[], key: (item: T) => string | null): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const at = key(item);
    if (at === null) continue;
    const list = groups.get(at);
    if (list === undefined) groups.set(at, [item]);
    else list.push(item);
  }
  return groups;
}

/** A detecção a partir das linhas das rotas de uma impressão (ou de uma regra gerenciada). */
function routeHit(
  rule: WafHitRule,
  level: number,
  rows: readonly RouteRow[],
  extra: Partial<WafHit> & { notes?: Set<string> },
  context: { ja4Rows: ReadonlyMap<string, Ja4Row>; knowledge: Ja4Knowledge; truncated: boolean },
): WafHit {
  const sorted = byRequests(rows);
  const [top] = sorted;
  const ja4 = extra.ja4 !== undefined ? extra.ja4 : (top?.ja4 ?? null);
  const routes = new Set(sorted.map((row) => routeInfo(row.route).masked));
  const clients = sumRows(sorted, (row) => row.clients);
  const singleClient =
    sorted.length > 0 && sorted.every((row) => row.clients === 1 && row.ipSample === top?.ipSample)
      ? (top?.ipSample ?? null)
      : null;
  const families = [...new Set(sorted.map(familyOf))];
  const probeFamilies = [
    ...new Set(sorted.flatMap((row) => routeInfo(row.route).probe ?? [])),
  ] as ProbeFamily[];
  const notes = extra.notes ?? new Set<string>();
  if (context.truncated) notes.add('counts_are_floor');
  if (sorted.length > 1 && singleClient === null) notes.add('clients_summed');
  const ja4Row = ja4 === null ? null : (context.ja4Rows.get(ja4) ?? null);
  const seen = ja4 === null ? null : context.knowledge.seen(ja4);
  const { firstMs, lastMs } = span(sorted);
  return {
    rule,
    level,
    ja4,
    family: extra.family ?? null,
    route: top === undefined ? null : routeInfo(top.route),
    managed: extra.managed ?? null,
    rows: sorted,
    ja4Row,
    counters: {
      requests: sumRows(sorted, (row) => row.requests),
      allowed: sumRows(sorted, (row) => (ALLOWED.has(row.action) ? row.requests : 0)),
      clients,
      userAgents: ja4Row?.agents ?? families.length,
      countries: ja4Row?.countries ?? 0,
      identifiers: sumRows(sorted, (row) => row.identifiers),
      routes: routes.size,
    },
    firstMs,
    lastMs,
    client: singleClient,
    uaSample: top?.uaSample ?? null,
    families,
    probeFamilies,
    ja4SeenHours: seen?.seenHours ?? null,
    notes,
    techniques: rule === WAF_IOC_JA4_RULE ? [] : [...WAF_INSIGHTS_RULES[rule].techniques],
    holdBaseline: extra.holdBaseline ?? HOLDING_RULES.has(rule),
  };
}

/** As detecções de uma janela. */
export function detectWafWindow(input: DetectionInput): DetectionOutput {
  const { knowledge, nowMs } = input;
  const ja4Rows = new Map(input.ja4Rows.map((row) => [row.ja4, row]));
  const context = { ja4Rows, knowledge, truncated: input.routesTruncated };
  const established = (ja4: string | null) => ja4 !== null && isEstablished(knowledge.seen(ja4), nowMs);
  /** A impressão nova para o cliente, depois do aprendizado (sem impressão, não dá para dizer: não é nova). */
  const fresh = (ja4: string | null) =>
    ja4 !== null && !knowledge.learning && isNewJa4(knowledge.seen(ja4), nowMs);
  const rows = input.routeRows.map((row) => ({ row, info: routeInfo(row.route) }));
  const out: WafHit[] = [];

  // 990700: cliente de script com requisições liberadas em rota da aplicação, por impressão e família.
  const scripts = groupBy(
    rows.filter(({ row, info }) => ALLOWED.has(row.action) && isApplicationRoute(info.kind)),
    ({ row }) => (isScriptRow(row) ? `${row.ja4 ?? '-'}|${familyOf(row)}` : null),
  );
  for (const [key, group] of scripts) {
    const family = key.slice(key.indexOf('|') + 1) as UaFamily;
    const ja4 = group[0]?.row.ja4 ?? null;
    const tool = TOOLS.has(family);
    const requests = sumRows(
      group.map(({ row }) => row),
      (row) => row.requests,
    );
    if (!tool && requests < WAF_THRESHOLDS.scriptRequests) continue;
    // A biblioteca de app móvel só acusa com a impressão nova para o cliente, depois do aprendizado: a conhecida é o app
    // dele, e sem impressão (o WAF que não grava a JA4) não dá para dizer que é nova. O script de programa e a ferramenta
    // acusam sempre, de impressão estabelecida também.
    const app = !tool && group.every(({ row }) => isAppStackRow(row));
    if (app && !fresh(ja4)) continue;
    const sensitive = group.some(({ info }) => info.kind !== 'api');
    const notes = new Set<string>(['script_client']);
    if (app) notes.add('mobile_app_library');
    out.push(
      routeHit(
        '990700',
        tool || sensitive ? 10 : 7,
        group.map(({ row }) => row),
        // A impressão nova do app aprende (deixa de ser nova em um dia); a do script fica de fora.
        { ja4, family, notes, holdBaseline: !app },
        context,
      ),
    );
  }

  // 990701: sondagem de caminhos sensíveis ou de administração liberada, por impressão.
  const probes = groupBy(
    rows.filter(
      ({ row, info }) => ALLOWED.has(row.action) && (info.kind === 'probe' || info.kind === 'admin'),
    ),
    ({ row }) => row.ja4 ?? '-',
  );
  for (const group of probes.values()) {
    const ja4 = group[0]?.row.ja4 ?? null;
    const secret = group.some(({ info }) => info.secret);
    const distinct = new Set(group.map(({ info }) => info.masked)).size;
    const requests = sumRows(
      group.map(({ row }) => row),
      (row) => row.requests,
    );
    const probing = distinct >= WAF_THRESHOLDS.probeRoutes || requests >= WAF_THRESHOLDS.probeRequests;
    // A administração vista pela impressão estabelecida, sem script, é a equipe do cliente no navegador. A sonda de
    // segredo nunca é, e o script de programa ou a ferramenta também não (a impressão deles é a mesma da biblioteca).
    const tooling = group.some(({ row }) => isToolingRow(row));
    if (!secret && (!probing || (established(ja4) && !tooling))) continue;
    out.push(
      routeHit(
        '990701',
        10,
        group.map(({ row }) => row),
        { ja4, notes: new Set(secret ? ['secret_path_allowed'] : []) },
        context,
      ),
    );
  }

  // 990702: a mesma impressão espalhada em muitos endereços, ou com muitos User-Agents.
  for (const row of input.ja4Rows) {
    const factor = established(row.ja4) ? WAF_THRESHOLDS.establishedFactor : 1;
    const spread =
      row.clients >= WAF_THRESHOLDS.spreadClients * factor &&
      row.requests <= WAF_THRESHOLDS.spreadRatio * row.clients;
    const rotation =
      row.agents >= WAF_THRESHOLDS.rotationAgents * factor &&
      row.agents >= WAF_THRESHOLDS.rotationShare * row.requests;
    if (!spread && !rotation) continue;
    const notes = new Set<string>();
    if (spread) notes.add('one_client_per_request');
    if (rotation) notes.add('many_user_agents');
    if (factor > 1) notes.add('ja4_established');
    if (input.ja4Truncated) notes.add('counts_are_floor');
    const related = input.routeRows.filter((route) => route.ja4 === row.ja4);
    const hit = routeHit('990702', 10, related, { ja4: row.ja4, notes }, context);
    out.push({
      ...hit,
      ja4Row: row,
      counters: {
        ...hit.counters,
        requests: row.requests,
        allowed: row.allowed,
        clients: row.clients,
        userAgents: row.agents,
        countries: row.countries,
      },
      firstMs: row.firstMs,
      lastMs: row.lastMs,
      client: null,
      uaSample: row.uaSample,
      families: [classifyUserAgent(row.uaSample ?? '').family],
    });
  }

  // 990703: impressão nova para o cliente numa rota de autenticação ou sensível.
  if (!knowledge.learning) {
    const fresh = groupBy(
      rows.filter(({ info }) => info.kind === 'auth' || info.kind === 'sensitive'),
      ({ row }) => (row.ja4 !== null && isNewJa4(knowledge.seen(row.ja4), nowMs) ? row.ja4 : null),
    );
    for (const group of fresh.values()) {
      const list = group.map(({ row }) => row);
      const requests = sumRows(list, (row) => row.requests);
      const clients = sumRows(list, (row) => row.clients);
      if (requests < WAF_THRESHOLDS.newJa4Requests && clients < WAF_THRESHOLDS.newJa4Clients) continue;
      const allowed = sumRows(list, (row) => (ALLOWED.has(row.action) ? row.requests : 0));
      const sensitive = group.some(({ row, info }) => info.kind === 'sensitive' && ALLOWED.has(row.action));
      const high =
        allowed >= WAF_THRESHOLDS.newJa4High || (sensitive && allowed >= WAF_THRESHOLDS.newJa4Requests);
      out.push(routeHit('990703', high ? 10 : 7, list, { notes: new Set(['ja4_new_for_tenant']) }, context));
    }
  }

  // 990704: muitos identificadores na mesma rota (liberados), por impressão.
  const enumerations = groupBy(
    rows.filter(({ row, info }) => ALLOWED.has(row.action) && info.parametrized),
    ({ row, info }) => `${row.ja4 ?? '-'}|${info.masked}`,
  );
  for (const group of enumerations.values()) {
    const list = group.map(({ row }) => row);
    const ja4 = list[0]?.ja4 ?? null;
    const identifiers = sumRows(list, (row) => row.identifiers);
    const requests = sumRows(list, (row) => row.requests);
    const clients = sumRows(list, (row) => row.clients);
    if (identifiers < WAF_THRESHOLDS.enumIdentifiers) continue;
    if (identifiers < WAF_THRESHOLDS.enumShare * requests) continue;
    // Poucos endereços, ou muitos identificadores por endereço: um ator percorrendo registros, de qualquer impressão. A
    // multidão (cada usuário lendo o próprio registro: identificadores perto dos endereços) só acusa de impressão nova
    // depois do aprendizado, ou de script de programa ou ferramenta. A biblioteca de app móvel não tira a isenção: o
    // User-Agent é escolhido por quem pede.
    const concentrated =
      clients <= WAF_THRESHOLDS.enumFewClients ||
      identifiers >= WAF_THRESHOLDS.enumPerClient * Math.max(1, clients);
    if (!concentrated && !fresh(ja4) && !list.some((row) => isToolingRow(row))) continue;
    const notes = new Set<string>(['identifiers_enumerated']);
    if (clients > WAF_THRESHOLDS.enumFewClients) notes.add('distributed');
    out.push(
      routeHit('990704', identifiers >= WAF_THRESHOLDS.enumCritical ? 12 : 10, list, { ja4, notes }, context),
    );
  }

  // 990705: regra gerenciada que casou (em contagem) e deixou passar, por regra.
  const managed = groupBy(
    input.routeRows.filter(
      (row) =>
        ALLOWED.has(row.action) &&
        row.managed !== null &&
        !NOISY_MANAGED.some((pattern) => pattern.test(row.managed ?? '')),
    ),
    (row) => row.managed,
  );
  for (const [rule, list] of managed) {
    const group = rule.slice(0, rule.indexOf(':'));
    const attack = ATTACK_GROUPS.has(group);
    const requests = sumRows(list, (row) => row.requests);
    if (!attack && requests < WAF_THRESHOLDS.reputationRequests) continue;
    const ja4s = new Set(list.map((row) => row.ja4));
    out.push(
      routeHit(
        '990705',
        attack ? 10 : 7,
        list,
        {
          ja4: ja4s.size === 1 ? (list[0]?.ja4 ?? null) : null,
          managed: rule,
          notes: new Set(['counted_not_blocked']),
        },
        context,
      ),
    );
  }

  // 990603: a impressão de uma lista de IOCs do cliente, uma por regra e impressão.
  for (const ioc of input.iocs) {
    for (const row of input.ja4Rows) {
      if (!ioc.ja4s.has(row.ja4)) continue;
      const related = input.routeRows.filter((route) => route.ja4 === row.ja4);
      const base = routeHit(WAF_IOC_JA4_RULE, ioc.level, related, { ja4: row.ja4 }, context);
      out.push({
        ...base,
        rule: WAF_IOC_JA4_RULE,
        level: ioc.level,
        ja4Row: row,
        counters: {
          ...base.counters,
          requests: row.requests,
          allowed: row.allowed,
          clients: row.clients,
          userAgents: row.agents,
          countries: row.countries,
        },
        firstMs: row.firstMs,
        lastMs: row.lastMs,
        client: row.clients === 1 ? row.ipSample : null,
        uaSample: row.uaSample,
        families: [classifyUserAgent(row.uaSample ?? '').family],
        techniques: ioc.technique === null ? [] : [ioc.technique],
        notes: new Set(['ioc_list']),
        ioc: { id: ioc.id, name: ioc.name, alerting: ioc.alerting },
      });
    }
  }

  // O teto por regra: as de mais requisições.
  const kept: WafHit[] = [];
  const droppedJa4s = new Set<string>();
  let dropped = 0;
  for (const [, list] of groupBy(out, (hit) => `${hit.rule}|${hit.ioc?.id ?? ''}`)) {
    const sorted = [...list].sort((a, b) => b.level - a.level || b.counters.requests - a.counters.requests);
    kept.push(...sorted.slice(0, WAF_THRESHOLDS.maxPerRule));
    const rest = sorted.slice(WAF_THRESHOLDS.maxPerRule);
    dropped += rest.length;
    for (const hit of rest) if (hit.holdBaseline && hit.ja4 !== null) droppedJa4s.add(hit.ja4);
  }
  return { hits: kept, dropped, droppedJa4s };
}
