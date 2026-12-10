import { VISITOR_HEADER_PATTERN } from '@verax/shared';
import { LOGIN_STRONG_WORDS, LOGIN_WEAK_WORDS } from '../weblogs/login-paths.js';

/**
 * As consultas do CloudWatch Logs Insights sobre o log do WAF, uma janela por vez. Duas por janela, sempre as mesmas: o
 * custo é da AWS, na conta do cliente (US$ 0,005 por GB varrido), e cada consulta varre a janela inteira, então o que
 * pesa é o número de consultas, e não o tamanho da janela. Nenhuma devolve linha de log: só `stats`, com teto de linhas.
 *
 * - **Impressões** (`ja4Query`): por impressão JA4, as requisições, as liberadas, os endereços, os User-Agents e os países
 *   distintos, e o último endereço e o último User-Agent (as amostras).
 * - **Rotas de interesse** (`routesQuery`): só as requisições que importam às regras (cliente de script ou sem User-Agent,
 *   caminho sensível, de autenticação ou de administração, caminho com identificador, regra gerenciada que casou), por
 *   impressão, rota mascarada na própria consulta (o identificador vira `0`), ação, primeira palavra do User-Agent e regra
 *   gerenciada; com os identificadores distintos de cada rota.
 *
 * - **Barradas** (`blockedQuery`, desde 10/12/2026): a terceira, só quando a conta e a região do grupo têm IP em lista de
 *   bloqueio, e até um terço do teto do dia (`blocked-counts.ts`). As requisições com a ação BLOCK, por endereço e regra
 *   que barrou (`terminatingRuleId`). O nó guarda só as dos endereços das listas; o resto da resposta é descartado.
 *
 * Nada do cliente entra no texto da consulta: o grupo vai no parâmetro da chamada, e a janela são dois números. O texto é
 * fixo e conferido por teste. Os endereços das listas também não: a consulta das barradas traz todos, e o nó escolhe.
 *
 * - **Sinais da 990406** (`loginSignalQuery`, desde 09/12/2026): fora das janelas, só quando há falhas de login seguidas de
 *   sucesso à espera da conferência (`weblogs/collect/login-checks.ts`). Por endereço, impressão, método e rota mascarada,
 *   as tentativas de login (POST, PUT e PATCH num caminho com palavra de login), quantas trouxeram o cabeçalho de
 *   identificação do visitante e a amostra do User-Agent. **A exceção documentada** à regra acima: o nome do cabeçalho,
 *   que é de cada cliente (o parâmetro do caso de uso `SC-0002`), entra no texto. Só a forma estrita do nome de cabeçalho
 *   HTTP em minúsculas (`^[a-z0-9-]{1,64}$`, conferida na API, no banco e de novo aqui, que lança fora dela), e cada letra
 *   vira uma classe de duas letras (`[Xx]`): nada que feche a regex, abra outro comando ou mude a consulta passa.
 */

/** A janela de cada consulta. */
export const WAF_WINDOW_MS = 5 * 60 * 1000;
/**
 * Quanto esperar depois do fim de uma janela para consultá-la: o WAF entrega o log ao CloudWatch Logs com alguns minutos
 * de atraso. A janela consultada cedo demais perderia o fim dela, que nunca mais seria lido.
 */
export const WAF_SETTLE_MS = 10 * 60 * 1000;
/**
 * Linhas de cada consulta: o teto da AWS (10.000). A AWS cobra o volume varrido, e não as linhas devolvidas, então o teto
 * não custa mais. Chegou nele, as contagens são piso e a janela conta como truncada (no relatório e na fonte): a cauda
 * cortada é onde fica quem troca de impressão a cada poucas requisições.
 */
export const JA4_QUERY_ROWS = 10_000;
export const ROUTES_QUERY_ROWS = 10_000;
export const LOGIN_SIGNAL_ROWS = 10_000;
export const BLOCKED_QUERY_ROWS = 10_000;
/** O tamanho máximo do User-Agent lido do cabeçalho (o resto não entra na contagem). */
const UA_MAX = 200;

/**
 * As palavras de caminho que fazem a requisição entrar na consulta das rotas: administração, sondas conhecidas,
 * autenticação e as rotas sensíveis de aplicações financeiras (saldo, carteira, pagamento). Genéricas, sem nada de um
 * cliente: o que é de um cliente vai nas regras por cliente.
 */
export const SENSITIVE_PATH_WORDS = [
  // Administração e operação.
  'admin',
  'administrator',
  'administracao',
  'backoffice',
  'wp-admin',
  'wp-login.php',
  'phpmyadmin',
  'actuator',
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
  'graphql',
  'jenkins',
  'cgi-bin',
  // Sondas de segredo.
  '.env',
  '.git',
  '.aws',
  'backup',
  // Autenticação.
  'login',
  'logon',
  'signin',
  'sign-in',
  'entrar',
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
  // Rotas sensíveis de aplicações financeiras.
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
] as const;

/** As primeiras palavras de User-Agent de bibliotecas HTTP e ferramentas: o cliente que não é navegador. */
export const SCRIPT_AGENT_WORDS = [
  'python',
  'curl/',
  'wget',
  'go-http-client',
  'okhttp',
  'node',
  'undici',
  'axios',
  'java/',
  'httpx',
  'aiohttp',
  'libwww',
  'scrapy',
  'postman',
  'insomnia',
  'httpie',
  'guzzle',
  'restsharp',
  'powershell',
  'ruby',
  'perl',
  'apache-httpclient',
  'dart',
  'reqwest',
  'nuclei',
  'sqlmap',
  'nikto',
  'zgrab',
  'masscan',
  'ffuf',
  'gobuster',
  'wfuzz',
  'feroxbuster',
  'dirbuster',
  'wpscan',
  'hydra',
] as const;

/**
 * Os grupos de regras gerenciadas da AWS cujo rótulo diz que a requisição casou com uma assinatura de ataque. O rótulo é
 * posto também quando a regra está em contagem (COUNT): é assim que se vê o que passou. Os do Bot Control ficam de fora
 * (classificam todo o tráfego). O conjunto básico (`core-rule-set`) vem à parte, só com as regras de ataque.
 */
export const ATTACK_RULE_GROUPS = [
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
] as const;

/**
 * As regras do conjunto básico que são de ataque, pelo começo do rótulo (o rótulo tem outra grafia que o nome da regra:
 * `NoUserAgent_HEADER` grava `core-rule-set:NoUserAgent_Header`). Ficam de fora as que o próprio cliente costuma deixar em
 * contagem por falso positivo (`NoUserAgent_Header` e `SizeRestrictions_*`): se entrassem, o rótulo ruidoso, que vem
 * antes na requisição, esconderia o de ataque que vem depois.
 */
export const CORE_RULE_SET_ATTACKS = [
  'BadBots',
  'EC2MetaDataSSRF',
  'GenericLFI',
  'GenericRFI',
  'RestrictedExtensions',
  'CrossSiteScripting',
] as const;

/** As listas de reputação de endereço: contam só com volume (`detections.ts`), e perdem para o rótulo de ataque. */
export const REPUTATION_RULE_GROUPS = ['anonymous-ip-list', 'amazon-ip-reputation-list'] as const;

/**
 * Um texto de regex com todo caractere especial escapado (a barra invertida primeiro, e a `/`, que fecha a regex do
 * Insights), para as listas fixas acima. Nas palavras de hoje, só o `.` e a `/` aparecem.
 */
function escape(word: string): string {
  return word.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
}

/** O `parse` do cabeçalho do agente (o nome, em qualquer caixa), com o valor cortado em `UA_MAX`. */
const AGENT_PARSE = `parse @message /"name":"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]","value":"(?<ua>[^"]{0,${UA_MAX}})/`;
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
/**
 * O segmento que a máscara da rota troca por `0` além do número e do UUID: o token longo, no caminho já em minúsculas. O
 * identificador contado (`rid`) cobre os formatos de identificador que a máscara troca: o número (de 2 algarismos ou mais,
 * para não contar a versão da API), o UUID, o hexadecimal de 24 a 64 (ObjectId, resumos) e o ULID (26, base 32 de
 * Crockford, sem `i`, `l`, `o` e `u`: a palavra longa da rota não casa). A rota com `0` por um desses tem o identificador
 * contado, e a enumeração (990704) vale nela.
 */
const TOKEN = '[a-z0-9_-]{24,}';
const HEX_ID = '[0-9a-f]{24,64}';
const ULID = '[0-9a-hjkmnp-tv-z]{26}';

/*
 * Os padrões das consultas, exportados para o teste conferir contra linhas de exemplo do WAF. São RE2 (a sintaxe do
 * Insights), só com o que o JavaScript também lê do mesmo jeito: classes, alternativas, grupos e âncoras.
 */

/** O rótulo de regra gerenciada de ataque (o grupo e a regra, sem o `awswaf:managed:aws:`). */
export const ATTACK_LABEL = `(?:${ATTACK_RULE_GROUPS.join('|')}):[A-Za-z0-9_:-]{1,80}|core-rule-set:(?:${CORE_RULE_SET_ATTACKS.join('|')})_[A-Za-z0-9_:-]{1,60}`;
/** O rótulo das listas de reputação. */
export const REPUTATION_LABEL = `(?:${REPUTATION_RULE_GROUPS.join('|')}):[A-Za-z0-9_:-]{1,80}`;
/** O identificador contado na rota (o primeiro segmento que é identificador). */
export const RID_PATTERN = `\\/(?<rid>[0-9]{2,20}|${UUID}|${HEX_ID}|${ULID})(?:\\/|$)`;
/**
 * A máscara da rota, em ordem: o UUID e o token longo antes do número (senão o ObjectId que começa com algarismos perde o
 * começo e escapa da máscara); o número só como segmento inteiro (`/2fa` fica como está).
 */
export const ROUTE_MASKS: readonly (readonly [pattern: string, replacement: string])[] = [
  [`/${UUID}`, '/0'],
  [`/${TOKEN}`, '/0'],
  ['/[0-9]+/', '/0/'],
  ['/[0-9]+$', '/0'],
];

/** O rótulo gerenciado num `parse` (o primeiro que casar com o padrão, na ordem da requisição). */
const label = (name: string, pattern: string): string =>
  `parse @message /"name":"awswaf:managed:aws:(?<${name}>${pattern})"/`;

export interface QueryWindow {
  /** Início, incluído (ms desde 1970). */
  fromMs: number;
  /** Fim, excluído (ms desde 1970). */
  toMs: number;
}

/** O filtro exato da janela (a chamada pede segundos inteiros, com o fim incluído). */
function windowFilter({ fromMs, toMs }: QueryWindow): string {
  if (!Number.isSafeInteger(fromMs) || !Number.isSafeInteger(toMs) || toMs <= fromMs) {
    throw new RangeError('janela inválida');
  }
  return `filter toMillis(@timestamp) >= ${fromMs} and toMillis(@timestamp) < ${toMs}`;
}

/** Os segundos que a chamada `StartQuery` pede: o começo e o fim (incluído) que cobrem a janela inteira. */
export function queryRange({ fromMs, toMs }: QueryWindow): { startTime: number; endTime: number } {
  return { startTime: Math.floor(fromMs / 1000), endTime: Math.ceil(toMs / 1000) };
}

/** A consulta das impressões JA4 de uma janela. */
export function ja4Query(window: QueryWindow): string {
  return [
    'fields ja4Fingerprint as ja4, httpRequest.clientIp as ip, httpRequest.country as country, strcontains(action, "ALLOW") as allowed',
    windowFilter(window),
    'filter ispresent(ja4)',
    AGENT_PARSE,
    'stats count(*) as requests, sum(allowed) as allowed_requests, count_distinct(ip) as clients, count_distinct(ua) as agents, count_distinct(country) as countries, min(@timestamp) as first_at, max(@timestamp) as last_at, latest(ip) as ip_sample, latest(ua) as ua_sample by ja4',
    'sort requests desc',
    `limit ${JA4_QUERY_ROWS}`,
  ].join('\n| ');
}

/** A consulta das rotas de interesse de uma janela. */
export function routesQuery(window: QueryWindow): string {
  const sensitive = SENSITIVE_PATH_WORDS.map(escape).join('|');
  const agents = SCRIPT_AGENT_WORDS.map(escape).join('|');
  const route = ROUTE_MASKS.reduce(
    (expression, [pattern, replacement]) => `regexReplace(${expression}, "${pattern}", "${replacement}")`,
    'substr(path, 0, 200)',
  );
  return [
    'fields coalesce(ja4Fingerprint, "-") as ja4, httpRequest.clientIp as ip, action, tolower(httpRequest.uri) as path',
    windowFilter(window),
    AGENT_PARSE,
    // O rótulo de ataque vale antes do de reputação, quando a requisição tem os dois.
    label('attack', ATTACK_LABEL),
    label('reputation', REPUTATION_LABEL),
    `parse path /${RID_PATTERN}/`,
    [
      'filter ispresent(attack)',
      'ispresent(reputation)',
      'not ispresent(ua)',
      `ua like /(?i)(?:${agents})/`,
      `path like /(?:^|\\/)(?:${sensitive})(?:[\\/.;]|$)/`,
      'ispresent(rid)',
    ].join(' or '),
    'parse ua /^(?<uatok>[A-Za-z][A-Za-z0-9._-]{0,31})/',
    `fields ${route} as route, coalesce(uatok, "-") as agent, coalesce(attack, reputation, "-") as rule`,
    'stats count(*) as requests, count_distinct(ip) as clients, count_distinct(rid) as identifiers, min(@timestamp) as first_at, max(@timestamp) as last_at, latest(ip) as ip_sample, latest(ua) as ua_sample by ja4, route, action, agent, rule',
    'sort requests desc',
    `limit ${ROUTES_QUERY_ROWS}`,
  ].join('\n| ');
}

/**
 * A consulta das requisições barradas de uma janela: por endereço e regra que barrou, as requisições e a última. Chegou no
 * teto de linhas, a janela conta como parcial (os endereços das listas podem estar na cauda cortada).
 */
export function blockedQuery(window: QueryWindow): string {
  return [
    'fields httpRequest.clientIp as ip, terminatingRuleId as rule',
    windowFilter(window),
    'filter action = "BLOCK"',
    'stats count(*) as requests, max(@timestamp) as last_at by ip, rule',
    'sort requests desc',
    `limit ${BLOCKED_QUERY_ROWS}`,
  ].join('\n| ');
}

/** Os métodos de uma tentativa de login na consulta dos sinais (os da rota sem configuração e o PATCH da declarada). */
export const LOGIN_SIGNAL_METHODS = ['POST', 'PUT', 'PATCH'] as const;

/**
 * O nome do cabeçalho do visitante como padrão RE2 que casa o nome em qualquer caixa (o HTTP/1.1 guarda a do cliente; o
 * HTTP/2, a minúscula): cada letra vira `[Xx]`; o algarismo e o hífen ficam como estão, e nenhum dos dois é especial fora
 * de uma classe. Fora da forma estrita, lança: nada além dela chega ao texto da consulta.
 */
export function visitorHeaderPattern(name: string): string {
  if (!VISITOR_HEADER_PATTERN.test(name)) throw new RangeError('cabeçalho do visitante fora do formato');
  let out = '';
  for (const char of name) {
    out += char >= 'a' && char <= 'z' ? `[${char.toUpperCase()}${char}]` : char;
  }
  return out;
}

/**
 * A consulta dos sinais da 990406 num período (fora das janelas de 5 min: o período das falhas e do sucesso de quem espera
 * a conferência). Com o cabeçalho do visitante (`visitorHeader`), conta as tentativas que o trouxeram com algum valor; o
 * valor nunca sai da consulta (só o primeiro caractere é casado, e só a contagem volta). Sem ele, `with_header` não vem.
 */
export function loginSignalQuery(window: QueryWindow, visitorHeader: string | null): string {
  const words = [...LOGIN_STRONG_WORDS, ...LOGIN_WEAK_WORDS].map(escape).join('|');
  const methods = LOGIN_SIGNAL_METHODS.map((method) => `"${method}"`).join(', ');
  const route = ROUTE_MASKS.reduce(
    (expression, [pattern, replacement]) => `regexReplace(${expression}, "${pattern}", "${replacement}")`,
    'substr(path, 0, 200)',
  );
  const header =
    visitorHeader === null
      ? []
      : [`parse @message /"name":"${visitorHeaderPattern(visitorHeader)}","value":"(?<vh>[^"])/`];
  return [
    'fields httpRequest.clientIp as ip, coalesce(ja4Fingerprint, "-") as ja4, httpRequest.httpMethod as method, tolower(httpRequest.uri) as path',
    windowFilter(window),
    `filter method in [${methods}]`,
    // Superconjunto das rotas de login sem configuração (o trecho, e não o segmento): o nó confere a rota exata.
    `filter path like /(?:${words})/`,
    AGENT_PARSE,
    ...header,
    'parse ua /^(?<uatok>[A-Za-z][A-Za-z0-9._-]{0,31})/',
    `fields ${route} as route, coalesce(uatok, "-") as agent`,
    `stats count(*) as requests${visitorHeader === null ? '' : ', count(vh) as with_header'}, min(@timestamp) as first_at, max(@timestamp) as last_at, latest(ua) as ua_sample by ip, ja4, method, route, agent`,
    'sort requests desc',
    `limit ${LOGIN_SIGNAL_ROWS}`,
  ].join('\n| ');
}
