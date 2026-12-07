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
 * Nada do cliente entra no texto da consulta: o grupo vai no parâmetro da chamada, e a janela são dois números. O texto é
 * fixo e conferido por teste.
 */

/** A janela de cada consulta. */
export const WAF_WINDOW_MS = 5 * 60 * 1000;
/**
 * Quanto esperar depois do fim de uma janela para consultá-la: o WAF entrega o log ao CloudWatch Logs com alguns minutos
 * de atraso. A janela consultada cedo demais perderia o fim dela, que nunca mais seria lido.
 */
export const WAF_SETTLE_MS = 10 * 60 * 1000;
/** Linhas de cada consulta (o teto da AWS é 10.000). Chegou no teto, as contagens são piso. */
export const JA4_QUERY_ROWS = 1_000;
export const ROUTES_QUERY_ROWS = 2_000;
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
 * (classificam todo o tráfego).
 */
export const MANAGED_RULE_GROUPS = [
  'core-rule-set',
  'sql-database',
  'known-bad-inputs',
  'linux-os',
  'unix-os',
  'windows-os',
  'php-app',
  'wordpress-app',
  'admin-protection',
  'anonymous-ip-list',
  'amazon-ip-reputation-list',
  'atp',
  'acfp',
] as const;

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
  const groups = MANAGED_RULE_GROUPS.join('|');
  return [
    'fields coalesce(ja4Fingerprint, "-") as ja4, httpRequest.clientIp as ip, action, tolower(httpRequest.uri) as path',
    windowFilter(window),
    AGENT_PARSE,
    `parse @message /"name":"awswaf:managed:aws:(?<managed>(?:${groups}):[A-Za-z0-9_:-]{1,80})"/`,
    `parse path /\\/(?<rid>[0-9]{2,20}|${UUID})(?:\\/|$)/`,
    [
      'filter ispresent(managed)',
      'not ispresent(ua)',
      `ua like /(?i)(?:${agents})/`,
      `path like /(?:^|\\/)(?:${sensitive})(?:[\\/.;]|$)/`,
      'ispresent(rid)',
    ].join(' or '),
    'parse ua /^(?<uatok>[A-Za-z][A-Za-z0-9._-]{0,31})/',
    `fields regexReplace(regexReplace(regexReplace(substr(path, 0, 200), "/${UUID}", "/0"), "/[0-9]+", "/0"), "/[a-z0-9_-]{24,}", "/0") as route, coalesce(uatok, "-") as agent, coalesce(managed, "-") as rule`,
    'stats count(*) as requests, count_distinct(ip) as clients, count_distinct(rid) as identifiers, min(@timestamp) as first_at, max(@timestamp) as last_at, latest(ip) as ip_sample, latest(ua) as ua_sample by ja4, route, action, agent, rule',
    'sort requests desc',
    `limit ${ROUTES_QUERY_ROWS}`,
  ].join('\n| ');
}
