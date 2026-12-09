import { upToScript } from './path.js';

/**
 * Rotas de login sem configuração: POST ou PUT num caminho com um segmento de login. A lista é a das regras do Cloudflare
 * (`cloudflare-security-rules.ts`), casada por **segmento** e não por trecho (`auth` não casa `author`), com as formas no
 * plural e derivadas que o trecho pegava.
 *
 * **Rota:** o caminho até o primeiro segmento forte (`login`, `signin`, `wp-login`...), ou até o script
 * (`/login.php/qualquer-coisa` é `/login.php`): sem esse corte, trocar o fim do caminho a cada tentativa espalharia a força
 * bruta por rotas diferentes e calaria a regra por rota. Com só um segmento fraco (`auth`, `token`, `session`...), a rota é
 * o caminho inteiro, para não juntar o `/auth/refresh` com o `/auth/login`.
 *
 * **Limites:** `doLogin`, `/graphql` e autenticação HTTP Basic por GET não são reconhecidos: o cliente declara a rota
 * (`routes.ts`). Um prefixo trocado a cada tentativa (`/a/login`, `/b/login`), num app que aceite qualquer prefixo, espalha.
 */
export const LOGIN_STRONG_WORDS = [
  'login',
  'logon',
  'signin',
  'sign-in',
  'sign_in',
  'entrar',
  'wp-login',
  'xmlrpc',
] as const;
export const LOGIN_WEAK_WORDS = [
  'auth',
  'oauth',
  'oauth2',
  'authenticate',
  'authentication',
  'session',
  'sessions',
  'password',
  'passwords',
  'senha',
  'token',
  'tokens',
] as const;
/** As mesmas palavras levam a requisição à consulta dos sinais do WAF da 990406 (`waf-insights/queries.ts`). */
const STRONG: ReadonlySet<string> = new Set(LOGIN_STRONG_WORDS);
const WEAK: ReadonlySet<string> = new Set(LOGIN_WEAK_WORDS);

/** O segmento sem a extensão (`login.php` é `login`). */
function base(segment: string): string {
  const dot = segment.indexOf('.', 1);
  return dot < 0 ? segment : segment.slice(0, dot);
}

/** O nome do segmento, ou uma das palavras dele separadas por `-` ou `_` (`user-login`, `login_check`). */
function isStrong(segment: string): boolean {
  const name = base(segment);
  if (STRONG.has(name)) return true;
  let start = 0;
  for (let i = 0; i <= name.length; i += 1) {
    const code = i < name.length ? name.charCodeAt(i) : 45;
    if (code !== 45 && code !== 95) continue;
    if (i > start && STRONG.has(name.slice(start, i))) return true;
    start = i + 1;
  }
  return false;
}

/** Quantos segmentos do caminho formam a rota de login; 0 se não é uma. */
export function loginRouteLength(all: readonly string[]): number {
  const strong = all.findIndex(isStrong);
  if (strong >= 0) return strong + 1;
  // A palavra fraca vale só como o segmento inteiro: `/session-events` é telemetria, não login.
  const segments = upToScript(all);
  return segments.some((segment) => WEAK.has(base(segment))) ? segments.length : 0;
}

/**
 * Recuperação de senha sem configuração: o começo de uma palavra do segmento (`reset-password`, `recuperar-senha`,
 * `redefinicao`, `esqueci`), ou a forma colada no meio de outra (`forgotPassword`, `confirmForgotPassword`,
 * `passwordReset`).
 */
const RESET_STARTS = ['reset', 'recover', 'recuper', 'redefin', 'esquec'] as const;
const RESET_INSIDE = [
  'forgot',
  'resetpass',
  'recoverpass',
  'passwordreset',
  'passwordrecover',
  'newpassword',
  'novasenha',
  'lostpassword',
] as const;
/** Duas palavras seguidas do segmento: `new-password`, `nova-senha`, `lost-password`. */
const RESET_FIRST: ReadonlySet<string> = new Set(['new', 'nova', 'lost']);
const RESET_SECOND: ReadonlySet<string> = new Set(['password', 'senha']);

/** As palavras do segmento, separadas por `-` ou `_` (o segmento vem minúsculo). */
function wordsOf(segment: string): string[] {
  const words: string[] = [];
  let start = 0;
  for (let i = 0; i <= segment.length; i += 1) {
    const code = i < segment.length ? segment.charCodeAt(i) : 45;
    if (code !== 45 && code !== 95) continue;
    if (i > start) words.push(segment.slice(start, i));
    start = i + 1;
  }
  return words;
}

function isResetSegment(segment: string): boolean {
  const words = wordsOf(base(segment));
  return words.some(
    (word, i) =>
      RESET_STARTS.some((start) => word.startsWith(start)) ||
      RESET_INSIDE.some((inside) => word.includes(inside)) ||
      (RESET_FIRST.has(word) && RESET_SECOND.has(words[i + 1] ?? '')),
  );
}

/**
 * Um caminho de recuperação ou de redefinição de senha (`/recover-password/verify-code`, `/new-password-by-code`,
 * `/esqueci-minha-senha`), pelos segmentos normalizados (`path.ts`). Serve à 990406: quem errou a senha, passou por aqui
 * e depois entrou esqueceu a senha, e não a adivinhou. Não faz do caminho uma rota de login.
 *
 * **Limites:** a recuperação pela query (`wp-login.php?action=lostpassword`) e a que não tem essas palavras no caminho não
 * são reconhecidas: o cliente declara a rota com o tipo `reset` (`routes.ts`). `preset` não casa: `reset` só vale no
 * começo da palavra.
 */
export function isPasswordResetPath(segments: readonly string[]): boolean {
  return segments.some(isResetSegment);
}

/** Os métodos de uma tentativa de login sem configuração. */
export const LOGIN_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT']);
/** Os métodos de uma passagem pela recuperação de senha sem configuração: o envio do formulário, e não a tela. */
export const RESET_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH']);
/** Respostas de credencial recusada, sem configuração. */
export const DEFAULT_FAILURE_CODES: readonly number[] = [400, 401, 403, 422, 429];

/** Resposta de login aceito, sem configuração: 2xx e os redirecionamentos de formulário. */
export function isDefaultSuccess(status: number): boolean {
  return (status >= 200 && status <= 299) || status === 302 || status === 303;
}
