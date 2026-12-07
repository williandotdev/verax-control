import { z } from 'zod';
import { api } from '@/lib/api';
import { ApiRequestError, type PostOptions } from '@/lib/api-client';
import { TURNSTILE_TOKEN_HEADER } from './turnstile';

/**
 * Chamadas às rotas de autenticação (Better Auth em `/v1/auth`). As respostas têm o formato da biblioteca;
 * os schemas validam só os campos que o painel usa.
 */
const signInResponse = z.object({ twoFactorRedirect: z.boolean().optional() });
const enableMfaResponse = z.object({
  totpURI: z.string().startsWith('otpauth://totp/'),
  backupCodes: z.array(z.string().min(1)),
});
const okResponse = z.object({}).loose();

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

/** O token do Turnstile, quando a tela tem um, vai num header próprio (a API o confere antes da senha). */
function withTurnstile(token: string | undefined): PostOptions {
  return token === undefined ? {} : { headers: { [TURNSTILE_TOKEN_HEADER]: token } };
}

export async function signIn(
  email: string,
  password: string,
  turnstileToken?: string,
): Promise<{ needsCode: boolean }> {
  const response = await api.post(
    '/v1/auth/sign-in/email',
    { email, password },
    signInResponse,
    withTurnstile(turnstileToken),
  );
  api.resetCsrf();
  return { needsCode: response.twoFactorRedirect === true };
}

export async function verifyTotp(code: string): Promise<void> {
  await api.post('/v1/auth/two-factor/verify-totp', { code }, okResponse);
  api.resetCsrf();
}

export async function verifyRecoveryCode(code: string): Promise<void> {
  await api.post('/v1/auth/two-factor/verify-backup-code', { code }, okResponse);
  api.resetCsrf();
}

export function enableMfa(password: string) {
  return api.post('/v1/auth/two-factor/enable', { password }, enableMfaResponse);
}

export async function requestPasswordReset(email: string, turnstileToken?: string): Promise<void> {
  await api.post('/v1/auth/request-password-reset', { email }, okResponse, withTurnstile(turnstileToken));
}

/** A API recusou por causa do Turnstile (sem token, ou token que a Cloudflare não aceitou). */
export function isTurnstileRefusal(error: unknown): boolean {
  return (
    error instanceof ApiRequestError &&
    (error.code === 'TURNSTILE_REQUIRED' || error.code === 'TURNSTILE_FAILED')
  );
}

export async function resetPassword(token: string, newPassword: string): Promise<void> {
  await api.post('/v1/auth/reset-password', { token, newPassword }, okResponse);
}

/** Troca a senha da sessão (a temporária, no primeiro acesso). A sessão atual continua; as outras caem. */
export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  await api.post('/v1/auth/change-password', { currentPassword, newPassword }, okResponse);
}

/** Segredo do TOTP extraído do URI, para quem não consegue ler o QR (digitado no aplicativo). */
export function totpSecretFromUri(uri: string): string {
  return new URL(uri).searchParams.get('secret') ?? '';
}

/**
 * Destino depois do login: só caminho interno do painel. Endereço absoluto, `//outro-site` ou `\` viram a
 * página inicial (sem redirecionamento aberto).
 */
export function safeRedirect(target: unknown): string {
  if (
    typeof target !== 'string' ||
    !target.startsWith('/') ||
    target.startsWith('//') ||
    target.includes('\\')
  ) {
    return '/';
  }
  return target;
}

type AuthStep = 'sign-in' | 'code' | 'set-password' | 'change-password' | 'enroll';

/** Senha nova recusada pela API (redefinição ou troca): o motivo, quando ela diz qual é. */
function newPasswordProblem(error: ApiRequestError): string | undefined {
  if (error.code === 'PASSWORD_COMPROMISED')
    return 'Esta senha aparece em vazamentos conhecidos. Escolha outra.';
  if (error.code === 'PASSWORD_TOO_SHORT')
    return `A senha precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres.`;
  if (error.code === 'PASSWORD_TOO_LONG')
    return `A senha pode ter no máximo ${PASSWORD_MAX_LENGTH} caracteres.`;
  return undefined;
}

/**
 * Mensagens de erro da autenticação. Nunca dizem se um e-mail existe: credencial errada, usuário
 * inexistente ou desativado recebem a mesma mensagem. A senha temporária vencida, o cliente suspenso e a conta da Verax
 * que entra só pelo Admin master têm mensagem própria: a API só as devolve a quem acertou a senha.
 */
export function authErrorMessage(error: unknown, step: AuthStep): string {
  if (!(error instanceof ApiRequestError))
    return 'Não foi possível falar com o servidor. Verifique a conexão.';
  if (error.status === 429) return 'Muitas tentativas. Aguarde alguns minutos e tente de novo.';
  if (error.status >= 500) return 'O servidor não conseguiu concluir agora. Tente de novo em instantes.';
  // Sem token (o widget não carregou ou a configuração não chegou) ou token vencido: outro token resolve.
  if (isTurnstileRefusal(error))
    return 'A verificação de segurança não foi concluída. Tente de novo; se persistir, recarregue a página.';

  if (error.code === 'TEMPORARY_PASSWORD_EXPIRED' && (step === 'sign-in' || step === 'code'))
    return 'Sua senha temporária venceu. Peça outra ao administrador.';
  // Cliente suspenso por falta de pagamento (CE-02): como a senha vencida, só chega a quem acertou a senha.
  if (error.code === 'TENANT_SUSPENDED' && (step === 'sign-in' || step === 'code'))
    return 'O acesso da sua empresa está suspenso por uma pendência de pagamento. Fale com o responsável pela contratação na sua empresa.';
  // A conta da Verax no nó de um cliente entra só pelo console (decisão de 04/12/2026): como a senha vencida, só chega a
  // quem acertou a senha.
  if (error.code === 'CONSOLE_LOGIN_REQUIRED' && (step === 'sign-in' || step === 'code'))
    return 'Esta conta da Verax não entra com senha. Use "Entrar com o Admin master".';

  switch (step) {
    case 'sign-in':
      return 'E-mail ou senha incorretos.';
    case 'code':
      return 'Código inválido ou expirado. Confira o aplicativo e tente de novo.';
    case 'enroll':
      return error.status === 400 || error.status === 401
        ? 'Senha incorreta.'
        : 'Não foi possível iniciar o cadastro.';
    case 'set-password':
      if (error.code === 'INVALID_TOKEN') return 'Este link é inválido ou expirou. Peça um novo.';
      return newPasswordProblem(error) ?? 'Não foi possível definir a senha. Tente de novo.';
    case 'change-password':
      if (error.code === 'INVALID_PASSWORD') return 'Senha temporária incorreta. Confira e digite de novo.';
      if (error.code === 'PASSWORD_UNCHANGED') return 'A senha nova precisa ser diferente da temporária.';
      // A sessão da senha temporária acabou (ou o administrador gerou outra): só um login novo resolve.
      if (error.status === 401) return 'Sua sessão terminou. Entre de novo com a senha temporária.';
      return newPasswordProblem(error) ?? 'Não foi possível trocar a senha. Tente de novo.';
  }
}
