import { createHash, randomBytes } from 'node:crypto';
import { SSO_CLIENT_ID, ssoOpaqueSchema } from '@verax/shared';
import type { BetterAuthPlugin } from 'better-auth';
import { createAuthEndpoint } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import { z } from 'zod';
import type { AppConfig } from '../../common/config/config.module.js';
import type { PrismaService } from '../../common/prisma/prisma.service.js';
import { type AuthAuditSink, requestMetadata } from '../auth-audit.js';
import { AUTH_BASE_PATH } from '../auth.constants.js';
import { currentHostTenant } from '../host-tenant.js';
import { normalizeEmail } from '../login-attempts.js';
import { sameSecret, verifyIdToken } from './id-token.js';
import { belongsToSsoSite, type SsoSite, ssoSiteOf } from './sso-site.js';
import { exchangeCode, type SsoFetch } from './token-exchange.js';

/**
 * Entrada única no SIEM da Verax pelo console do responsável, do lado do painel (o cliente do OAuth; `docs/
 * ARQUITETURA.md`, "Entrada única"). Um plugin do Better Auth, para a sessão aberta no fim ser a mesma de sempre (o
 * cookie, o hook de criação da sessão com as regras da célula, o limite de 30 min sem uso e de 12 h, o CSRF das
 * escritas): nada de sessão própria. Só com a entrada única configurada, na célula, no endereço da equipe
 * (`api-<CELL_STAFF_SLUG>`), ou num nó dedicado, o nó inteiro (`./sso-site.ts`; no de um cliente, como a conta de
 * suporte da Verax do nó); em qualquer outro caso, as duas rotas respondem 404 (o `AuthController` e, de novo, aqui).
 *
 * - `GET /v1/auth/sso/start`: gera o `state`, o `nonce` e o verificador do PKCE (32 bytes aleatórios cada), grava os três
 *   no banco presos ao SHA-256 de um cookie de pré-login (`__Host-verax-sso`, 10 min, `HttpOnly`, `SameSite=Strict`) e
 *   manda o navegador ao `authorize` do console.
 * - `GET /v1/auth/sso/callback`: apaga o pedido do banco antes de conferir (uso único), confere o `state` (o pedido
 *   veio deste navegador: protege contra o login forçado, CSRF), o `iss` da resposta, troca o código no console
 *   (`token-exchange.ts`), confere o token com a chave FIXADA (`id-token.ts`), gasta o `jti` e abre a sessão do
 *   `admin_verax` que já existe com aquele e-mail. Não cria usuário: e-mail desconhecido, de outro papel, de um cliente,
 *   inativo ou, no nó da Verax e na célula, sem a conta pronta (senha definitiva e MFA do painel) recebe a mesma recusa.
 *   No nó de um cliente, a conta de suporte da Verax entra com a senha e o MFA do console, sem cadastro local, e a
 *   sessão leva a marca `consoleMfa` (decisão de 04/12/2026; `sso-site.ts`, `consoleOnlyAccount`).
 *
 * A recusa é sempre a mesma: volta ao login do painel com `?sso=recusado`, sem dizer o motivo (ele vai ao log e à
 * auditoria, `auth.sso_login`). A única exceção é o login antigo no console, no nó de um cliente (mais de
 * `SSO_CUSTOMER_NODE_MAX_AUTH_AGE_SECONDS`): `?sso=reentrar`, para a pessoa sair do console e entrar de novo. Nenhum
 * segredo vai a log: nem o código, nem o token, nem o `state`.
 */

/** O cookie de pré-login: prende o pedido ao navegador que o começou. */
export const SSO_ATTEMPT_COOKIE = '__Host-verax-sso';
/** Quanto tempo o navegador tem entre o início e o retorno (o login do console cabe folgado). */
export const SSO_ATTEMPT_TTL_SECONDS = 10 * 60;
/** A rota do retorno no Better Auth (o `ctx.path` do endpoint, sem o prefixo da autenticação). */
export const SSO_CALLBACK_ENDPOINT = '/sso/callback';
/** O caminho do retorno na API (o mesmo da lista `SSO_REDIRECT_URIS` do console). */
export const SSO_CALLBACK_PATH = `${AUTH_BASE_PATH}${SSO_CALLBACK_ENDPOINT}`;
export const SSO_START_PATH = `${AUTH_BASE_PATH}/sso/start`;
/** A ação da trilha de auditoria. */
export const SSO_AUDIT_ACTION = 'auth.sso_login';
/**
 * No nó de um cliente, a idade máxima do login no console (`auth_time`): lá o segundo fator que vale é o do console, e
 * uma sessão do console aberta há horas (ela vive até 12 h) não abre o nó do cliente sem um login recente. 15 minutos
 * cabem no caminho normal (o "Entrar com o Admin master" leva ao login do console e volta em segundos); passado disso, o
 * painel pede para sair do console e entrar de novo (`?sso=reentrar`).
 */
export const SSO_CUSTOMER_NODE_MAX_AUTH_AGE_SECONDS = 15 * 60;

export interface SsoPluginDependencies {
  config: Pick<AppConfig, 'sso' | 'cell' | 'PLAN' | 'API_ORIGIN' | 'WEB_ORIGIN'>;
  prisma: PrismaService;
  record: AuthAuditSink;
  fetch: SsoFetch;
  logger: { warn: (object: object, message: string) => void };
  now?: () => Date;
}

type Refusal =
  | 'missing_attempt'
  | 'unknown_attempt'
  | 'invalid_callback'
  | 'provider_error'
  | 'state_mismatch'
  | 'issuer_mismatch'
  | 'exchange_refused'
  | 'exchange_unavailable'
  | 'exchange_bad_response'
  | 'token_rejected'
  | 'stale_authentication'
  | 'replayed_token'
  | 'user_refused'
  | 'session_refused';

/** O retorno de sucesso do console: `code`, `state` e `iss` (RFC 9207), nada mais. */
const callbackSuccessSchema = z.strictObject({
  code: ssoOpaqueSchema,
  state: ssoOpaqueSchema,
  iss: z.string().min(1).max(200),
});

/** O retorno de erro do OAuth (o console não manda, mas um retorno com `error` nunca vira sessão). */
const callbackErrorSchema = z.looseObject({ error: z.string() });

function opaque(): string {
  return randomBytes(32).toString('base64url');
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** O desafio S256 do PKCE: SHA-256 do verificador, em base64url. */
export function pkceChallenge(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

class SsoRefused extends Error {
  constructor(
    readonly reason: Refusal,
    readonly email?: string,
  ) {
    super(reason);
    this.name = 'SsoRefused';
  }
}

export function ssoPlugin(deps: SsoPluginDependencies): BetterAuthPlugin {
  const { config, prisma, record, logger } = deps;
  const now = deps.now ?? (() => new Date());
  const callbackUrl = `${config.API_ORIGIN}${SSO_CALLBACK_PATH}`;
  const cookieOptions = {
    httpOnly: true,
    secure: true,
    sameSite: 'strict' as const,
    path: '/',
  };

  /** Onde a equipe entra (o endereço dela na célula, ou o nó da Verax), com a entrada única configurada; senão, 404. */
  function staffSite(): SsoSite | undefined {
    return ssoSiteOf(config, currentHostTenant());
  }

  return {
    id: 'verax-sso',
    endpoints: {
      ssoStart: createAuthEndpoint('/sso/start', { method: 'GET' }, async (ctx) => {
        const staff = staffSite();
        if (staff === undefined) throw ctx.error('NOT_FOUND');
        const binding = opaque();
        const state = opaque();
        const nonce = opaque();
        const verifier = opaque();
        const at = now();
        await prisma.$transaction([
          prisma.ssoLoginAttempt.deleteMany({ where: { expiresAt: { lt: at } } }),
          prisma.ssoLoginAttempt.create({
            data: {
              id: sha256Hex(binding),
              stateHash: sha256Hex(state),
              nonce,
              codeVerifier: verifier,
              // Na célula, o cliente da equipe; no nó dedicado da Verax, nenhum (o nó inteiro é o da equipe).
              hostTenantId: staff.tenantId,
              expiresAt: new Date(at.getTime() + SSO_ATTEMPT_TTL_SECONDS * 1000),
            },
          }),
        ]);
        ctx.setCookie(SSO_ATTEMPT_COOKIE, binding, { ...cookieOptions, maxAge: SSO_ATTEMPT_TTL_SECONDS });
        const target = new URL(staff.sso.authorizeUrl);
        target.searchParams.set('response_type', 'code');
        target.searchParams.set('client_id', SSO_CLIENT_ID);
        target.searchParams.set('redirect_uri', callbackUrl);
        target.searchParams.set('state', state);
        target.searchParams.set('nonce', nonce);
        target.searchParams.set('code_challenge', pkceChallenge(verifier));
        target.searchParams.set('code_challenge_method', 'S256');
        ctx.setHeader('Cache-Control', 'no-store');
        throw ctx.redirect(target.toString());
      }),

      ssoCallback: createAuthEndpoint(SSO_CALLBACK_ENDPOINT, { method: 'GET' }, async (ctx) => {
        const staff = staffSite();
        if (staff === undefined) throw ctx.error('NOT_FOUND');
        const { sso, panelOrigin } = staff;
        const metadata = requestMetadata(ctx.request?.headers ?? ctx.headers);
        ctx.setHeader('Cache-Control', 'no-store');
        // O cookie de pré-login sai em toda resposta: o pedido vale uma vez, deu certo ou não.
        ctx.setCookie(SSO_ATTEMPT_COOKIE, '', { ...cookieOptions, maxAge: 0 });

        try {
          const binding = ctx.getCookie(SSO_ATTEMPT_COOKIE);
          if (binding === null || !ssoOpaqueSchema.safeParse(binding).success) {
            throw new SsoRefused('missing_attempt');
          }
          // Uso único: a linha sai antes de qualquer conferência (só quem a apagou segue).
          const id = sha256Hex(binding);
          const attempt = await prisma.ssoLoginAttempt.findUnique({ where: { id } });
          const removed = await prisma.ssoLoginAttempt.deleteMany({ where: { id } });
          if (
            attempt === null ||
            removed.count !== 1 ||
            attempt.expiresAt.getTime() <= now().getTime() ||
            attempt.hostTenantId !== staff.tenantId
          ) {
            throw new SsoRefused('unknown_attempt');
          }

          const query: unknown = ctx.query ?? {};
          if (callbackErrorSchema.safeParse(query).success) throw new SsoRefused('provider_error');
          const callback = callbackSuccessSchema.safeParse(query);
          if (!callback.success) throw new SsoRefused('invalid_callback');
          if (!sameSecret(sha256Hex(callback.data.state), attempt.stateHash)) {
            throw new SsoRefused('state_mismatch');
          }
          if (callback.data.iss !== sso.issuer) throw new SsoRefused('issuer_mismatch');

          const exchanged = await exchangeCode(deps.fetch, {
            tokenUrl: sso.tokenUrl,
            code: callback.data.code,
            redirectUri: callbackUrl,
            codeVerifier: attempt.codeVerifier,
          });
          if (!exchanged.ok) {
            throw new SsoRefused(
              exchanged.reason === 'refused'
                ? 'exchange_refused'
                : exchanged.reason === 'unavailable'
                  ? 'exchange_unavailable'
                  : 'exchange_bad_response',
            );
          }
          const verified = verifyIdToken(exchanged.response.id_token, {
            publicKey: sso.publicKey,
            keyId: sso.keyId,
            issuer: sso.issuer,
            audience: sso.clientId,
            nonce: attempt.nonce,
            now: now(),
            // No nó de um cliente, o login no console precisa ser recente (o segundo fator que vale é o de lá).
            ...(staff.supportAccount && { maxAuthAgeSeconds: SSO_CUSTOMER_NODE_MAX_AUTH_AGE_SECONDS }),
          });
          if (!verified.ok) {
            logger.warn(
              { event: 'sso_token_rejected', reason: verified.reason },
              'token da entrada única recusado',
            );
            throw new SsoRefused(
              verified.reason === 'stale_authentication' ? 'stale_authentication' : 'token_rejected',
            );
          }
          const claims = verified.claims;
          const email = normalizeEmail(claims.email);
          if (email === undefined) throw new SsoRefused('token_rejected');

          // O mesmo token não abre uma segunda sessão (até ele vencer).
          await prisma.ssoTokenUse.deleteMany({ where: { expiresAt: { lt: now() } } });
          try {
            await prisma.ssoTokenUse.create({
              data: { jti: claims.jti, expiresAt: new Date(claims.exp * 1000) },
            });
          } catch {
            throw new SsoRefused('replayed_token', email);
          }

          // Só o `admin_verax` que já existe, da equipe e ativo; nada é criado. No nó dedicado de um cliente, sem um
          // `admin_verax` com o e-mail do responsável, a conta de suporte da Verax do nó (a única `admin_verax` sem
          // cliente e ativa): o responsável entra como o suporte, e a auditoria registra quem foi.
          const select = {
            id: true,
            role: true,
            tenantId: true,
            status: true,
            mustChangePassword: true,
            twoFactorEnabled: true,
          } as const;
          let user = await prisma.user.findUnique({ where: { email }, select });
          let viaSupport = false;
          if (staff.supportAccount && (user === null || user.role !== 'admin_verax')) {
            const support = await prisma.user.findMany({
              where: { role: 'admin_verax', tenantId: null, status: 'active' },
              select,
              take: 2,
            });
            user = support.length === 1 ? (support[0] ?? null) : null;
            viaSupport = user !== null;
          }
          // No nó de um cliente (decisão de 04/12/2026), a conta da Verax é "só pelo console": a senha e o MFA que valem
          // são os do console, que o token prova (`amr` com `pwd` e `otp`, conferido em `verifyIdToken`), e a conta não
          // tem cadastro local (a do primeiro acesso nasce sem senha; a antiga pode ter a temporária, vencida ou não, e
          // nenhum MFA do painel). No nó da Verax e na célula, a conta pronta de sempre: senha definitiva e MFA do
          // painel, cada pessoa com a sua.
          const consoleMfa = staff.supportAccount;
          if (
            user === null ||
            user.role !== 'admin_verax' ||
            user.status !== 'active' ||
            (!consoleMfa && (user.mustChangePassword || !user.twoFactorEnabled)) ||
            !belongsToSsoSite(user, staff)
          ) {
            throw new SsoRefused('user_refused', email);
          }

          // A sessão normal do Better Auth: o hook de criação aplica as mesmas regras de sempre (endereço, usuário e
          // cliente ativos) e, na célula, grava o cliente do endereço. No nó de um cliente, a sessão leva a marca do
          // console (`Session.consoleMfa`), que só este caminho grava: o `resolveSession` dá o MFA por cumprido e não
          // pede a troca de senha nela.
          const session = await ctx.context.internalAdapter.createSession(
            user.id,
            false,
            consoleMfa ? { consoleMfa: true } : undefined,
          );
          const fullUser = await ctx.context.internalAdapter.findUserById(user.id);
          if (!session || !fullUser) throw new SsoRefused('session_refused', email);
          await setSessionCookie(ctx, { session, user: fullUser });
          await record({
            actor: { type: 'user', id: user.id, tenantId: null },
            action: SSO_AUDIT_ACTION,
            resourceType: 'login',
            resourceId: email,
            outcome: 'success',
            statusCode: 200,
            // No nó de um cliente, a trilha (que o administrador do cliente vê) diz que foi a Verax e quem.
            ...(viaSupport ? { after: { via: 'console_verax', account: 'suporte_verax', email } } : {}),
            ...metadata,
          });
        } catch (error) {
          if (!(error instanceof SsoRefused)) {
            // Um erro do Better Auth ao criar a sessão (o hook recusou) também é recusa; o resto sobe.
            if (!(error instanceof Error) || error.name !== 'APIError') throw error;
            return refuse(new SsoRefused('session_refused'));
          }
          return refuse(error);
        }
        throw ctx.redirect(`${panelOrigin}/`);

        async function refuse(refusal: SsoRefused): Promise<never> {
          logger.warn({ event: 'sso_login_refused', reason: refusal.reason }, 'entrada única recusada');
          await record({
            actor: { type: 'anonymous' },
            action: SSO_AUDIT_ACTION,
            resourceType: 'login',
            ...(refusal.email !== undefined && { resourceId: refusal.email }),
            outcome: 'denied',
            statusCode: 401,
            after: { reason: refusal.reason },
            ...metadata,
          });
          // O login antigo no console tem a sua própria volta: o painel pede para sair do console e entrar de novo (o
          // token era válido e deste pedido; o motivo não ajuda quem não tem a sessão do console). O resto, a recusa de
          // sempre, sem motivo.
          const outcome = refusal.reason === 'stale_authentication' ? 'reentrar' : 'recusado';
          throw ctx.redirect(`${panelOrigin}/login?sso=${outcome}`);
        }
      }),
    },
  } satisfies BetterAuthPlugin;
}
