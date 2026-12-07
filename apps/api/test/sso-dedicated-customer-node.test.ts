import 'reflect-metadata';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { SSO_CLIENT_ID } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AUTH } from '../src/auth/auth.constants.js';
import type { Auth } from '../src/auth/auth.factory.js';
import { SSO_ATTEMPT_COOKIE } from '../src/auth/sso/sso-plugin.js';
import { SSO_FETCH, type SsoFetch } from '../src/auth/sso/token-exchange.js';
import { setTemporaryPassword } from '../src/auth/temporary-password.js';
import { provisionUser } from '../src/auth/user-provisioning.js';
import { APP_CONFIG, type AppConfig } from '../src/common/config/config.module.js';
import { ConfigValidationError, loadConfig } from '../src/common/config/load-config.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import {
  authPost,
  cookieHeader,
  createSignedInUser,
  createTenant,
  createUser,
  signInRequest,
} from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { MemoryMailTransport } from './support/memory-mail.js';
import { createOwnDatabase, type OwnDatabase } from './support/own-database.js';

/** O console fictício (RFC 2606): o `iss` dos tokens. A troca do código responde o token montado aqui. */
const ISSUER = 'https://admin.example.com';
const API_ORIGIN = 'https://api-cliente.example.com';
const OWNER = `responsavel-${randomBytes(4).toString('hex')}@verax.example`;
const REFUSED = `${TEST_WEB_ORIGIN}/login?sso=recusado`;
const consoleKey = generateKeyPairSync('ed25519');
const CONSOLE_X = String(consoleKey.publicKey.export({ format: 'jwk' }).x);

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
const opaque = (): string => randomBytes(32).toString('base64url');

function cookieFrom(setCookie: string | string[] | undefined, name: string): string | undefined {
  return cookieHeader(setCookie)
    .split('; ')
    .find((pair) => pair.startsWith(`${name}=`));
}

/**
 * Entrada única no nó dedicado de um CLIENTE (decisão de 02/12/2026: o responsável entra em qualquer cliente com o
 * usuário e o MFA do console; e de 04/12/2026: sem cadastro local no nó do cliente). O fluxo e as conferências do token
 * são os do nó da Verax (`sso-dedicated-interno.test.ts`, com o console de verdade); aqui, quem entra: a conta de
 * SUPORTE da Verax do nó (a única `admin_verax` sem cliente e ativa), nunca uma conta do cliente, e a auditoria (que o
 * cliente vê) diz que foi a Verax e quem. A conta de suporte é "só pelo console": nasce sem senha e sem MFA do painel, a
 * sessão do console vale com a senha e o MFA de lá (`Session.consoleMfa`), e o login com e-mail e senha dela é recusado
 * dizendo por onde entrar. Num banco só deste arquivo: a conta de suporte é a única `admin_verax`.
 */
describe('nó dedicado de cliente: entrada única como o suporte da Verax', () => {
  const mailbox = new MemoryMailTransport();
  let database: OwnDatabase;
  let api: NestExpressApplication;
  let prisma: PrismaService;
  let support: { id: string; email: string };
  let exchange: SsoFetch = () => Promise.reject(new Error('sem troca neste teste'));

  async function login(email: string, overrides: Record<string, unknown> = {}): Promise<request.Response> {
    const start = await request(api.getHttpServer()).get('/v1/auth/sso/start').expect(302);
    const authorize = new URL(String(start.headers['location']));
    const ssoCookie = cookieFrom(start.headers['set-cookie'], SSO_ATTEMPT_COOKIE) ?? '';
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: ISSUER,
      aud: SSO_CLIENT_ID,
      sub: 'b'.repeat(64),
      email,
      nonce: authorize.searchParams.get('nonce') ?? '',
      iat: now,
      exp: now + 300,
      auth_time: now - 60,
      jti: opaque(),
      amr: ['pwd', 'otp'],
      ...overrides,
    };
    const kid = api.get<AppConfig>(APP_CONFIG).sso?.keyId ?? '';
    const input = `${b64({ alg: 'EdDSA', typ: 'JWT', kid })}.${b64(claims)}`;
    const idToken = `${input}.${sign(null, Buffer.from(input), consoleKey.privateKey).toString('base64url')}`;
    exchange = () =>
      Promise.resolve(
        new Response(JSON.stringify({ id_token: idToken, token_type: 'Bearer', expires_in: 300 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      );
    const state = encodeURIComponent(authorize.searchParams.get('state') ?? '');
    return request(api.getHttpServer())
      .get(`/v1/auth/sso/callback?code=${opaque()}&state=${state}&iss=${encodeURIComponent(ISSUER)}`)
      .set('Cookie', ssoCookie);
  }

  /** O login do responsável que dá certo: a sessão do console, pelo cookie. */
  async function consoleCookie(): Promise<string> {
    const response = await login(OWNER);
    expect(response.status).toBe(302);
    expect(response.headers['location']).toBe(`${TEST_WEB_ORIGIN}/`);
    return cookieHeader(response.headers['set-cookie']);
  }

  /** A conta de suporte como uma versão anterior do primeiro acesso a deixava: senha temporária e nenhum MFA do painel. */
  async function asOldBootstrap(expired: boolean): Promise<string> {
    const { temporaryPassword } = await setTemporaryPassword(api.get<Auth>(AUTH), prisma, support);
    if (expired) {
      await prisma.user.update({
        where: { id: support.id },
        data: { temporaryPasswordExpiresAt: new Date(Date.now() - 60_000) },
      });
    }
    return temporaryPassword;
  }

  beforeAll(async () => {
    database = await createOwnDatabase('sso_cliente');
    const fetcher: SsoFetch = (input, init) => {
      if (new URL(input).origin !== ISSUER) throw new Error('a troca só vai ao console');
      return exchange(input, init);
    };
    api = await createApp({
      databaseUrl: database.url,
      plan: { PLAN: 'profissional' },
      apiOrigin: API_ORIGIN,
      sso: { issuer: ISSUER, publicKey: CONSOLE_X },
      mailbox,
      overrideProviders: [{ provide: SSO_FETCH, useValue: fetcher }],
    });
    prisma = api.get(PrismaService);
    // A conta de suporte da Verax do nó como o primeiro acesso a cria agora: ativa, sem senha e sem MFA do painel.
    const email = `suporte-${randomUUID()}@verax.example`;
    const { id } = await provisionUser(api.get<Auth>(AUTH), {
      email,
      name: 'Suporte Verax',
      role: 'admin_verax',
      tenantId: null,
      status: 'active',
    });
    support = { id, email };
  }, 120_000);

  beforeEach(async () => {
    exchange = () => Promise.reject(new Error('sem troca neste teste'));
    // Cada caso parte da conta do primeiro acesso de agora (sem senha, sem MFA do painel) e sem bloqueio de tentativas.
    await prisma.account.deleteMany({ where: { userId: support.id } });
    await prisma.user.update({
      where: { id: support.id },
      data: { mustChangePassword: false, temporaryPasswordExpiresAt: null, twoFactorEnabled: false },
    });
    await prisma.loginAttempt.deleteMany({ where: { email: support.email } });
    await prisma.session.deleteMany({ where: { userId: support.id } });
  });

  afterAll(async () => {
    await api?.close();
    await database?.drop();
  });

  it('a configuração aceita a entrada única num nó de cliente; a visão de cliente da equipe, não', () => {
    const config = api.get<AppConfig>(APP_CONFIG);
    expect(config.PLAN).toBe('profissional');
    expect(config.cell).toBeNull();
    expect(config.sso?.publicKey.type).toBe('public');
    expect(() =>
      loadConfig({
        NODE_ENV: 'test',
        WEB_ORIGIN: 'http://localhost:5173',
        API_ORIGIN,
        BETTER_AUTH_SECRET: 'x'.repeat(43),
        CSRF_SECRET: 'y'.repeat(43),
        MAIL_FROM: 'nao-responda@verax.example',
        DATABASE_URL: 'postgresql://verax:secret@localhost:5432/verax',
        PLAN: 'profissional',
        SSO_ISSUER: ISSUER,
        SSO_CLIENT_ID,
        SSO_PUBLIC_KEY: CONSOLE_X,
        STAFF_CUSTOMER_VIEW: 'true',
      }),
    ).toThrow(ConfigValidationError);
  });

  it('o responsável entra como o suporte (sem senha nem MFA do painel), e a auditoria diz quem foi', async () => {
    const cookies = await consoleCookie();
    // O MFA é o do console e não há troca de senha: o painel abre direto, e as rotas da API respondem (o guard).
    const me = await request(api.getHttpServer()).get('/v1/me').set('Cookie', cookies).expect(200);
    expect(me.body).toMatchObject({
      email: support.email,
      role: 'admin_verax',
      mfaEnabled: true,
      mustChangePassword: false,
    });
    expect(me.body).not.toHaveProperty('consoleMfa');
    // A marca fica só no servidor: nem o `get-session` do Better Auth a devolve.
    const own = await request(api.getHttpServer())
      .get('/v1/auth/get-session')
      .set('Cookie', cookies)
      .expect(200);
    expect((own.body as { session: object }).session).not.toHaveProperty('consoleMfa');
    await request(api.getHttpServer()).get('/v1/tenants').set('Cookie', cookies).expect(200);
    // A sessão leva a marca do console; a conta continua sem cadastro local, e nenhum usuário nasce.
    const sessions = await prisma.session.findMany({
      where: { userId: support.id },
      select: { consoleMfa: true },
    });
    expect(sessions).toEqual([{ consoleMfa: true }]);
    expect(await prisma.user.findUniqueOrThrow({ where: { id: support.id } })).toMatchObject({
      twoFactorEnabled: false,
      mustChangePassword: false,
    });
    expect(await prisma.account.count({ where: { userId: support.id } })).toBe(0);
    expect(await prisma.user.count({ where: { email: OWNER } })).toBe(0);
    const audit = await prisma.auditLog.findFirst({
      where: { action: 'auth.sso_login', outcome: 'success', resourceId: OWNER },
      orderBy: { occurredAt: 'desc' },
      select: { after: true, actorId: true },
    });
    expect(audit).toEqual({
      actorId: support.id,
      after: { via: 'console_verax', account: 'suporte_verax', email: OWNER },
    });
    await prisma.session.deleteMany({ where: { userId: support.id } });
  });

  it('a conta de uma versão anterior (senha temporária, vencida ou não; ou a do piloto) entra sem ajuste', async () => {
    for (const expired of [false, true]) {
      await asOldBootstrap(expired);
      const cookies = await consoleCookie();
      const me = await request(api.getHttpServer()).get('/v1/me').set('Cookie', cookies).expect(200);
      expect(me.body).toMatchObject({ email: support.email, mfaEnabled: true, mustChangePassword: false });
      await request(api.getHttpServer()).get('/v1/tenants').set('Cookie', cookies).expect(200);
    }
    // O desbloqueio à mão do piloto: MFA marcado sem segredo e sem troca pendente.
    await prisma.user.update({
      where: { id: support.id },
      data: { twoFactorEnabled: true, mustChangePassword: false, temporaryPasswordExpiresAt: null },
    });
    const cookies = await consoleCookie();
    await request(api.getHttpServer()).get('/v1/tenants').set('Cookie', cookies).expect(200);
    await prisma.session.deleteMany({ where: { userId: support.id } });
  });

  it('o login no console com mais de 15 minutos: volta ao painel pedindo para entrar de novo no console', async () => {
    const now = Math.floor(Date.now() / 1000);
    const response = await login(OWNER, { auth_time: now - 16 * 60 });
    expect(response.headers['location']).toBe(`${TEST_WEB_ORIGIN}/login?sso=reentrar`);
    expect(await prisma.session.count({ where: { userId: support.id } })).toBe(0);
    const audit = await prisma.auditLog.findFirst({
      where: { action: 'auth.sso_login', outcome: 'denied' },
      orderBy: { occurredAt: 'desc' },
      select: { after: true },
    });
    expect(audit?.after).toEqual({ reason: 'stale_authentication' });
    // Recente (dentro dos 15 minutos), entra.
    expect((await login(OWNER, { auth_time: now - 10 * 60 })).headers['location']).toBe(
      `${TEST_WEB_ORIGIN}/`,
    );
  });

  it('o token sem o segundo fator do console (amr) é recusado também aqui', async () => {
    for (const amr of [['pwd'], ['otp']]) {
      const response = await login(OWNER, { amr });
      expect(response.headers['location']).toBe(REFUSED);
    }
    expect(await prisma.session.count({ where: { userId: support.id } })).toBe(0);
  });

  it('o login com e-mail e senha da conta de suporte é recusado, dizendo para entrar pelo Admin master', async () => {
    const temporary = await asOldBootstrap(false);
    // A senha errada tem a recusa de sempre: a mensagem só chega a quem acertou a senha.
    const wrong = await signInRequest(api, support.email, 'senha-errada-bem-longa-1').expect(401);
    expect(wrong.body).toMatchObject({ code: 'INVALID_EMAIL_OR_PASSWORD' });
    const refused = await signInRequest(api, support.email, temporary).expect(403);
    expect(refused.body).toMatchObject({ code: 'CONSOLE_LOGIN_REQUIRED' });
    expect(cookieHeader(refused.headers['set-cookie'])).not.toMatch(/session_token=[^;\s]/);
    // Também com o MFA marcado (o piloto): a recusa vem antes do desafio do código.
    await prisma.user.update({ where: { id: support.id }, data: { twoFactorEnabled: true } });
    const withMfa = await signInRequest(api, support.email, temporary).expect(403);
    expect(withMfa.body).toMatchObject({ code: 'CONSOLE_LOGIN_REQUIRED' });
    expect(withMfa.body).not.toHaveProperty('twoFactorRedirect');
    expect(await prisma.session.count({ where: { userId: support.id } })).toBe(0);
    const audits = await prisma.auditLog.findMany({
      where: { action: 'auth.sign_in', resourceId: support.email },
      select: { outcome: true, statusCode: true },
    });
    expect(audits).toEqual(
      expect.arrayContaining([
        { outcome: 'denied', statusCode: 401 },
        { outcome: 'denied', statusCode: 403 },
      ]),
    );
  });

  it('a sessão do console não mexe na senha nem no MFA do painel', async () => {
    const temporary = await asOldBootstrap(false);
    const cookies = await consoleCookie();
    await authPost(api, '/change-password', cookies, {
      currentPassword: temporary,
      newPassword: 'uma senha longa e única 4821',
    }).expect(403);
    await authPost(api, '/two-factor/enable', cookies, { password: temporary }).expect(403);
    await authPost(api, '/two-factor/generate-backup-codes', cookies, { password: temporary }).expect(403);
    expect(await prisma.user.findUniqueOrThrow({ where: { id: support.id } })).toMatchObject({
      twoFactorEnabled: false,
      mustChangePassword: true,
    });
    await prisma.session.deleteMany({ where: { userId: support.id } });
  });

  it('"esqueci minha senha" não manda nada à conta de suporte (a resposta é a mesma)', async () => {
    const tenant = await createTenant(api);
    const customerAdmin = await createUser(api, { role: 'admin_cliente', tenantId: tenant });
    const requestReset = (email: string) =>
      request(api.getHttpServer())
        .post('/v1/auth/request-password-reset')
        .set('Origin', TEST_WEB_ORIGIN)
        .send({ email })
        .expect(200);
    await requestReset(support.email);
    await requestReset(customerAdmin.email);
    await vi.waitFor(() => expect(mailbox.to(customerAdmin.email)).toHaveLength(1));
    expect(mailbox.to(support.email)).toEqual([]);
  });

  it('nunca entra numa conta do cliente, nem com o e-mail dela; a sessão do cliente não leva a marca', async () => {
    const tenant = await createTenant(api);
    const customerAdmin = await createSignedInUser(api, { role: 'admin_cliente', tenantId: tenant });
    const response = await login(customerAdmin.email);
    const cookies = cookieHeader(response.headers['set-cookie']);
    const me = await request(api.getHttpServer()).get('/v1/me').set('Cookie', cookies).expect(200);
    expect(me.body).toMatchObject({ email: support.email, role: 'admin_verax' });
    const sessions = await prisma.session.findMany({
      where: { userId: customerAdmin.id },
      select: { consoleMfa: true },
    });
    expect(sessions.length).toBeGreaterThan(0);
    expect(sessions.every((session) => !session.consoleMfa)).toBe(true);
    await prisma.session.deleteMany({ where: { userId: support.id } });
  });

  it('com duas contas da Verax no nó (não dá para saber qual é o suporte): recusado', async () => {
    const extra = await createUser(api, {
      role: 'admin_verax',
      tenantId: null,
      email: `outra-${randomUUID()}@verax.example`,
    });
    const response = await login(OWNER);
    expect(response.status).toBe(302);
    expect(response.headers['location']).toBe(REFUSED);
    await prisma.user.delete({ where: { email: extra.email } });
  });
});
