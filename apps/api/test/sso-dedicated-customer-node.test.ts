import 'reflect-metadata';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { SSO_CLIENT_ID } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SSO_ATTEMPT_COOKIE } from '../src/auth/sso/sso-plugin.js';
import { SSO_FETCH, type SsoFetch } from '../src/auth/sso/token-exchange.js';
import { APP_CONFIG, type AppConfig } from '../src/common/config/config.module.js';
import { ConfigValidationError, loadConfig } from '../src/common/config/load-config.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { cookieHeader, createSignedInUser, createTenant, createUser } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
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
 * usuário e o MFA do console). O fluxo e as conferências do token são os do nó da Verax
 * (`sso-dedicated-interno.test.ts`, com o console de verdade); aqui, quem entra: a conta de SUPORTE da Verax do nó (a
 * única `admin_verax` sem cliente, ativa e com o MFA do painel), nunca uma conta do cliente, e a auditoria (que o
 * cliente vê) diz que foi a Verax e quem. Num banco só deste arquivo: a conta de suporte é a única `admin_verax`.
 */
describe('nó dedicado de cliente: entrada única como o suporte da Verax', () => {
  let database: OwnDatabase;
  let api: NestExpressApplication;
  let prisma: PrismaService;
  let support: { email: string };
  let exchange: SsoFetch = () => Promise.reject(new Error('sem troca neste teste'));

  async function login(email: string): Promise<request.Response> {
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
      overrideProviders: [{ provide: SSO_FETCH, useValue: fetcher }],
    });
    prisma = api.get(PrismaService);
    // A conta de suporte da Verax do nó (a do primeiro acesso, já com a senha definitiva e o MFA do painel).
    support = await createSignedInUser(api, { role: 'admin_verax', tenantId: null });
  }, 120_000);

  beforeEach(() => {
    exchange = () => Promise.reject(new Error('sem troca neste teste'));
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

  it('o responsável do console entra como o suporte da Verax, e a auditoria diz quem foi', async () => {
    const response = await login(OWNER);
    expect(response.status).toBe(302);
    expect(response.headers['location']).toBe(`${TEST_WEB_ORIGIN}/`);
    const cookies = cookieHeader(response.headers['set-cookie']);
    const me = await request(api.getHttpServer()).get('/v1/me').set('Cookie', cookies).expect(200);
    expect(me.body).toMatchObject({ email: support.email, role: 'admin_verax' });
    expect(await prisma.user.count({ where: { email: OWNER } })).toBe(0);
    const audit = await prisma.auditLog.findFirst({
      where: { action: 'auth.sso_login', outcome: 'success', resourceId: OWNER },
      select: { after: true },
    });
    expect(audit?.after).toEqual({ via: 'console_verax', account: 'suporte_verax', email: OWNER });
  });

  it('nunca entra numa conta do cliente, nem com o e-mail dela', async () => {
    const tenant = await createTenant(api);
    const customerAdmin = await createSignedInUser(api, { role: 'admin_cliente', tenantId: tenant });
    const response = await login(customerAdmin.email);
    const cookies = cookieHeader(response.headers['set-cookie']);
    const me = await request(api.getHttpServer()).get('/v1/me').set('Cookie', cookies).expect(200);
    expect(me.body).toMatchObject({ email: support.email, role: 'admin_verax' });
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
