import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  DEFAULT_LOGIN_TUNING,
  detectionTuningListSchema,
  detectionTuningStoredSchema,
  detectionTuningWafSignalSchema,
  type LoginTuning,
  type Role,
  ROLES,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { loadLoginTuning, loadVisitorHeader } from '../src/detection-rules/tuning.js';
import { loadSourceConfig } from '../src/weblogs/collect/source-config.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';

const AUTHORIZED = new Date('2026-12-01T12:00:00.000Z');
const PATH = '/v1/detection-tunings';

const TUNED: LoginTuning = {
  failuresThenSuccess: { failures: 5, windowMinutes: 30 },
  bruteForce: { failures: 15, windowMinutes: 10 },
  distributed: { failures: 300, clients: 20 },
};

/**
 * Os parâmetros dos casos de uso (`/v1/detection-tunings`): os administradores (do cliente e da Verax) leem, implementam,
 * mudam e desligam; tudo na trilha do cliente, com o antes e o depois; o worker lê o ajuste ligado; e nada de um cliente
 * alcança o outro.
 */
describe('parâmetros dos casos de uso por cliente', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let sourceA: string;
  let adminA: TestSession & { userId: string };
  let adminB: TestSession & { userId: string };
  let verax: TestSession & { userId: string };
  const sessions = new Map<Role, TestSession & { userId: string }>();

  async function sessionFor(tenantId: string | null, role: Role) {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token, userId: user.id };
  }
  const get = (as: TestSession) => request(app.getHttpServer()).get(PATH).set('Cookie', as.cookie);
  const put = (as: TestSession, body: unknown, scenario = 'SC-0002') =>
    request(app.getHttpServer())
      .put(`${PATH}/${scenario}`)
      .set('Cookie', as.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', as.csrfToken)
      .send(body as object);
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });
  const list = async (as: TestSession) => detectionTuningListSchema.parse((await get(as).expect(200)).body);

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (parâmetros)');
    tenantB = await createTenant(app, 'Cliente Demo B (parâmetros)');
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId: tenantA,
        provider: 'aws',
        // Os testes que rodam juntos não podem repetir a conta (única no banco).
        accountId: String(randomInt(100_000_000_000, 999_999_999_999)),
        regions: ['sa-east-1'],
        connection: 'connected',
      },
    });
    const source = await prisma.awsSource.create({
      data: {
        tenantId: tenantA,
        cloudAccountId: account.id,
        kind: 'elb_logs',
        region: 'sa-east-1',
        resourceId: 'loja',
        name: 'loja',
        details: {},
        method: 's3',
        availability: 'available',
        loggingState: 'enabled',
        permission: 'granted',
        permissionCheckedAt: AUTHORIZED,
        origin: 'discovered',
        authorizedAt: AUTHORIZED,
        authorizedBy: 'usuario-de-teste',
        collectFrom: AUTHORIZED,
        state: 'collecting',
      },
      select: { id: true },
    });
    sourceA = source.id;
    adminA = await sessionFor(tenantA, 'admin_cliente');
    adminB = await sessionFor(tenantB, 'admin_cliente');
    verax = await sessionFor(null, 'admin_verax');
    // Sem cliente escolhido, a equipe da Verax não muda nada.
    await put(verax, { values: TUNED, enabled: true }).expect(409);
    await get(verax).expect(409);
    await request(app.getHttpServer())
      .post('/v1/session/tenant')
      .set('Cookie', verax.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', verax.csrfToken)
      .send({ tenantId: tenantA })
      .expect(200);
    sessions.set('admin_verax', verax);
    sessions.set('admin_cliente', adminA);
    sessions.set('analista_cliente', await sessionFor(tenantA, 'analista_cliente'));
    sessions.set('leitura', await sessionFor(tenantA, 'leitura'));
  });

  afterAll(async () => {
    await app.close();
  });

  it('sem ajuste, vale o padrão; com o balanceador coletando, a fonte está ligada', async () => {
    const before = await list(adminB);
    expect(before).toEqual({
      items: [
        {
          scenarioId: 'SC-0002',
          effective: DEFAULT_LOGIN_TUNING,
          defaults: DEFAULT_LOGIN_TUNING,
          tuning: null,
          sourceOn: false,
        },
      ],
      canWrite: true,
    });
    expect(await loadLoginTuning(prisma, tenantB)).toEqual(DEFAULT_LOGIN_TUNING);
    const [item] = (await list(adminA)).items;
    expect(item?.sourceOn).toBe(true);
  });

  it('o administrador do cliente implementa, muda e desliga; a trilha tem quem, o antes e o depois; o worker lê', async () => {
    const implemented = await put(adminA, { values: TUNED, enabled: true }).expect(200);
    expect(detectionTuningStoredSchema.parse(implemented.body)).toMatchObject({
      values: TUNED,
      enabled: true,
      createdBy: adminA.userId,
      updatedBy: adminA.userId,
    });
    expect(await entryOf(implemented)).toMatchObject({
      action: 'detection_tuning.implement',
      resourceType: 'tenant',
      resourceId: tenantA,
      tenantId: tenantA,
      outcome: 'success',
      actorId: adminA.userId,
      after: { scenarioId: 'SC-0002', values: TUNED, enabled: true },
    });
    expect((await list(adminA)).items[0]).toMatchObject({ effective: TUNED, tuning: { values: TUNED } });
    expect(await loadLoginTuning(prisma, tenantA)).toEqual(TUNED);
    // O worker recebe o ajuste com a configuração do balanceador.
    const config = await loadSourceConfig(prisma, {
      tenantId: tenantA,
      sourceId: sourceA,
      authorizedAt: AUTHORIZED,
    });
    expect(config.login).toEqual(TUNED);

    // A equipe da Verax muda um número e desliga: vale o padrão, e os valores ficam guardados.
    const changed: LoginTuning = { ...TUNED, bruteForce: { failures: 25, windowMinutes: 10 } };
    const off = await put(verax, { values: changed, enabled: false }).expect(200);
    expect(await entryOf(off)).toMatchObject({
      action: 'detection_tuning.update',
      tenantId: tenantA,
      outcome: 'success',
      actorId: verax.userId,
      before: { values: TUNED, enabled: true },
      after: { values: changed, enabled: false },
    });
    const [item] = (await list(adminA)).items;
    expect(item).toMatchObject({
      effective: DEFAULT_LOGIN_TUNING,
      tuning: { values: changed, enabled: false, createdBy: adminA.userId, updatedBy: verax.userId },
    });
    expect(await loadLoginTuning(prisma, tenantA)).toEqual(DEFAULT_LOGIN_TUNING);
    // Uma linha só por cliente e caso de uso.
    expect(await prisma.detectionTuning.count({ where: { tenantId: tenantA } })).toBe(1);
  });

  it('fora do formato: 400, e nada muda', async () => {
    const snapshot = () => prisma.detectionTuning.findMany({ where: { tenantId: tenantA } });
    const before = JSON.stringify(await snapshot());
    const bad: unknown[] = [
      { values: { ...TUNED, failuresThenSuccess: { failures: 5, windowMinutes: 12 } }, enabled: true },
      { values: { ...TUNED, bruteForce: { failures: 2, windowMinutes: 15 } }, enabled: true },
      { values: { ...TUNED, sameAccount: true }, enabled: true },
      { values: TUNED },
      { values: TUNED, enabled: true, tenantId: tenantB },
    ];
    for (const body of bad) await put(adminA, body).expect(400);
    await put(adminA, { values: TUNED, enabled: true }, 'SC-0001').expect(400);
    expect(JSON.stringify(await snapshot())).toBe(before);
  });

  it('a linha gravada fora do formato vale como o padrão, para a tela e para o worker', async () => {
    const tenant = await createTenant(app, 'Cliente Demo C (parâmetros)');
    await prisma.detectionTuning.create({
      data: { tenantId: tenant, scenarioId: 'SC-0002', values: { failuresThenSuccess: { failures: 1 } } },
    });
    expect(await loadLoginTuning(prisma, tenant)).toEqual(DEFAULT_LOGIN_TUNING);
    const admin = await sessionFor(tenant, 'admin_cliente');
    expect((await list(admin)).items[0]).toMatchObject({ effective: DEFAULT_LOGIN_TUNING, tuning: null });
  });

  it.each(ROLES)('%s: os administradores leem e mudam, os outros papéis não', async (role) => {
    const as = sessions.get(role) as TestSession;
    const admin = role === 'admin_cliente' || role === 'admin_verax';
    const read = await get(as);
    expect(read.status).toBe(admin ? 200 : 403);
    if (admin) expect(detectionTuningListSchema.parse(read.body).canWrite).toBe(true);
    const response = await put(as, { values: TUNED, enabled: true });
    expect(response.status).toBe(admin ? 200 : 403);
    expect(await entryOf(response)).toMatchObject({
      outcome: admin ? 'success' : 'denied',
      tenantId: tenantA,
    });
  });

  it('B não lê nem muda o ajuste de A', async () => {
    const before = JSON.stringify(await prisma.detectionTuning.findMany({ where: { tenantId: tenantA } }));
    expect((await list(adminB)).items[0]?.tuning).toBeNull();
    await put(adminB, { values: DEFAULT_LOGIN_TUNING, enabled: false }).expect(200);
    expect(JSON.stringify(await prisma.detectionTuning.findMany({ where: { tenantId: tenantA } }))).toBe(
      before,
    );
    expect((await list(adminA)).items[0]?.tuning?.updatedBy).not.toBe(adminB.userId);
    await request(app.getHttpServer()).get(PATH).expect(401);
  });

  it('o cabeçalho do visitante (990406): grava, lê no sinal do WAF, fica quando o painel de antes não o manda, apaga com null', async () => {
    const signalOf = (as: TestSession) =>
      request(app.getHttpServer()).get(`${PATH}/SC-0002/waf-signal`).set('Cookie', as.cookie);
    const signal = async (as: TestSession) =>
      detectionTuningWafSignalSchema.parse((await signalOf(as).expect(200)).body);
    expect(await signal(adminB)).toEqual({
      scenarioId: 'SC-0002',
      visitorHeader: null,
      effectiveVisitorHeader: null,
      wafOn: false,
    });
    const written = await put(adminB, {
      values: TUNED,
      enabled: true,
      visitorHeader: 'x-demo-visitor',
    }).expect(200);
    // A resposta é a de sempre: o painel de antes a lê com o contrato estrito.
    expect(detectionTuningStoredSchema.safeParse(written.body).success).toBe(true);
    expect(written.body).not.toHaveProperty('visitorHeader');
    expect(await entryOf(written)).toMatchObject({ after: { visitorHeader: 'x-demo-visitor' } });
    expect(await signal(adminB)).toMatchObject({
      visitorHeader: 'x-demo-visitor',
      effectiveVisitorHeader: 'x-demo-visitor',
    });
    expect(await loadVisitorHeader(prisma, tenantB)).toBe('x-demo-visitor');
    // O painel de antes não manda o campo: fica o gravado.
    const old = await put(adminB, { values: TUNED, enabled: true }).expect(200);
    expect(await entryOf(old)).toMatchObject({
      before: { visitorHeader: 'x-demo-visitor' },
      after: { visitorHeader: 'x-demo-visitor' },
    });
    // Desligado o ajuste, o motor não usa o cabeçalho, que fica guardado.
    await put(adminB, { values: TUNED, enabled: false }).expect(200);
    expect(await signal(adminB)).toMatchObject({
      visitorHeader: 'x-demo-visitor',
      effectiveVisitorHeader: null,
    });
    expect(await loadVisitorHeader(prisma, tenantB)).toBeNull();
    // Fora da forma estrita (o nome entra no texto da consulta do WAF): 400, e nada muda.
    for (const visitorHeader of [
      'X-Demo-Visitor',
      'x-demo-visitor/ | display @message',
      'x"',
      'x y',
      '',
      'a'.repeat(65),
    ]) {
      await put(adminB, { values: TUNED, enabled: true, visitorHeader }).expect(400);
    }
    expect(await signal(adminB)).toMatchObject({ visitorHeader: 'x-demo-visitor' });
    // O banco recusa a linha fora da forma, mesmo gravada por fora da API.
    await expect(
      prisma.detectionTuning.updateMany({ where: { tenantId: tenantB }, data: { visitorHeader: 'X Y' } }),
    ).rejects.toThrow();
    // null apaga.
    await put(adminB, { values: TUNED, enabled: true, visitorHeader: null }).expect(200);
    expect(await signal(adminB)).toMatchObject({ visitorHeader: null, effectiveVisitorHeader: null });
    // A não vê o de B; quem não administra não lê; sem sessão, 401.
    await put(adminB, { values: TUNED, enabled: true, visitorHeader: 'x-demo-visitor' }).expect(200);
    expect((await signal(adminA)).visitorHeader).toBeNull();
    await signalOf(sessions.get('analista_cliente') as TestSession).expect(403);
    await request(app.getHttpServer()).get(`${PATH}/SC-0002/waf-signal`).expect(401);
    await signalOf(adminA).expect(200);
    await request(app.getHttpServer())
      .get(`${PATH}/SC-0001/waf-signal`)
      .set('Cookie', adminA.cookie)
      .expect(400);
  });

  it('o sinal do WAF diz se o log do WAF do cliente é lido pelas consultas agregadas', async () => {
    const tenant = await createTenant(app, 'Cliente Demo D (sinal do WAF)');
    const admin = await sessionFor(tenant, 'admin_cliente');
    const signal = async () =>
      detectionTuningWafSignalSchema.parse(
        (
          await request(app.getHttpServer())
            .get(`${PATH}/SC-0002/waf-signal`)
            .set('Cookie', admin.cookie)
            .expect(200)
        ).body,
      );
    expect((await signal()).wafOn).toBe(false);
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId: tenant,
        provider: 'aws',
        accountId: String(randomInt(100_000_000_000, 999_999_999_999)),
        regions: ['sa-east-1'],
        connection: 'connected',
      },
    });
    await prisma.awsSource.create({
      data: {
        tenantId: tenant,
        cloudAccountId: account.id,
        kind: 'cloudwatch_log_group',
        region: 'sa-east-1',
        resourceId: 'aws-waf-logs-loja',
        name: 'aws-waf-logs-loja',
        details: { destinationType: 'cloudwatch', logGroup: 'aws-waf-logs-loja', category: 'waf' },
        method: 'cloudwatch',
        availability: 'available',
        permission: 'granted',
        origin: 'discovered',
        authorizedAt: AUTHORIZED,
        authorizedBy: 'usuario-de-teste',
        collectFrom: AUTHORIZED,
        state: 'collecting',
      },
    });
    expect((await signal()).wafOn).toBe(true);
  });
});
