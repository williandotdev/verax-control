import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  AWS_READER_TEMPLATE_VERSION,
  awsAccountRegionsSchema,
  awsOnboardingSchema,
  type Role,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { Prisma } from '../src/generated/prisma/client.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';

const accountId = () => String(randomInt(100_000_000_000, 999_999_999_999));
const MINUTE = 60_000;
const VERIFIED = new Date('2026-11-21T00:00:00.000Z');
const today = () => new Date().toISOString().slice(0, 10);

/**
 * A aba "Regiões" da conta AWS (`…/aws/regions`): a lista, tirar uma região inteira da leitura e devolvê-la. As contas
 * nascem conectadas, direto no banco; nenhum teste chama a AWS (a API só grava a escolha, e o worker a respeita).
 */
describe('regiões da leitura da conta AWS', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let adminA: TestSession & { userId: string };
  let adminB: TestSession & { userId: string };
  const sessions = new Map<Role, TestSession>();

  async function sessionFor(tenantId: string | null, role: Role) {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token, userId: user.id };
  }
  const get = (session: TestSession, path: string) =>
    request(app.getHttpServer()).get(path).set('Cookie', session.cookie);
  const post = (session: TestSession, path: string) =>
    request(app.getHttpServer())
      .post(path)
      .set('Cookie', session.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', session.csrfToken);
  const base = (id: string) => `/v1/cloud-accounts/${id}/aws`;
  const regionsOf = async (session: TestSession, id: string) =>
    awsAccountRegionsSchema.parse((await get(session, `${base(id)}/regions`).expect(200)).body);
  const exclude = (session: TestSession, id: string, region: string) =>
    post(session, `${base(id)}/regions/${region}/exclude`);
  const include = (session: TestSession, id: string, region: string) =>
    post(session, `${base(id)}/regions/${region}/include`);
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });
  const sourceRow = (id: string) => prisma.awsSource.findUniqueOrThrow({ where: { id } });
  const exclusionsOf = (id: string) =>
    prisma.awsRegionExclusion.findMany({ where: { cloudAccountId: id }, orderBy: { region: 'asc' } });
  const runsOf = (id: string) =>
    prisma.awsDiscoveryRun.findMany({
      where: { cloudAccountId: id },
      orderBy: [{ requestedAt: 'asc' }, { id: 'asc' }],
    });

  /** Uma conta AWS já verificada e conectada, com a descoberta terminada (sa-east-1 e us-east-1). */
  async function discoveredAccount(
    tenantId: string,
    data: Partial<Prisma.CloudAccountUncheckedCreateInput> = {},
  ) {
    const cloud = await prisma.cloudAccount.create({
      data: {
        tenantId,
        provider: 'aws',
        accountId: accountId(),
        regions: ['sa-east-1'],
        connection: 'connected',
        ingestFrom: VERIFIED,
        awsTemplateVersion: AWS_READER_TEMPLATE_VERSION,
        awsCapabilities: ['discovery', 'service-logs', 'findings', 'log-groups'],
        awsCapabilitiesCheckedAt: VERIFIED,
        ...data,
      },
    });
    const at = new Date(Date.now() - 60 * MINUTE);
    await prisma.awsDiscoveryRun.create({
      data: {
        tenantId: cloud.tenantId,
        cloudAccountId: cloud.id,
        trigger: 'connect',
        status: 'succeeded',
        requestedAt: at,
        startedAt: at,
        finishedAt: at,
        regions: ['sa-east-1', 'us-east-1'],
      },
    });
    return cloud;
  }

  /** Uma fonte descoberta, disponível e com a permissão conferida, ainda fora da leitura. */
  function source(
    cloud: { id: string; tenantId: string },
    data: Partial<Prisma.AwsSourceUncheckedCreateInput> = {},
  ) {
    return prisma.awsSource.create({
      data: {
        tenantId: cloud.tenantId,
        cloudAccountId: cloud.id,
        kind: 'guardduty',
        region: 'sa-east-1',
        resourceId: `det-${randomInt(1e6, 9e6)}`,
        name: 'GuardDuty',
        details: { detectorId: 'det1' },
        method: 'api',
        availability: 'available',
        loggingState: 'enabled',
        permission: 'granted',
        permissionCheckedAt: VERIFIED,
        notes: [],
        state: 'available',
        ...data,
      },
    });
  }
  /** Uma fonte na leitura (autorizada por alguém, coletando). */
  const reading = (
    cloud: { id: string; tenantId: string },
    data: Partial<Prisma.AwsSourceUncheckedCreateInput> = {},
  ) =>
    source(cloud, {
      authorizedAt: VERIFIED,
      authorizedBy: adminA.userId,
      collectFrom: VERIFIED,
      state: 'collecting',
      ...data,
    });

  beforeAll(async () => {
    app = await createApp({
      nodeEgressIps: '203.0.113.10/32',
      awsReader: { serviceAccountId: '123456789012345678901' },
    });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (regiões AWS)');
    tenantB = await createTenant(app, 'Cliente Demo B (regiões AWS)');
    adminA = await sessionFor(tenantA, 'admin_cliente');
    adminB = await sessionFor(tenantB, 'admin_cliente');
    sessions.set('admin_cliente', adminA);
    sessions.set('analista_cliente', await sessionFor(tenantA, 'analista_cliente'));
    sessions.set('leitura', await sessionFor(tenantA, 'leitura'));
  });

  afterAll(async () => {
    await app.close();
  });

  it('a lista: as regiões da descoberta, do cadastro e das fontes, com as fontes e as lidas de cada uma', async () => {
    const cloud = await discoveredAccount(tenantA);
    await reading(cloud);
    await source(cloud, { kind: 'security_hub', resourceId: 'hub', name: 'Security Hub' });
    await reading(cloud, { region: 'eu-west-1', resourceId: 'det-irlanda' });
    // A linha do cadastro manual não tem região ("conta inteira") e não entra na lista.
    await source(cloud, {
      kind: 'cloudtrail',
      region: 'global',
      resourceId: 'legacy',
      name: 'trilha-da-conta',
      details: { bucket: 'trilha-da-conta', legacySource: 'cloudtrail' },
      method: 's3',
      origin: 'legacy',
      authorizedAt: VERIFIED,
      state: 'collecting',
    });

    for (const role of ['admin_cliente', 'analista_cliente', 'leitura'] as const) {
      expect(await regionsOf(sessions.get(role) as TestSession, cloud.id), role).toEqual({
        cloudAccountId: cloud.id,
        regions: [
          { region: 'sa-east-1', read: true, excludedAt: null, sources: 2, readSources: 1 },
          { region: 'eu-west-1', read: true, excludedAt: null, sources: 1, readSources: 1 },
          { region: 'us-east-1', read: true, excludedAt: null, sources: 0, readSources: 0 },
        ],
      });
    }
  });

  it('tirar uma região: as fontes dela na leitura saem, com o motivo, e a mudança fica na trilha', async () => {
    const cloud = await discoveredAccount(tenantA);
    const detector = await reading(cloud);
    const pending = await source(cloud, {
      kind: 'security_hub',
      resourceId: 'hub',
      name: 'Security Hub',
      probeRequestedAt: new Date(),
    });
    // Tirada por alguém antes: continua do jeito que estava.
    const removed = await reading(cloud, {
      kind: 'inspector',
      resourceId: 'inspector',
      name: 'Inspector',
      revokedAt: VERIFIED,
      state: 'revoked',
    });
    const elsewhere = await reading(cloud, { region: 'us-east-1', resourceId: 'det-virginia' });
    const before = Date.now();

    const response = await exclude(adminA, cloud.id, 'sa-east-1').expect(200);
    const regions = awsAccountRegionsSchema.parse(response.body);
    const row = regions.regions.find((item) => item.region === 'sa-east-1');
    expect(row).toMatchObject({ read: false, sources: 3, readSources: 0 });
    expect(Date.parse(row?.excludedAt ?? '')).toBeGreaterThanOrEqual(before - 1_000);
    expect(regions.regions.find((item) => item.region === 'us-east-1')).toMatchObject({
      read: true,
      readSources: 1,
    });

    expect(await exclusionsOf(cloud.id)).toMatchObject([
      { tenantId: tenantA, region: 'sa-east-1', excludedBy: adminA.userId },
    ]);
    expect(await sourceRow(detector.id)).toMatchObject({
      state: 'revoked',
      stateCode: 'region_excluded',
      // Quem pôs na leitura continua guardado: a fonte volta com a região.
      authorizedBy: adminA.userId,
    });
    expect((await sourceRow(detector.id)).revokedAt).not.toBeNull();
    // A sondagem pedida numa fonte da região é desfeita: nada é lido nela.
    expect(await sourceRow(pending.id)).toMatchObject({ state: 'available', probeRequestedAt: null });
    expect(await sourceRow(removed.id)).toEqual(removed);
    expect(await sourceRow(elsewhere.id)).toEqual(elsewhere);

    const onboarding = awsOnboardingSchema.parse(
      (await get(adminA, `${base(cloud.id)}/onboarding`).expect(200)).body,
    );
    expect(onboarding.sources.find((item) => item.id === detector.id)).toMatchObject({
      state: 'revoked',
      stateCode: 'region_excluded',
    });

    expect(await entryOf(response)).toMatchObject({
      action: 'cloud_account.aws_region_excluded',
      outcome: 'success',
      actorId: adminA.userId,
      tenantId: tenantA,
      resourceType: 'cloud_account',
      resourceId: cloud.id,
      before: { region: 'sa-east-1', read: true },
      after: {
        region: 'sa-east-1',
        read: false,
        revoked: {
          count: 1,
          sources: [{ id: detector.id, kind: 'guardduty', resourceId: detector.resourceId }],
        },
      },
    });

    // De novo: já está fora.
    const again = await exclude(adminA, cloud.id, 'sa-east-1').expect(409);
    expect(again.body).toMatchObject({ code: 'REGION_ALREADY_EXCLUDED' });
    expect(await exclusionsOf(cloud.id)).toHaveLength(1);
  });

  it('com a região fora, nenhuma fonte dela entra na leitura nem é conferida; a de outra região, sim', async () => {
    const cloud = await discoveredAccount(tenantA);
    const pending = await source(cloud, { kind: 'security_hub', resourceId: 'hub', name: 'Security Hub' });
    const other = await source(cloud, { region: 'us-east-1', resourceId: 'det-virginia' });
    await exclude(adminA, cloud.id, 'sa-east-1').expect(200);

    const authorize = await post(adminA, `${base(cloud.id)}/sources/authorize`)
      .send({ sourceIds: [pending.id] })
      .expect(409);
    expect(authorize.body).toMatchObject({ code: 'SOURCE_REGION_EXCLUDED' });
    // Tudo ou nada: com uma fonte da região no pedido, nenhuma entra.
    await post(adminA, `${base(cloud.id)}/sources/authorize`)
      .send({ sourceIds: [other.id, pending.id] })
      .expect(409);
    const retry = await post(adminA, `${base(cloud.id)}/sources/${pending.id}/retry`).expect(409);
    expect(retry.body).toMatchObject({ code: 'SOURCE_REGION_EXCLUDED' });
    expect(await sourceRow(pending.id)).toEqual(pending);
    expect(await sourceRow(other.id)).toEqual(other);

    await post(adminA, `${base(cloud.id)}/sources/authorize`)
      .send({ sourceIds: [other.id] })
      .expect(200);
    expect(await sourceRow(other.id)).toMatchObject({ state: 'authorized', revokedAt: null });
  });

  it('devolver a região: as fontes que saíram com ela voltam a partir de hoje, e uma descoberta é pedida', async () => {
    const cloud = await discoveredAccount(tenantA);
    const detector = await reading(cloud);
    const removed = await reading(cloud, {
      kind: 'inspector',
      resourceId: 'inspector',
      name: 'Inspector',
      revokedAt: VERIFIED,
      state: 'revoked',
    });
    await exclude(adminA, cloud.id, 'sa-east-1').expect(200);
    const runsBefore = await runsOf(cloud.id);

    const response = await include(adminA, cloud.id, 'sa-east-1').expect(200);
    expect(
      awsAccountRegionsSchema.parse(response.body).regions.find((item) => item.region === 'sa-east-1'),
    ).toEqual({
      region: 'sa-east-1',
      read: true,
      excludedAt: null,
      sources: 2,
      readSources: 1,
    });
    expect(await exclusionsOf(cloud.id)).toEqual([]);
    const back = await sourceRow(detector.id);
    expect(back).toMatchObject({
      state: 'authorized',
      stateCode: 'awaiting_collector',
      revokedAt: null,
      authorizedBy: adminA.userId,
    });
    // Sem histórico: a leitura recomeça no dia da volta, e o período fora não é lido.
    expect(back.collectFrom?.toISOString().slice(0, 10)).toBe(today());
    // A que alguém tirou sozinha antes continua fora.
    expect(await sourceRow(removed.id)).toEqual(removed);

    const runs = await runsOf(cloud.id);
    expect(runs).toHaveLength(runsBefore.length + 1);
    const requested = runs.at(-1);
    expect(requested).toMatchObject({ trigger: 'scheduled', status: 'pending' });

    expect(await entryOf(response)).toMatchObject({
      action: 'cloud_account.aws_region_included',
      outcome: 'success',
      actorId: adminA.userId,
      tenantId: tenantA,
      resourceId: cloud.id,
      before: { region: 'sa-east-1', read: false, excludedBy: adminA.userId },
      after: {
        region: 'sa-east-1',
        read: true,
        restored: {
          count: 1,
          sources: [{ id: detector.id, kind: 'guardduty', resourceId: detector.resourceId }],
        },
        collectFrom: today(),
        discoveryRunId: requested?.id,
      },
    });

    const again = await include(adminA, cloud.id, 'sa-east-1').expect(409);
    expect(again.body).toMatchObject({ code: 'REGION_NOT_EXCLUDED' });
  });

  it('com o monitoramento desativado: tirar vale; devolver pede a reativação antes', async () => {
    const cloud = await discoveredAccount(tenantA, { status: 'inactive' });
    await exclude(adminA, cloud.id, 'us-east-1').expect(200);
    await include(adminA, cloud.id, 'us-east-1').expect(400);
    expect(await exclusionsOf(cloud.id)).toMatchObject([{ region: 'us-east-1' }]);
  });

  it('a região do caminho é uma região da AWS; a conta, uma conta AWS', async () => {
    const cloud = await discoveredAccount(tenantA);
    for (const region of ['global', 'SA-EAST-1', 'sa-east', 'xx']) {
      await exclude(adminA, cloud.id, region).expect(400);
    }
    const gcp = await prisma.cloudAccount.create({
      data: { tenantId: tenantA, provider: 'gcp', accountId: `vx-reg-${randomInt(1e6, 9e6)}`, regions: [] },
    });
    await get(adminA, `${base(gcp.id)}/regions`).expect(400);
    await exclude(adminA, gcp.id, 'sa-east-1').expect(400);
    expect(await exclusionsOf(cloud.id)).toEqual([]);
  });

  it('papéis: só administradores tiram e devolvem; analista e leitura, 403, com a recusa na trilha', async () => {
    const cloud = await discoveredAccount(tenantA);
    const detector = await reading(cloud);
    await exclude(adminA, cloud.id, 'us-east-1').expect(200);
    for (const role of ['analista_cliente', 'leitura'] as const) {
      const session = sessions.get(role) as TestSession;
      const denied = await exclude(session, cloud.id, 'sa-east-1').expect(403);
      await include(session, cloud.id, 'us-east-1').expect(403);
      expect(await entryOf(denied)).toMatchObject({ outcome: 'denied', statusCode: 403, tenantId: tenantA });
    }
    expect(await exclusionsOf(cloud.id)).toMatchObject([{ region: 'us-east-1' }]);
    expect(await sourceRow(detector.id)).toEqual(detector);
  });

  it('isolamento: A não lê, não tira e não devolve região de B (404), e nada de B muda', async () => {
    const ofB = await discoveredAccount(tenantB);
    const detector = await source(ofB, {
      authorizedAt: VERIFIED,
      authorizedBy: adminB.userId,
      collectFrom: VERIFIED,
      state: 'collecting',
    });
    await exclude(adminB, ofB.id, 'us-east-1').expect(200);
    const exclusions = await exclusionsOf(ofB.id);

    await get(adminA, `${base(ofB.id)}/regions`).expect(404);
    const attempts = [
      await exclude(adminA, ofB.id, 'sa-east-1').expect(404),
      await include(adminA, ofB.id, 'us-east-1').expect(404),
    ];
    for (const attempt of attempts) {
      expect(await entryOf(attempt)).toMatchObject({
        outcome: 'failure',
        statusCode: 404,
        tenantId: tenantA,
      });
    }
    expect(await exclusionsOf(ofB.id)).toEqual(exclusions);
    expect(await sourceRow(detector.id)).toEqual(detector);

    // B continua enxergando e operando o que é dele.
    expect(
      (await regionsOf(adminB, ofB.id)).regions.find((item) => item.region === 'us-east-1'),
    ).toMatchObject({
      read: false,
    });
    await exclude(adminB, ofB.id, 'sa-east-1').expect(200);
    expect(await sourceRow(detector.id)).toMatchObject({ state: 'revoked', stateCode: 'region_excluded' });
  });
});
