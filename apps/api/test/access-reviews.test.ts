import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  accessReviewItemSchema,
  accessReviewListSchema,
  accessReviewSchema,
  accessReviewStatusSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AccessReviewsService } from '../src/access-reviews/access-reviews.service.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { describeTenantIsolation, type TestSession } from './support/tenant-isolation.js';

type Session = TestSession & { userId: string };
const DAY = 24 * 60 * 60 * 1000;
/** Conta fictícia única por execução: a conta é única no banco inteiro (`provider`, `accountId`). */
const ACCOUNT = `9${String(Date.now()).slice(-11)}`;

describe('revisão trimestral dos acessos privilegiados', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let adminA: Session;
  let adminB: Session;
  let analystA: Session;
  let readerA: Session;
  let verax: Session;

  async function sessionFor(
    tenantId: string | null,
    role: 'admin_cliente' | 'analista_cliente' | 'leitura' | 'admin_verax',
    name = 'Pessoa de teste',
  ): Promise<Session> {
    const user = await createSignedInUser(app, { role, tenantId, name });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token, userId: user.id };
  }
  const call = (session: Session) => {
    const server = request(app.getHttpServer());
    const write = (method: 'post' | 'patch', path: string) =>
      server[method](path)
        .set('Cookie', session.cookie)
        .set('Origin', TEST_WEB_ORIGIN)
        .set('X-CSRF-Token', session.csrfToken);
    return {
      get: (path: string) => server.get(path).set('Cookie', session.cookie),
      post: (path: string, body?: object) => (body ? write('post', path).send(body) : write('post', path)),
      patch: (path: string, body: object) => write('patch', path).send(body),
    };
  };
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });

  /** Uma revisão direto no banco (sem a API), para os testes que não dependem da foto. */
  async function seedReview(tenantId: string, status: 'in_progress' | 'completed', completedAt?: Date) {
    // A identidade vai à parte, com o cliente explícito: na criação aninhada o `tenantId` vem da chave composta da
    // revisão e não é aceito no corpo.
    const review = await prisma.accessReview.create({
      data: {
        tenantId,
        status,
        startedByName: 'Semente',
        ...(status === 'completed' && { completedAt: completedAt ?? new Date(), completedByName: 'Semente' }),
      },
    });
    await prisma.accessReviewItem.create({
      data: {
        tenantId,
        reviewId: review.id,
        kind: 'aws_root',
        accountId: ACCOUNT,
        identifier: `arn:aws:iam::${ACCOUNT}:root`,
        label: `Root da conta ${ACCOUNT}`,
        reasons: ['root_account'],
        ...(status === 'completed' && {
          decision: 'remove',
          decidedAt: new Date(),
          decidedByName: 'Semente',
        }),
      },
    });
    return prisma.accessReview.findUniqueOrThrow({ where: { id: review.id }, include: { items: true } });
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A');
    tenantB = await createTenant(app, 'Cliente Demo B');
    adminA = await sessionFor(tenantA, 'admin_cliente', 'Bruna Admin');
    adminB = await sessionFor(tenantB, 'admin_cliente');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    readerA = await sessionFor(tenantA, 'leitura');
    verax = await sessionFor(null, 'admin_verax');
    await call(verax).post('/v1/session/tenant', { tenantId: tenantA }).expect(200);

    // O que o produto já leu do cliente A: uma conta AWS com o retrato e um alerta de administrador concedido.
    await prisma.cloudAccount.create({
      data: {
        tenantId: tenantA,
        provider: 'aws',
        accountId: ACCOUNT,
        regions: ['sa-east-1'],
        status: 'active',
      },
    });
    await prisma.inventorySnapshot.create({
      data: {
        tenantId: tenantA,
        accountId: ACCOUNT,
        collectedAt: new Date(Date.now() - DAY),
        root: {
          mfaEnabled: false,
          accessKeysPresent: false,
          risk: 'critical',
          reasons: ['root_without_mfa'],
        },
        items: {
          users: [
            {
              accountId: ACCOUNT,
              risk: 'high',
              reasons: ['console_without_mfa'],
              userName: 'ana',
              arn: `arn:aws:iam::${ACCOUNT}:user/ana`,
              createdAt: null,
              consoleAccess: true,
              mfaEnabled: false,
              activeKeys: 0,
            },
          ],
          keys: [],
          instances: [],
          buckets: [],
          'security-groups': [],
        },
      },
    });
  });

  afterAll(async () => {
    await app.close();
  });

  describeTenantIsolation({
    resource: 'revisões de acesso',
    basePath: '/v1/access-reviews',
    context: () => ({ app, sessionA: adminA, sessionB: adminB }),
    createInTenantB: async () => (await seedReview(tenantB, 'completed')).id,
    readDirect: (id) => prisma.accessReview.findUniqueOrThrow({ where: { id }, include: { items: true } }),
  });

  it('analista e somente leitura não leem a revisão (403)', async () => {
    await call(analystA).get('/v1/access-reviews/status').expect(403);
    await call(readerA).get('/v1/access-reviews').expect(403);
    await call(analystA).post('/v1/access-reviews').expect(403);
  });

  it('o administrador do cliente inicia, decide e conclui; tudo na trilha; a Verax acompanha sem escrever', async () => {
    const before = accessReviewStatusSchema.parse(
      (await call(adminA).get('/v1/access-reviews/status').expect(200)).body,
    );
    expect(before).toMatchObject({ state: 'never', lastCompletedAt: null, dueAt: null, inProgress: null });

    // A Verax acompanha: não inicia.
    const denied = await call(verax).post('/v1/access-reviews').expect(403);
    expect(await entryOf(denied)).toMatchObject({ outcome: 'denied', statusCode: 403 });

    const started = await call(adminA).post('/v1/access-reviews').expect(201);
    const review = accessReviewSchema.parse(started.body);
    expect(review).toMatchObject({
      status: 'in_progress',
      startedBy: { id: adminA.userId, name: 'Bruna Admin' },
    });
    expect(await entryOf(started)).toMatchObject({ action: 'access_review.start', tenantId: tenantA });
    // A foto: a root (sem MFA), o usuário sem MFA no console e o próprio administrador do painel.
    const byKind = Object.fromEntries(review.items.map((item) => [item.kind, item]));
    expect(byKind['aws_root']).toMatchObject({
      identifier: `arn:aws:iam::${ACCOUNT}:root`,
      reasons: ['root_account', 'root_without_mfa'],
      decision: null,
    });
    expect(byKind['iam_user']).toMatchObject({ label: 'ana', reasons: ['console_without_mfa'] });
    expect(review.items.some((item) => item.kind === 'panel_admin' && item.label === 'Bruna Admin')).toBe(
      true,
    );
    expect(review.gaps).toEqual(
      expect.arrayContaining([
        { code: 'iam_policies_not_read', accountId: null },
        { code: 'credential_report_not_read', accountId: null },
      ]),
    );
    // Uma em andamento por vez.
    await call(adminA).post('/v1/access-reviews').expect(409);

    // Manter pede justificativa.
    const [first, ...rest] = review.items;
    if (!first) throw new Error('a foto veio vazia');
    await call(adminA)
      .patch(`/v1/access-reviews/${review.id}/items/${first.id}`, { decision: 'keep' })
      .expect(400);
    await call(adminA)
      .patch(`/v1/access-reviews/${review.id}/items/${first.id}`, { decision: 'keep', decidedBy: 'x' })
      .expect(400);
    // A Verax não decide.
    await call(verax)
      .patch(`/v1/access-reviews/${review.id}/items/${first.id}`, { decision: 'remove' })
      .expect(403);
    const kept = await call(adminA)
      .patch(`/v1/access-reviews/${review.id}/items/${first.id}`, {
        decision: 'keep',
        justification: '  Conta de emergência, cofre  ',
      })
      .expect(200);
    expect(accessReviewItemSchema.parse(kept.body)).toMatchObject({
      decision: 'keep',
      justification: 'Conta de emergência, cofre',
      decidedBy: { id: adminA.userId, name: 'Bruna Admin' },
    });
    expect(await entryOf(kept)).toMatchObject({
      action: 'access_review.decide',
      resourceType: 'access_review_item',
      resourceId: first.id,
      tenantId: tenantA,
    });

    // Concluir com pendentes: 409.
    await call(adminA).post(`/v1/access-reviews/${review.id}/complete`).expect(409);
    for (const item of rest) {
      await call(adminA)
        .patch(`/v1/access-reviews/${review.id}/items/${item.id}`, { decision: 'remove' })
        .expect(200);
    }
    // A Verax não conclui.
    await call(verax).post(`/v1/access-reviews/${review.id}/complete`).expect(403);
    const done = await call(adminA).post(`/v1/access-reviews/${review.id}/complete`).expect(200);
    const completed = accessReviewSchema.parse(done.body);
    expect(completed).toMatchObject({
      status: 'completed',
      completedBy: { id: adminA.userId, name: 'Bruna Admin' },
      total: review.items.length,
      decided: review.items.length,
      keep: 1,
      remove: review.items.length - 1,
    });
    // A conclusão e uma ação de correção por identidade marcada "remover", tudo na trilha da mesma requisição.
    const doneEntries = await prisma.auditLog.findMany({
      where: { requestId: done.headers['x-request-id'] },
    });
    expect(doneEntries.find((entry) => entry.action === 'access_review.complete')).toMatchObject({
      tenantId: tenantA,
    });
    const removed = rest;
    const actions = await prisma.remediationAction.findMany({
      where: { tenantId: tenantA, originKind: 'access_review' },
      include: { events: true },
    });
    expect(actions.map((action) => action.originId).sort()).toEqual(removed.map((item) => item.id).sort());
    for (const action of actions) {
      const item = removed.find((candidate) => candidate.id === action.originId);
      if (!item) throw new Error('ação sem identidade');
      const high =
        item.kind === 'aws_root' ||
        item.reasons.some((reason) => reason === 'admin_granted' || reason === 'iam_full_granted');
      expect(action).toMatchObject({
        title: `Remover acesso: ${item.label}`.slice(0, 120),
        priority: high ? 'high' : 'medium',
        status: 'todo',
        createdById: adminA.userId,
        assigneeId: null,
      });
      expect(action.targetMonth).toBe(action.dueDate.toISOString().slice(0, 7));
      // Prazo de 30 dias (contados no dia de Brasília: 29 a 31 dias do instante da conclusão, em UTC).
      const days = (action.dueDate.getTime() - Date.now()) / DAY;
      expect(days).toBeGreaterThan(28);
      expect(days).toBeLessThan(31);
      expect(action.events).toMatchObject([
        { kind: 'created', actorId: adminA.userId, actorName: 'Bruna Admin', tenantId: tenantA },
      ]);
    }
    expect(
      doneEntries
        .filter((entry) => entry.action === 'remediation_action.create')
        .map((entry) => [entry.resourceId, entry.tenantId]),
    ).toEqual(expect.arrayContaining(actions.map((action) => [action.id, tenantA])));
    expect(doneEntries.filter((entry) => entry.action === 'remediation_action.create')).toHaveLength(
      actions.length,
    );
    // No plano de correções do cliente, pela API.
    const plan = await call(adminA).get('/v1/remediation-actions?originKind=access_review').expect(200);
    expect((plan.body as { items: unknown[] }).items).toHaveLength(removed.length);
    // Concluída não muda mais, e não cria as ações de novo.
    await call(adminA).post(`/v1/access-reviews/${review.id}/complete`).expect(409);
    expect(
      await prisma.remediationAction.count({ where: { tenantId: tenantA, originKind: 'access_review' } }),
    ).toBe(removed.length);
    await call(adminA)
      .patch(`/v1/access-reviews/${review.id}/items/${first.id}`, { decision: 'remove' })
      .expect(409);

    // A situação: em dia, vence em 90 dias, com as contagens da última concluída. A Verax lê.
    const status = accessReviewStatusSchema.parse(
      (await call(verax).get('/v1/access-reviews/status').expect(200)).body,
    );
    expect(status).toMatchObject({
      state: 'ok',
      identities: review.items.length,
      toRemove: review.items.length - 1,
      inProgress: null,
      lastCompletedBy: { name: 'Bruna Admin' },
    });
    const completedAt = Date.parse(status.lastCompletedAt ?? '');
    expect(Date.parse(status.dueAt ?? '')).toBe(completedAt + 90 * DAY);
    const list = accessReviewListSchema.parse((await call(verax).get('/v1/access-reviews').expect(200)).body);
    expect(list.items[0]).toMatchObject({ id: review.id, status: 'completed' });
    accessReviewSchema.parse((await call(verax).get(`/v1/access-reviews/${review.id}`).expect(200)).body);
  });

  it('vencida 90 dias depois da última concluída, também pela função do relatório executivo', async () => {
    const tenant = await createTenant(app, 'Cliente Demo Vencido');
    await seedReview(tenant, 'completed', new Date(Date.now() - 91 * DAY));
    await seedReview(tenant, 'in_progress');
    const status = await app.get(AccessReviewsService).statusForTenant(tenant);
    expect(status).toMatchObject({ state: 'overdue', identities: 1, toRemove: 1 });
    expect(status.inProgress).toMatchObject({ status: 'in_progress', total: 1, decided: 0 });
  });

  it('o banco recusa a segunda revisão em andamento e "manter" sem justificativa', async () => {
    const tenant = await createTenant(app, 'Cliente Demo Banco');
    const review = await seedReview(tenant, 'in_progress');
    await expect(seedReview(tenant, 'in_progress')).rejects.toThrow();
    const item = review.items[0];
    if (!item) throw new Error('sem item');
    await expect(
      prisma.accessReviewItem.update({
        where: { id: item.id },
        data: { decision: 'keep', justification: ' ', decidedAt: new Date(), decidedByName: 'X' },
      }),
    ).rejects.toThrow();
    // Sem justificativa nenhuma (nulo) também: o CHECK não deixa o nulo passar.
    await expect(
      prisma.accessReviewItem.update({
        where: { id: item.id },
        data: { decision: 'keep', justification: null, decidedAt: new Date(), decidedByName: 'X' },
      }),
    ).rejects.toThrow();
  });

  it('A não decide nem conclui revisão de B (404), e nada muda', async () => {
    const review = await seedReview(tenantB, 'in_progress');
    const item = review.items[0];
    if (!item) throw new Error('sem item');
    await call(adminA)
      .patch(`/v1/access-reviews/${review.id}/items/${item.id}`, { decision: 'remove' })
      .expect(404);
    await call(adminA).post(`/v1/access-reviews/${review.id}/complete`).expect(404);
    expect(await prisma.accessReviewItem.findUniqueOrThrow({ where: { id: item.id } })).toMatchObject({
      decision: null,
    });
    expect(await prisma.accessReview.findUniqueOrThrow({ where: { id: review.id } })).toMatchObject({
      status: 'in_progress',
    });
    expect(await prisma.remediationAction.count({ where: { originId: item.id } })).toBe(0);
  });
});
