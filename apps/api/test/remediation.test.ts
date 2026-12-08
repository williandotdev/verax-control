import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  paginatedSchema,
  postureAcceptancesSchema,
  remediationActionDetailSchema,
  remediationActionSchema,
  remediationPlanSchema,
  remediationSummarySchema,
  riskAcceptanceSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { describeTenantIsolation, type TestSession } from './support/tenant-isolation.js';

type Session = TestSession & { userId: string };
type Role = 'admin_verax' | 'admin_cliente' | 'analista_cliente' | 'leitura';
const DAY = 24 * 60 * 60 * 1000;

const dateIn = (days: number) => new Date(Date.now() + days * DAY).toISOString().slice(0, 10);

describe('plano de correções e aceite de risco', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let verax: Session;
  let adminA: Session;
  let analystA: Session;
  let otherAnalystA: Session;
  let readerA: Session;
  let adminB: Session;

  async function sessionFor(tenantId: string | null, role: Role): Promise<Session> {
    const user = await createSignedInUser(app, { role, tenantId, name: `Pessoa ${role}` });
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
      post: (path: string, body: object) => write('post', path).send(body),
      patch: (path: string, body: object) => write('patch', path).send(body),
    };
  };
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });

  async function createAction(body: Record<string, unknown> = {}) {
    const response = await call(verax)
      .post('/v1/remediation-actions', {
        title: 'Ativar o MFA da conta root',
        priority: 'critical',
        origin: { kind: 'manual' },
        dueDate: dateIn(20),
        ...body,
      })
      .expect(201);
    return remediationActionSchema.parse(response.body);
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A');
    tenantB = await createTenant(app, 'Cliente B');
    verax = await sessionFor(null, 'admin_verax');
    adminA = await sessionFor(tenantA, 'admin_cliente');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    otherAnalystA = await sessionFor(tenantA, 'analista_cliente');
    readerA = await sessionFor(tenantA, 'leitura');
    adminB = await sessionFor(tenantB, 'admin_cliente');
    await call(verax).post('/v1/session/tenant', { tenantId: tenantA }).expect(200);
  });

  afterAll(async () => {
    await app.close();
  });

  describeTenantIsolation({
    resource: 'ações de correção',
    basePath: '/v1/remediation-actions',
    context: () => ({ app, sessionA: adminA, sessionB: adminB }),
    createInTenantB: async () => {
      const action = await prisma.remediationAction.create({
        data: {
          tenantId: tenantB,
          title: 'Do cliente B',
          priority: 'high',
          originKind: 'manual',
          dueDate: new Date(`${dateIn(10)}T00:00:00Z`),
          targetMonth: dateIn(10).slice(0, 7),
        },
      });
      return action.id;
    },
    readDirect: (id) => prisma.remediationAction.findUniqueOrThrow({ where: { id } }),
  });

  it('a Verax cria a partir de uma origem; o histórico e a trilha registram', async () => {
    const response = await call(verax)
      .post('/v1/remediation-actions', {
        title: 'Revisar acessos da diretoria',
        description: 'Tirar o acesso de quem saiu.',
        priority: 'high',
        origin: { kind: 'access_review', id: 'revisao-123', label: 'Acesso privilegiado sem revisão' },
        dueDate: '2027-02-15',
      })
      .expect(201);
    const action = remediationActionSchema.parse(response.body);
    expect(action).toMatchObject({
      status: 'todo',
      targetMonth: '2027-02',
      origin: { kind: 'access_review', id: 'revisao-123', label: 'Acesso privilegiado sem revisão' },
      createdBy: { id: verax.userId },
      assignee: null,
    });
    const entry = await entryOf(response);
    expect(entry).toMatchObject({
      action: 'remediation_action.create',
      resourceType: 'remediation_action',
      resourceId: action.id,
      tenantId: tenantA,
      outcome: 'success',
    });
    const detail = remediationActionDetailSchema.parse(
      (await call(adminA).get(`/v1/remediation-actions/${action.id}`).expect(200)).body,
    );
    expect(detail.history.map((event) => event.kind)).toEqual(['created']);
  });

  it('o cliente não cria nem planeja (403, gravado como recusa)', async () => {
    const action = await createAction();
    for (const session of [adminA, analystA, readerA]) {
      const response = await call(session)
        .post('/v1/remediation-actions', {
          title: 'Tentativa',
          priority: 'low',
          origin: { kind: 'manual' },
          dueDate: dateIn(5),
        })
        .expect(403);
      expect((await entryOf(response)).outcome).toBe('denied');
      await call(session).patch(`/v1/remediation-actions/${action.id}`, { priority: 'low' }).expect(403);
    }
  });

  it('origem de achado da postura e de incidente que não existem no cliente: 404', async () => {
    await call(verax)
      .post('/v1/remediation-actions', {
        title: 'Corrigir',
        priority: 'high',
        origin: { kind: 'posture_finding', id: '111111111111|iam_root_mfa|global|' },
        dueDate: dateIn(5),
      })
      .expect(404);
    await call(verax)
      .post('/v1/remediation-actions', {
        title: 'Corrigir',
        priority: 'high',
        origin: { kind: 'incident', id: '018f2c1e-0000-7000-8000-000000000000' },
        dueDate: dateIn(5),
      })
      .expect(404);
  });

  it('o administrador define o responsável; o analista e a Verax não', async () => {
    const action = await createAction();
    await call(verax)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: analystA.userId })
      .expect(403);
    await call(analystA)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: analystA.userId })
      .expect(403);
    // Gente de outro cliente não pode ser responsável.
    await call(adminA)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: adminB.userId })
      .expect(422);
    const response = await call(adminA)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: analystA.userId })
      .expect(200);
    expect(remediationActionSchema.parse(response.body).assignee).toMatchObject({ id: analystA.userId });
    expect((await entryOf(response)).action).toBe('remediation_action.assign');
  });

  it('o analista atualiza o status das dele (sem cancelar); de outra pessoa, não', async () => {
    const action = await createAction();
    await call(adminA)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: analystA.userId })
      .expect(200);
    await call(otherAnalystA)
      .post(`/v1/remediation-actions/${action.id}/status`, { status: 'in_progress' })
      .expect(403);
    await call(analystA)
      .post(`/v1/remediation-actions/${action.id}/status`, { status: 'cancelled' })
      .expect(403);
    await call(readerA).post(`/v1/remediation-actions/${action.id}/status`, { status: 'done' }).expect(403);
    const done = await call(analystA)
      .post(`/v1/remediation-actions/${action.id}/status`, { status: 'done', note: 'Feito no console' })
      .expect(200);
    const updated = remediationActionSchema.parse(done.body);
    expect(updated.status).toBe('done');
    expect(updated.completedAt).not.toBeNull();
    const detail = remediationActionDetailSchema.parse(
      (await call(readerA).get(`/v1/remediation-actions/${action.id}`).expect(200)).body,
    );
    expect(detail.history[0]).toMatchObject({
      kind: 'status',
      actor: { id: analystA.userId },
      changes: [{ field: 'status', from: 'todo', to: 'done' }],
      note: 'Feito no console',
    });
  });

  it('a Verax cancela e reabre a cancelada, mas não marca como feita', async () => {
    const action = await createAction();
    await call(verax).post(`/v1/remediation-actions/${action.id}/status`, { status: 'done' }).expect(403);
    await call(verax)
      .post(`/v1/remediation-actions/${action.id}/status`, { status: 'cancelled' })
      .expect(200);
    await call(verax).post(`/v1/remediation-actions/${action.id}/status`, { status: 'todo' }).expect(200);
  });

  it('a atrasada vem marcada e entra no filtro; o plano agrupa por mês', async () => {
    const late = await createAction({ title: 'Atrasada', dueDate: dateIn(-3) });
    expect(late.overdue).toBe(true);
    const list = paginatedSchema(remediationActionSchema).parse(
      (await call(readerA).get('/v1/remediation-actions?overdue=true&pageSize=100').expect(200)).body,
    );
    expect(list.items.map((item) => item.id)).toContain(late.id);
    expect(list.items.every((item) => item.overdue)).toBe(true);
    const plan = remediationPlanSchema.parse(
      (await call(readerA).get('/v1/remediation-plan').expect(200)).body,
    );
    expect(plan.months).toHaveLength(12);
    const all = [...plan.carriedOver, ...plan.months.flatMap((month) => month.actions)];
    expect(all.map((item) => item.id)).toContain(late.id);
  });

  it('só o administrador do cliente aceita um risco; um por assunto; revogar devolve o risco', async () => {
    const subject = {
      kind: 'posture_finding',
      id: '111111111111|s3_public|us-east-1|arn:aws:s3:::site',
      label: 'Bucket público',
    };
    for (const session of [verax, analystA, readerA]) {
      await call(session)
        .post('/v1/risk-acceptances', { subject, justification: 'Site público' })
        .expect(403);
    }
    const created = await call(adminA)
      .post('/v1/risk-acceptances', { subject, justification: 'Site público, sem dado pessoal' })
      .expect(201);
    const acceptance = riskAcceptanceSchema.parse(created.body);
    expect(acceptance).toMatchObject({ state: 'active', acceptedBy: { id: adminA.userId } });
    const months =
      (new Date(acceptance.expiresAt).getTime() - new Date(acceptance.acceptedAt).getTime()) / (30 * DAY);
    expect(months).toBeGreaterThan(5.8);
    expect(months).toBeLessThan(6.2);
    expect((await entryOf(created)).action).toBe('risk_acceptance.create');
    await call(adminA).post('/v1/risk-acceptances', { subject, justification: 'De novo' }).expect(409);
    // A Verax vê.
    const seen = paginatedSchema(riskAcceptanceSchema).parse(
      (await call(verax).get('/v1/risk-acceptances?state=active').expect(200)).body,
    );
    expect(seen.items.map((item) => item.id)).toContain(acceptance.id);
    // O outro cliente não.
    const other = paginatedSchema(riskAcceptanceSchema).parse(
      (await call(adminB).get('/v1/risk-acceptances').expect(200)).body,
    );
    expect(other.items.map((item) => item.id)).not.toContain(acceptance.id);
    await call(adminB).post(`/v1/risk-acceptances/${acceptance.id}/revoke`, {}).expect(404);
    const revoked = await call(adminA).post(`/v1/risk-acceptances/${acceptance.id}/revoke`, {}).expect(200);
    expect(riskAcceptanceSchema.parse(revoked.body).state).toBe('revoked');
    await call(adminA).post(`/v1/risk-acceptances/${acceptance.id}/revoke`, {}).expect(409);
  });

  it('o administrador de B não muda a ação de A (404)', async () => {
    const action = await createAction();
    await call(adminB).post(`/v1/remediation-actions/${action.id}/status`, { status: 'done' }).expect(404);
    await call(adminB)
      .post(`/v1/remediation-actions/${action.id}/assignee`, { assigneeId: null })
      .expect(404);
    const row = await prisma.remediationAction.findUniqueOrThrow({ where: { id: action.id } });
    expect(row.status).toBe('todo');
  });

  it('no achado da postura: a correção liga a origem, e o aceite conta só na última varredura do cliente', async () => {
    const accountId = String(Date.now()).slice(-12).padStart(12, '7');
    await prisma.cloudAccount.create({
      data: {
        tenantId: tenantA,
        provider: 'aws',
        accountId,
        regions: ['sa-east-1'],
        connection: 'connected',
        ingestFrom: new Date('2026-11-01T00:00:00.000Z'),
      },
    });
    const scan = (scannedAt: Date) =>
      prisma.postureScan.create({
        data: {
          tenantId: tenantA,
          accountId,
          scannedAt,
          score: 50,
          weightPassed: 5,
          weightTotal: 10,
          passed: 1,
          failed: 2,
          failedCritical: 1,
          failedHigh: 1,
          failedMedium: 0,
          failedLow: 0,
          failedInformational: 0,
          unknown: 0,
          checks: [],
          errors: [],
        },
      });
    const failure = (scanId: string, checkId: string, resource: string | null) =>
      prisma.postureFailure.create({
        data: {
          tenantId: tenantA,
          scanId,
          findingUid: `${checkId}|${resource ?? ''}`,
          checkId,
          title: checkId === 'iam_root_mfa' ? 'Usuário root sem MFA' : 'Bucket público',
          severity: checkId === 'iam_root_mfa' ? 'critical' : 'high',
          region: checkId === 'iam_root_mfa' ? 'global' : 'us-east-1',
          resource,
          references: [],
        },
      });
    const old = await scan(new Date(Date.now() - 2 * DAY));
    await failure(old.id, 's3_public', 'arn:aws:s3:::antigo');
    const latest = await scan(new Date());
    await failure(latest.id, 'iam_root_mfa', null);
    await failure(latest.id, 's3_public', 'arn:aws:s3:::site');
    const rootKey = `${accountId}|iam_root_mfa|global|`;
    const siteKey = `${accountId}|s3_public|us-east-1|arn:aws:s3:::site`;

    // A correção a partir do achado guarda a chave e o nome dele.
    const action = await createAction({ origin: { kind: 'posture_finding', id: rootKey } });
    expect(action.origin).toEqual({ kind: 'posture_finding', id: rootKey, label: 'Usuário root sem MFA' });

    for (const id of [siteKey, `${accountId}|s3_public|us-east-1|arn:aws:s3:::antigo`]) {
      await call(adminA)
        .post('/v1/risk-acceptances', {
          subject: { kind: 'posture_finding', id, label: 'Bucket público' },
          justification: 'Site público, sem dado pessoal',
          validityMonths: 3,
        })
        .expect(201);
    }
    const seen = postureAcceptancesSchema.parse(
      (await call(readerA).get('/v1/risk-acceptances/posture').expect(200)).body,
    );
    expect(seen.accounts).toContainEqual({ accountId, failed: 2, accepted: 1 });
    expect(seen.items.map((item) => item.key)).toEqual([siteKey]);
    // O outro cliente não vê a conta nem o aceite.
    const other = postureAcceptancesSchema.parse(
      (await call(adminB).get('/v1/risk-acceptances/posture').expect(200)).body,
    );
    expect(other.accounts.map((item) => item.accountId)).not.toContain(accountId);
    expect(other.items).toEqual([]);
  });

  it('o resumo do mês traz feitas, atrasadas, próximas e aceites em vigor', async () => {
    const summary = remediationSummarySchema.parse(
      (await call(readerA).get('/v1/remediation-summary').expect(200)).body,
    );
    expect(summary.done.count).toBeGreaterThanOrEqual(1);
    expect(summary.overdue.count).toBeGreaterThanOrEqual(1);
    expect(summary.upcoming.items.every((item) => !item.overdue)).toBe(true);
    expect(summary.open).toBeGreaterThanOrEqual(summary.overdue.count);
  });
});
