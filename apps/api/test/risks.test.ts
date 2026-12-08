import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  MATURITY_QUESTIONS,
  maturityHistorySchema,
  remediationActionSchema,
  riskAcceptanceSchema,
  riskCommentListSchema,
  riskCommentSchema,
  riskListSchema,
  riskMapSummarySchema,
  riskReviewListSchema,
  riskReviewSchema,
  riskSchema,
  riskSuggestionListSchema,
  type Role,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createTenant } from './support/auth-helpers.js';
import { createApp } from './support/create-app.js';
import { describeTenantIsolation } from './support/tenant-isolation.js';
import { type Operator, operatorFor, patch, post } from './support/triage.js';

const DAY = 24 * 60 * 60 * 1000;

/**
 * Mapa de riscos, revisão trimestral e diagnóstico de maturidade (vCISO). A equipe da Verax registra e edita; o cliente
 * vê e comenta; nada passa de um cliente para outro; toda escrita vai para a trilha do cliente.
 */
describe('mapa de riscos e maturidade', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let veraxA: Operator;
  let veraxB: Operator;
  const clients = new Map<Role, Operator>();

  const get = (who: Operator, path: string) =>
    request(app.getHttpServer()).get(path).set('Cookie', who.cookie);
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });
  const riskBody = {
    title: 'Conta root sem MFA',
    description: 'A conta root da produção entra só com a senha.',
    category: 'access',
    probability: 4,
    impact: 5,
    owner: 'Gerente de TI',
    treatment: 'mitigate',
  };
  const answers = (level: number) =>
    MATURITY_QUESTIONS.map((question) => ({ questionId: question.id, level }));

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A');
    tenantB = await createTenant(app, 'Cliente B');
    veraxA = await operatorFor(app, tenantA, 'admin_verax');
    veraxB = await operatorFor(app, tenantB, 'admin_verax');
    for (const role of ['admin_cliente', 'analista_cliente', 'leitura'] as const) {
      clients.set(role, await operatorFor(app, tenantA, role));
    }
  });

  afterAll(async () => {
    await app.close();
  });

  describeTenantIsolation({
    resource: 'riscos',
    basePath: '/v1/risks',
    context: () => ({ app, sessionA: veraxA, sessionB: veraxB }),
    createInTenantB: async () => {
      const risk = await prisma.risk.create({
        data: {
          tenantId: tenantB,
          title: 'Risco do outro cliente',
          category: 'data',
          probability: 2,
          impact: 3,
          owner: 'TI',
          treatment: 'accept',
          createdById: veraxB.userId,
        },
      });
      return risk.id;
    },
    readDirect: (id) => prisma.risk.findUniqueOrThrow({ where: { id } }),
    patchBody: { status: 'closed' },
  });

  it('a Verax registra o risco, com o nível pela matriz e o autor da sessão; auditado na trilha do cliente', async () => {
    const created = await post(app, veraxA, '/v1/risks', riskBody).expect(201);
    const risk = riskSchema.parse(created.body);
    expect(risk).toMatchObject({
      score: 20,
      level: 'critical',
      status: 'open',
      source: { kind: 'manual', ref: null },
    });
    expect(await entryOf(created)).toMatchObject({
      action: 'risk.create',
      resourceType: 'risk',
      tenantId: tenantA,
    });
    const row = await prisma.risk.findUniqueOrThrow({ where: { id: risk.id } });
    expect(row).toMatchObject({ tenantId: tenantA, createdById: veraxA.userId });

    const changed = await patch(app, veraxA, `/v1/risks/${risk.id}`, {
      probability: 2,
      status: 'in_treatment',
    }).expect(200);
    expect(riskSchema.parse(changed.body)).toMatchObject({
      score: 10,
      level: 'high',
      status: 'in_treatment',
    });
    const entry = await entryOf(changed);
    expect(entry).toMatchObject({ action: 'risk.update', tenantId: tenantA });
    expect(entry.before).toMatchObject({ probability: 4 });
    expect(entry.after).toMatchObject({ probability: 2 });
  });

  it.each([
    ['probabilidade fora da escala', { probability: 6 }],
    ['tratamento desconhecido', { treatment: 'ignorar' }],
    ['cliente no corpo', { tenantId: '018f2c1e-0000-7000-8000-000000000001' }],
    ['autor no corpo', { createdById: 'x' }],
  ])('recusa %s (400)', async (_label, overrides) => {
    await post(app, veraxA, '/v1/risks', { ...riskBody, ...overrides }).expect(400);
  });

  it('o cliente lê e comenta, mas não registra nem edita; quem só lê não comenta', async () => {
    const risk = riskSchema.parse((await post(app, veraxA, '/v1/risks', riskBody).expect(201)).body);
    for (const [role, who] of clients) {
      const list = riskListSchema.parse((await get(who, '/v1/risks').expect(200)).body);
      expect(
        list.items.map((item) => item.id),
        role,
      ).toContain(risk.id);
      await post(app, who, '/v1/risks', riskBody).expect(403);
      await patch(app, who, `/v1/risks/${risk.id}`, { status: 'closed' }).expect(403);
      await post(app, who, '/v1/risk-reviews', {}).expect(403);
      await post(app, who, '/v1/maturity-assessments', { answers: answers(2) }).expect(403);
      await get(who, '/v1/risks/suggestions').expect(403);
    }
    const analyst = clients.get('analista_cliente') as Operator;
    const comment = await post(app, analyst, `/v1/risks/${risk.id}/comments`, {
      body: 'O MFA da root entra na semana que vem.',
    }).expect(201);
    expect(riskCommentSchema.parse(comment.body)).toMatchObject({ authorSide: 'client' });
    expect(await entryOf(comment)).toMatchObject({ action: 'risk.comment', tenantId: tenantA });
    await post(app, veraxA, `/v1/risks/${risk.id}/comments`, { body: 'Combinado.' }).expect(201);
    await post(app, clients.get('leitura') as Operator, `/v1/risks/${risk.id}/comments`, {
      body: 'x',
    }).expect(403);
    const comments = riskCommentListSchema.parse(
      (await get(clients.get('leitura') as Operator, `/v1/risks/${risk.id}/comments`).expect(200)).body,
    );
    expect(comments.items.map((item) => item.authorSide)).toEqual(['client', 'verax']);
    expect(riskSchema.parse((await get(veraxA, `/v1/risks/${risk.id}`).expect(200)).body).commentCount).toBe(
      2,
    );
    // O comentário num risco de outro cliente não passa.
    await post(app, veraxB, `/v1/risks/${risk.id}/comments`, { body: 'x' }).expect(404);
  });

  it('sugere os achados críticos e altos da postura que ainda não viraram risco; confirmado, sai da lista', async () => {
    const tenant = await createTenant(app, 'Cliente com postura');
    const verax = await operatorFor(app, tenant, 'admin_verax');
    // A conta é única por provedor no banco inteiro: um número só deste teste.
    const account = String(100_000_000_000 + Math.floor(Math.random() * 899_999_999_999));
    await prisma.cloudAccount.create({
      data: { tenantId: tenant, accountId: account, regions: ['sa-east-1'] },
    });
    const scan = await prisma.postureScan.create({
      data: {
        tenantId: tenant,
        accountId: account,
        scannedAt: new Date(),
        score: 60,
        weightPassed: 6,
        weightTotal: 10,
        passed: 6,
        failed: 4,
        failedCritical: 1,
        failedHigh: 2,
        failedMedium: 1,
        failedLow: 0,
        failedInformational: 0,
      },
    });
    const failure = (checkId: string, severity: 'critical' | 'high' | 'medium', uid: string) => ({
      tenantId: tenant,
      scanId: scan.id,
      findingUid: uid,
      checkId,
      title: `Checagem ${checkId}`,
      severity,
      region: 'sa-east-1',
      references: [],
    });
    await prisma.postureFailure.createMany({
      data: [
        failure('iam_root_mfa_enabled', 'critical', 'a'),
        failure('s3_bucket_public_access', 'high', 'b'),
        failure('s3_bucket_public_access', 'high', 'c'),
        failure('ec2_instance_imdsv2', 'medium', 'd'),
      ],
    });
    const before = riskSuggestionListSchema.parse(
      (await get(verax, '/v1/risks/suggestions').expect(200)).body,
    );
    expect(before.items.map((item) => [item.checkId, item.failures])).toEqual([
      ['iam_root_mfa_enabled', 1],
      ['s3_bucket_public_access', 2],
    ]);
    const confirmed = await post(app, verax, '/v1/risks', {
      ...before.items[0]?.suggested,
      owner: 'TI',
      postureCheckId: 'iam_root_mfa_enabled',
    }).expect(201);
    expect(riskSchema.parse(confirmed.body).source).toEqual({ kind: 'posture', ref: 'iam_root_mfa_enabled' });
    await post(app, verax, '/v1/risks', { ...riskBody, postureCheckId: 'iam_root_mfa_enabled' }).expect(409);
    const after = riskSuggestionListSchema.parse(
      (await get(verax, '/v1/risks/suggestions').expect(200)).body,
    );
    expect(after.items.map((item) => item.checkId)).toEqual(['s3_bucket_public_access']);
  });

  it('a revisão trimestral registra quem revisou e o que mudou; vence depois de 90 dias', async () => {
    const tenant = await createTenant(app, 'Cliente da revisão');
    const verax = await operatorFor(app, tenant, 'admin_verax');
    const reader = await operatorFor(app, tenant, 'leitura');
    const empty = riskReviewListSchema.parse((await get(reader, '/v1/risk-reviews').expect(200)).body);
    expect(empty).toEqual({ items: [], status: { lastReviewedAt: null, dueAt: null, overdue: false } });

    const risk = riskSchema.parse((await post(app, verax, '/v1/risks', riskBody).expect(201)).body);
    const first = await post(app, verax, '/v1/risk-reviews', { note: 'Primeira revisão.' }).expect(201);
    expect(riskReviewSchema.parse(first.body)).toMatchObject({
      note: 'Primeira revisão.',
      riskCount: 1,
      changes: [{ riskId: risk.id, change: 'added' }],
    });
    expect(await entryOf(first)).toMatchObject({ action: 'risk_review.create', tenantId: tenant });

    await patch(app, verax, `/v1/risks/${risk.id}`, { impact: 3 }).expect(200);
    const second = riskReviewSchema.parse((await post(app, verax, '/v1/risk-reviews', {}).expect(201)).body);
    expect(second.changes).toEqual([
      {
        riskId: risk.id,
        title: riskBody.title,
        change: 'updated',
        fields: [{ field: 'impact', before: 5, after: 3 }],
      },
    ]);
    expect(second.note).toBeNull();

    const listed = riskReviewListSchema.parse((await get(reader, '/v1/risk-reviews').expect(200)).body);
    expect(listed.items.map((item) => item.id)).toEqual([second.id, riskReviewSchema.parse(first.body).id]);
    expect(listed.status.overdue).toBe(false);

    // A última revisão de 91 dias atrás: vencida.
    await prisma.riskReview.updateMany({
      where: { tenantId: tenant },
      data: { reviewedAt: new Date(Date.now() - 91 * DAY) },
    });
    const late = riskReviewListSchema.parse((await get(reader, '/v1/risk-reviews').expect(200)).body);
    expect(late.status.overdue).toBe(true);
  });

  it('o diagnóstico inicial e a reavaliação, com a nota por função e o resumo para o relatório executivo', async () => {
    const tenant = await createTenant(app, 'Cliente da maturidade');
    const verax = await operatorFor(app, tenant, 'admin_verax');
    const reader = await operatorFor(app, tenant, 'leitura');
    const none = riskMapSummarySchema.parse((await get(reader, '/v1/risk-map/summary').expect(200)).body);
    expect(none.maturity).toBeNull();

    const initial = await post(app, verax, '/v1/maturity-assessments', {
      answers: answers(1),
      summary: 'Sem processo formal.',
    }).expect(201);
    expect(await entryOf(initial)).toMatchObject({ action: 'maturity_assessment.create', tenantId: tenant });
    await post(app, verax, '/v1/maturity-assessments', { answers: answers(3).slice(1) }).expect(400);
    await post(app, verax, '/v1/maturity-assessments', { answers: answers(3) }).expect(201);

    const history = maturityHistorySchema.parse(
      (await get(reader, '/v1/maturity-assessments').expect(200)).body,
    );
    expect(history.items.map((item) => [item.kind, item.overall])).toEqual([
      ['reassessment', 3],
      ['initial', 1],
    ]);
    expect(history.items[1]?.summary).toBe('Sem processo formal.');

    await post(app, verax, '/v1/risks', riskBody).expect(201);
    await post(app, verax, '/v1/risks', { ...riskBody, probability: 1, impact: 2, status: 'closed' }).expect(
      201,
    );
    const summary = riskMapSummarySchema.parse((await get(reader, '/v1/risk-map/summary').expect(200)).body);
    expect(summary.maturity?.overall).toBe(3);
    expect(summary.maturity?.scores).toHaveLength(6);
    expect(summary.risks).toEqual({
      open: 1,
      byLevel: { low: 0, medium: 0, high: 0, critical: 1 },
      cells: [{ probability: 4, impact: 5, count: 1 }],
    });
    expect(summary.review.lastReviewedAt).toBeNull();
    expect(summary.review.overdue).toBe(false);

    // Outro cliente não vê o diagnóstico.
    const other = maturityHistorySchema.parse(
      (await get(veraxB, '/v1/maturity-assessments').expect(200)).body,
    );
    expect(other.items.every((item) => !history.items.some((mine) => mine.id === item.id))).toBe(true);
  });
  it('mitigar vira correção e aceitar vira aceite, com o título do risco do cliente; risco de outro cliente, 404', async () => {
    const created = await post(app, veraxA, '/v1/risks', riskBody).expect(201);
    const risk = riskSchema.parse(created.body);
    const other = await post(app, veraxB, '/v1/risks', {
      ...riskBody,
      title: 'Risco do outro cliente',
    }).expect(201);
    const otherId = riskSchema.parse(other.body).id;
    const due = new Date(Date.now() + 30 * DAY).toISOString().slice(0, 10);
    const action = (id: string) => ({
      title: 'Ligar o MFA da conta root',
      priority: 'critical',
      origin: { kind: 'risk', id, label: 'nome que veio do corpo' },
      dueDate: due,
    });

    // "Criar correção" com o risco como origem: o nome é o título que a API conhece, não o do corpo.
    const remediation = await post(app, veraxA, '/v1/remediation-actions', action(risk.id)).expect(201);
    expect(remediationActionSchema.parse(remediation.body).origin).toEqual({
      kind: 'risk',
      id: risk.id,
      label: 'Conta root sem MFA',
    });
    await post(app, veraxA, '/v1/remediation-actions', action(otherId)).expect(404);
    await post(app, veraxA, '/v1/remediation-actions', action('nao-e-uuid')).expect(404);
    const listed = await get(veraxA, `/v1/remediation-actions?originKind=risk&originId=${risk.id}`).expect(
      200,
    );
    expect((listed.body as { items: unknown[] }).items).toHaveLength(1);

    // "Aceitar risco" com `kind` = `risk`: o administrador do cliente decide.
    const admin = clients.get('admin_cliente');
    if (!admin) throw new Error('sem o administrador do cliente');
    const accept = (id: string) => ({
      subject: { kind: 'risk', id, label: 'nome que veio do corpo' },
      justification: 'O sistema sai de uso no próximo semestre.',
      validityMonths: 6,
    });
    await post(app, admin, '/v1/risk-acceptances', accept(otherId)).expect(404);
    const accepted = await post(app, admin, '/v1/risk-acceptances', accept(risk.id)).expect(201);
    expect(riskAcceptanceSchema.parse(accepted.body).subject).toEqual({
      kind: 'risk',
      id: risk.id,
      label: 'Conta root sem MFA',
    });
  });
});
