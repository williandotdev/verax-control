import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  incidentDetailSchema,
  incidentEventSchema,
  type IncidentHistory,
  incidentHistorySchema,
  RESOLUTION_NOTE_REQUIRED_CODE,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { FindingSeverity } from '../src/generated/prisma/client.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { cleanCases, insertIncident } from './support/cases.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';
import {
  caseWith,
  operate,
  type Operator,
  operatorFor,
  read,
  statusRequest,
  undo,
} from './support/triage.js';

const MINUTE = 60_000;

/**
 * Histórico e comentários do incidente, e a observação obrigatória ao concluir (08/12/2026): cada mudança entra no
 * histórico com quem fez e quando (à mão e pela triagem em massa), o comentário só no incidente aberto ou em análise, a
 * conclusão recusada sem a observação (400 `RESOLUTION_NOTE_REQUIRED`), o incidente de antes com o que dá para derivar
 * dele, o CHECK do banco e os testes negativos A/B.
 */
describe('histórico e comentários do incidente', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let analystA: TestSession & { id: string };
  let analystB: TestSession & { id: string };
  let readerA: TestSession & { id: string };

  async function sessionFor(tenantId: string, role: 'analista_cliente' | 'leitura') {
    const user = await createSignedInUser(app, { role, tenantId, name: `Pessoa ${randomInt(1000, 9999)}` });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { id: user.id, cookie, csrfToken: token };
  }

  const call = (session: TestSession) => {
    const server = request(app.getHttpServer());
    const write = (method: 'post' | 'patch' | 'delete', path: string) =>
      server[method](path)
        .set('Cookie', session.cookie)
        .set('Origin', TEST_WEB_ORIGIN)
        .set('X-CSRF-Token', session.csrfToken);
    return {
      get: (path: string) => server.get(path).set('Cookie', session.cookie),
      post: (path: string, body: object) => write('post', path).send(body),
      patch: (path: string, body: object) => write('patch', path).send(body),
      delete: (path: string) => write('delete', path),
    };
  };

  async function insertFinding(tenantId: string, severity: FindingSeverity = 'high') {
    return prisma.finding.create({
      data: {
        tenantId,
        accountId: '111111111111',
        source: 'wazuh',
        sourceEventId: randomUUID(),
        logSource: 'cloudtrail',
        occurredAt: new Date(Date.now() - 30 * MINUTE),
        severity,
        status: 'new',
        ruleId: '80255',
        ruleLevel: 8,
        title: 'Alerta de teste',
        sourceIp: `198.18.${randomInt(0, 255)}.${randomInt(1, 254)}`,
        mitreTactics: ['Credential Access'],
        mitreTechniques: ['T1110'],
      },
    });
  }

  /** Promove alertas novos a um incidente, como o analista do cliente. */
  async function promote(session: TestSession, tenantId: string, count = 1, assigneeId?: string) {
    const findings = await Promise.all(Array.from({ length: count }, () => insertFinding(tenantId)));
    const response = await call(session)
      .post('/v1/incidents', {
        findingIds: findings.map((finding) => finding.id),
        ...(assigneeId && { assigneeId }),
      })
      .expect(201);
    return incidentDetailSchema.parse(response.body);
  }

  async function historyOf(session: TestSession, id: string): Promise<IncidentHistory> {
    const response = await call(session).get(`/v1/incidents/${id}/history`).expect(200);
    return incidentHistorySchema.parse(response.body);
  }

  const nameOf = async (userId: string) =>
    (await prisma.user.findUniqueOrThrow({ where: { id: userId }, select: { name: true } })).name;

  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A (histórico do incidente)');
    tenantB = await createTenant(app, 'Cliente B (histórico do incidente)');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    analystB = await sessionFor(tenantB, 'analista_cliente');
    readerA = await sessionFor(tenantA, 'leitura');
  });

  afterAll(async () => {
    await app.close();
  });

  describe('concluir pede a observação', () => {
    it('sem a observação, ou só com espaços, recusa com o código próprio e nada muda', async () => {
      const incident = await promote(analystA, tenantA);
      for (const body of [{ status: 'resolved' }, { status: 'resolved', note: '   \n ' }]) {
        const refused = await call(analystA).patch(`/v1/incidents/${incident.id}`, body).expect(400);
        expect(refused.body).toMatchObject({ code: RESOLUTION_NOTE_REQUIRED_CODE });
      }
      expect(await prisma.incident.findUniqueOrThrow({ where: { id: incident.id } })).toMatchObject({
        status: 'open',
        resolvedAt: null,
      });
      expect((await historyOf(analystA, incident.id)).items.map((item) => item.kind)).toEqual(['created']);
    });

    it('a observação só acompanha a conclusão; longa demais é recusada', async () => {
      const incident = await promote(analystA, tenantA);
      await call(analystA)
        .patch(`/v1/incidents/${incident.id}`, { status: 'investigating', note: 'Olhando.' })
        .expect(400);
      await call(analystA).patch(`/v1/incidents/${incident.id}`, { note: 'Sem status.' }).expect(400);
      await call(analystA)
        .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: 'x'.repeat(2001) })
        .expect(400);
      expect((await prisma.incident.findUniqueOrThrow({ where: { id: incident.id } })).status).toBe('open');
    });

    it('com a observação, conclui, grava no histórico e na auditoria; o detalhe da conclusão traz quem e o texto', async () => {
      const incident = await promote(analystA, tenantA);
      const note = 'Chave de acesso apagada e MFA ligado.\nNenhum acesso indevido depois das 10h.';
      const response = await call(analystA)
        .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: `  ${note}  ` })
        .expect(200);
      expect(incidentDetailSchema.parse(response.body).status).toBe('resolved');
      expect(await entryOf(response)).toMatchObject({
        action: 'incident.update',
        tenantId: tenantA,
        after: { status: 'resolved', note },
      });
      const history = await historyOf(analystA, incident.id);
      const name = await nameOf(analystA.id);
      expect(history.resolution).toMatchObject({ by: { id: analystA.id, name }, note, bulk: false });
      expect(history.items.at(-1)).toMatchObject({
        kind: 'resolved',
        actor: { id: analystA.id, name },
        changes: [{ field: 'status', from: 'open', to: 'resolved' }],
        note,
        derived: false,
      });
      // Pedir de novo o que já está não grava nada nem pede a observação.
      await call(analystA).patch(`/v1/incidents/${incident.id}`, { status: 'resolved' }).expect(200);
      expect((await historyOf(analystA, incident.id)).items).toHaveLength(history.items.length);
    });
  });

  it('o histórico de quem trata: confirmação, status, responsável, alertas, comentário, conclusão e reabertura', async () => {
    const colleague = await sessionFor(tenantA, 'analista_cliente');
    const incident = await promote(analystA, tenantA, 2, colleague.id);
    const extra = await insertFinding(tenantA);
    await call(analystA).patch(`/v1/incidents/${incident.id}`, { status: 'investigating' }).expect(200);
    await call(analystA).patch(`/v1/incidents/${incident.id}`, { assigneeId: analystA.id }).expect(200);
    await call(analystA)
      .post(`/v1/incidents/${incident.id}/findings`, { findingIds: [extra.id] })
      .expect(200);
    await call(analystA).delete(`/v1/incidents/${incident.id}/findings/${extra.id}`).expect(200);
    await call(colleague)
      .post(`/v1/incidents/${incident.id}/comments`, { body: 'Instância isolada.' })
      .expect(201);
    await call(analystA)
      .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: 'Contido.' })
      .expect(200);
    await call(analystA).patch(`/v1/incidents/${incident.id}`, { status: 'investigating' }).expect(200);

    const history = await historyOf(readerA, incident.id);
    const [analystName, colleagueName] = [await nameOf(analystA.id), await nameOf(colleague.id)];
    expect(
      history.items.map(({ kind, actor, changes, note, findingCount, bulk, derived }) => ({
        kind,
        actor: actor?.name ?? null,
        changes,
        note,
        findingCount,
        bulk,
        derived,
      })),
    ).toEqual([
      {
        kind: 'created',
        actor: analystName,
        changes: [{ field: 'assignee', from: null, to: colleagueName }],
        note: null,
        findingCount: 2,
        bulk: false,
        derived: false,
      },
      {
        kind: 'status',
        actor: analystName,
        changes: [{ field: 'status', from: 'open', to: 'investigating' }],
        note: null,
        findingCount: null,
        bulk: false,
        derived: false,
      },
      {
        kind: 'assigned',
        actor: analystName,
        changes: [{ field: 'assignee', from: colleagueName, to: analystName }],
        note: null,
        findingCount: null,
        bulk: false,
        derived: false,
      },
      {
        kind: 'findings_added',
        actor: analystName,
        changes: [],
        note: null,
        findingCount: 1,
        bulk: false,
        derived: false,
      },
      {
        kind: 'findings_removed',
        actor: analystName,
        changes: [],
        note: null,
        findingCount: 1,
        bulk: false,
        derived: false,
      },
      {
        kind: 'comment',
        actor: colleagueName,
        changes: [],
        note: 'Instância isolada.',
        findingCount: null,
        bulk: false,
        derived: false,
      },
      {
        kind: 'resolved',
        actor: analystName,
        changes: [{ field: 'status', from: 'investigating', to: 'resolved' }],
        note: 'Contido.',
        findingCount: null,
        bulk: false,
        derived: false,
      },
      {
        kind: 'reopened',
        actor: analystName,
        changes: [{ field: 'status', from: 'resolved', to: 'investigating' }],
        note: null,
        findingCount: null,
        bulk: false,
        derived: false,
      },
    ]);
    // Reaberto, não tem conclusão vigente.
    expect(history.resolution).toBeNull();
    expect(history.truncated).toBe(false);
  });

  describe('comentários', () => {
    it('quem opera comenta o aberto e o em análise, auditado; o texto vazio é recusado', async () => {
      const incident = await promote(analystA, tenantA);
      const response = await call(analystA)
        .post(`/v1/incidents/${incident.id}/comments`, {
          body: '  Revogamos a sessão.\nAguardando o CloudTrail.  ',
        })
        .expect(201);
      const comment = incidentEventSchema.parse(response.body);
      expect(comment).toMatchObject({
        kind: 'comment',
        note: 'Revogamos a sessão.\nAguardando o CloudTrail.',
        actor: { id: analystA.id, name: await nameOf(analystA.id) },
      });
      expect(await entryOf(response)).toMatchObject({
        action: 'incident.comment',
        tenantId: tenantA,
        resourceId: incident.id,
        after: { commentId: comment.id },
      });
      await call(analystA).patch(`/v1/incidents/${incident.id}`, { status: 'investigating' }).expect(200);
      await call(analystA).post(`/v1/incidents/${incident.id}/comments`, { body: 'Em análise.' }).expect(201);
      await call(analystA).post(`/v1/incidents/${incident.id}/comments`, { body: '   ' }).expect(400);
      await call(analystA)
        .post(`/v1/incidents/${incident.id}/comments`, { body: 'x', tenantId: tenantB })
        .expect(400);
      const comments = (await historyOf(analystA, incident.id)).items.filter(
        (item) => item.kind === 'comment',
      );
      expect(comments.map((item) => item.note)).toEqual([
        'Revogamos a sessão.\nAguardando o CloudTrail.',
        'Em análise.',
      ]);
    });

    it('o incidente resolvido não recebe comentário (409); a leitura vê o histórico, mas não comenta', async () => {
      const incident = await promote(analystA, tenantA);
      await call(readerA).post(`/v1/incidents/${incident.id}/comments`, { body: 'Leitura.' }).expect(403);
      await call(analystA)
        .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: 'Contido.' })
        .expect(200);
      const refused = await call(analystA)
        .post(`/v1/incidents/${incident.id}/comments`, { body: 'Depois de resolvido.' })
        .expect(409);
      expect(refused.body).toMatchObject({ code: 'INCIDENT_RESOLVED' });
      expect((await historyOf(readerA, incident.id)).items.map((item) => item.kind)).toEqual([
        'created',
        'resolved',
      ]);
    });
  });

  it('o incidente de antes do histórico mostra o que dá para derivar dele, sem inventar', async () => {
    const creator = await sessionFor(tenantA, 'analista_cliente');
    const verax = await createSignedInUser(app, { role: 'admin_verax', name: 'Equipe Verax (teste)' });
    const createdAt = new Date(Date.now() - 3 * 60 * MINUTE);
    const resolvedAt = new Date(Date.now() - 60 * MINUTE);
    const guidanceAt = new Date(Date.now() - 2 * 60 * MINUTE);
    const id = await insertIncident(prisma, tenantA, {
      status: 'resolved',
      createdAt,
      resolvedAt,
      createdById: creator.id,
      severity: 'critical',
      criticalSince: createdAt,
      guidanceDueAt: new Date(createdAt.getTime() + 4 * 60 * MINUTE),
      guidanceAt,
      guidanceNote: 'Apaguem a chave.',
      guidanceById: verax.id,
    });
    const history = await historyOf(readerA, id);
    expect(history.items).toEqual([
      expect.objectContaining({
        kind: 'created',
        at: createdAt.toISOString(),
        actor: { id: creator.id, name: await nameOf(creator.id) },
        derived: true,
      }),
      expect.objectContaining({
        kind: 'guidance',
        at: guidanceAt.toISOString(),
        actor: { id: verax.id, name: 'Equipe Verax (teste)' },
        note: 'Apaguem a chave.',
        derived: false,
      }),
      expect.objectContaining({
        kind: 'resolved',
        at: resolvedAt.toISOString(),
        actor: null,
        note: null,
        derived: true,
      }),
    ]);
    expect(history.resolution).toEqual({ at: resolvedAt.toISOString(), by: null, note: null, bulk: false });
  });

  describe('triagem em massa', () => {
    // A triagem em massa só existe com os casos ligados: uma instância própria, como em `triage-incidents.test.ts`.
    let casesApp: NestExpressApplication;
    let tenantId: string;
    let who: Operator;

    beforeAll(async () => {
      casesApp = await createApp({ casesMode: 'on' });
      await casesApp.listen(0, '127.0.0.1');
      tenantId = await createTenant(casesApp, 'Cliente Demo (histórico: triagem em massa)');
      who = await operatorFor(casesApp, tenantId, 'analista_cliente');
    }, 60_000);

    afterAll(async () => {
      await cleanCases(prisma, [tenantId]);
      await casesApp.close();
    });

    const bulk = (
      action: 'promote' | 'attach',
      target: object,
      expectedCount: number,
      incidentId?: string,
    ) => ({
      ...statusRequest(target, expectedCount),
      action,
      status: undefined,
      closeReason: undefined,
      ...(incidentId && { incidentId }),
    });

    it('um evento por operação: os anexados, os tirados pelo desfazer e o encerramento sem observação', async () => {
      const base = await caseWith(prisma, tenantId, [{}]);
      const promoted = await operate(casesApp, who, bulk('promote', { caseIds: [base.caseId] }, 1));
      const incidentId = promoted.incidentId as string;
      const other = await caseWith(prisma, tenantId, [{}, {}, {}]);
      const attached = await operate(
        casesApp,
        who,
        bulk('attach', { caseIds: [other.caseId] }, 3, incidentId),
      );
      await undo(casesApp, who, attached.id);
      await undo(casesApp, who, promoted.id);

      const response = await read(casesApp, who, `/v1/incidents/${incidentId}/history`).expect(200);
      const history = incidentHistorySchema.parse(response.body);
      const name = await nameOf(who.userId);
      expect(
        history.items.map(({ kind, actor, findingCount, bulk: isBulk, note }) => [
          kind,
          actor?.name,
          findingCount,
          isBulk,
          note,
        ]),
      ).toEqual([
        ['created', name, 1, false, null],
        ['findings_added', name, 3, true, null],
        ['findings_removed', name, 3, true, null],
        ['resolved', name, null, true, null],
      ]);
      expect(history.resolution).toMatchObject({ bulk: true, note: null });
      expect(await prisma.incidentEvent.count({ where: { triageOpId: attached.id } })).toBe(1);
    });
  });

  it('o banco recusa comentário sem texto e conclusão sem observação fora da triagem em massa', async () => {
    const incident = await promote(analystA, tenantA);
    const base = { tenantId: tenantA, incidentId: incident.id, actorId: analystA.id };
    await expect(prisma.incidentEvent.create({ data: { ...base, kind: 'comment' } })).rejects.toThrow();
    await expect(
      prisma.incidentEvent.create({ data: { ...base, kind: 'comment', note: '  ' } }),
    ).rejects.toThrow();
    await expect(prisma.incidentEvent.create({ data: { ...base, kind: 'resolved' } })).rejects.toThrow();
    await expect(prisma.incidentEvent.create({ data: { ...base, kind: 'unknown' } })).rejects.toThrow();
    // A chave composta: o evento nunca aponta para incidente de outro cliente.
    await expect(
      prisma.incidentEvent.create({ data: { ...base, tenantId: tenantB, kind: 'comment', note: 'x' } }),
    ).rejects.toThrow();
  });

  describe('isolamento entre clientes', () => {
    it('B não lê o histórico nem comenta o incidente de A (404), e nada é gravado', async () => {
      const incident = await promote(analystA, tenantA);
      const before = await prisma.incidentEvent.count({ where: { incidentId: incident.id } });
      const read = await call(analystB).get(`/v1/incidents/${incident.id}/history`).expect(404);
      expect(JSON.stringify(read.body)).not.toContain(incident.id);
      await call(analystB).post(`/v1/incidents/${incident.id}/comments`, { body: 'De B.' }).expect(404);
      await call(analystB)
        .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: 'De B.' })
        .expect(404);
      expect(await prisma.incidentEvent.count({ where: { incidentId: incident.id } })).toBe(before);
      expect((await prisma.incident.findUniqueOrThrow({ where: { id: incident.id } })).status).toBe('open');
    });

    it('o histórico de B não traz nada de A', async () => {
      const incidentOfA = await promote(analystA, tenantA);
      await call(analystA).post(`/v1/incidents/${incidentOfA.id}/comments`, { body: 'Só de A.' }).expect(201);
      const incidentOfB = await promote(analystB, tenantB);
      const history = await historyOf(analystB, incidentOfB.id);
      expect(JSON.stringify(history)).not.toContain('Só de A.');
      expect(history.items.map((item) => item.kind)).toEqual(['created']);
    });
  });
});
