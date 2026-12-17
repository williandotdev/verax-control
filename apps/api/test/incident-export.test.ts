import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { incidentDetailSchema, type IncidentExport, incidentExportSchema } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';

const MINUTE = 60_000;

/**
 * A exportação do incidente (`GET /v1/incidents/:id/export`, 17/12/2026): o incidente, o histórico com os comentários e a
 * conclusão, as correções e cada alerta detalhado na ordem da linha do tempo, com o evento guardado e os comentários; sem
 * cache, sem gravar nada e só no escopo do cliente da sessão (testes negativos A/B).
 */
describe('exportação do incidente', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let analystA: TestSession & { id: string };
  let readerA: TestSession & { id: string };
  let analystB: TestSession & { id: string };

  async function sessionFor(tenantId: string, role: 'analista_cliente' | 'leitura') {
    const user = await createSignedInUser(app, { role, tenantId, name: `Pessoa ${randomInt(1000, 9999)}` });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { id: user.id, cookie, csrfToken: token };
  }

  const call = (session: TestSession) => {
    const server = request(app.getHttpServer());
    return {
      get: (path: string) => server.get(path).set('Cookie', session.cookie),
      post: (path: string, body: object) =>
        server
          .post(path)
          .set('Cookie', session.cookie)
          .set('Origin', TEST_WEB_ORIGIN)
          .set('X-CSRF-Token', session.csrfToken)
          .send(body),
      patch: (path: string, body: object) =>
        server
          .patch(path)
          .set('Cookie', session.cookie)
          .set('Origin', TEST_WEB_ORIGIN)
          .set('X-CSRF-Token', session.csrfToken)
          .send(body),
    };
  };

  async function insertFinding(tenantId: string, minutesAgo: number, alertEvent?: object) {
    return prisma.finding.create({
      data: {
        tenantId,
        accountId: '111111111111',
        source: 'wazuh',
        sourceEventId: randomUUID(),
        logSource: 'cloudtrail',
        occurredAt: new Date(Date.now() - minutesAgo * MINUTE),
        severity: 'high',
        status: 'new',
        ruleId: '80255',
        ruleLevel: 8,
        title: 'Alerta de teste da exportação',
        eventName: 'CreateAccessKey',
        sourceIp: `198.51.100.${randomInt(1, 254)}`,
        mitreTactics: ['Persistence'],
        mitreTechniques: ['T1098'],
        ...(alertEvent && { alertEvent }),
      },
    });
  }

  /** Dois alertas (o mais antigo com o evento guardado) promovidos a um incidente pelo analista. */
  async function promote(session: TestSession, tenantId: string) {
    const older = await insertFinding(tenantId, 60, {
      rule: { id: '80255', level: 8 },
      data: { aws: { eventName: 'CreateAccessKey', sourceIPAddress: '198.51.100.23' } },
      _excerpt: { version: 1, omitted: 0 },
    });
    const newer = await insertFinding(tenantId, 30);
    const response = await call(session)
      .post('/v1/incidents', { findingIds: [newer.id, older.id] })
      .expect(201);
    return { incident: incidentDetailSchema.parse(response.body), older, newer };
  }

  async function exportOf(session: TestSession, id: string): Promise<IncidentExport> {
    const response = await call(session).get(`/v1/incidents/${id}/export`).expect(200);
    expect(response.headers['cache-control']).toBe('no-store');
    return incidentExportSchema.parse(response.body);
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A (exportação do incidente)');
    tenantB = await createTenant(app, 'Cliente B (exportação do incidente)');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    readerA = await sessionFor(tenantA, 'leitura');
    analystB = await sessionFor(tenantB, 'analista_cliente');
  });

  afterAll(async () => {
    await app.close();
  });

  it('tudo do incidente e cada alerta detalhado, na ordem da linha do tempo; quem só lê também exporta', async () => {
    const { incident, older, newer } = await promote(analystA, tenantA);
    await call(analystA)
      .post(`/v1/findings/${older.id}/comments`, { body: 'Chave desativada às 12:41.' })
      .expect(201);
    await call(analystA)
      .post(`/v1/incidents/${incident.id}/comments`, { body: 'Investigando a origem.' })
      .expect(201);
    await call(analystA)
      .patch(`/v1/incidents/${incident.id}`, { status: 'resolved', note: 'Chave apagada e MFA ligado.' })
      .expect(200);
    await prisma.remediationAction.create({
      data: {
        tenantId: tenantA,
        title: 'Trocar a chave do incidente',
        priority: 'high',
        originKind: 'incident',
        originId: incident.id,
        originLabel: 'Incidente de teste',
        dueDate: new Date('2026-12-31T00:00:00Z'),
        targetMonth: '2026-12',
      },
    });

    const document = await exportOf(readerA, incident.id);
    expect(document.version).toBe(1);
    expect(document.incident.id).toBe(incident.id);
    expect(document.findings.map((finding) => finding.detail.id)).toEqual([older.id, newer.id]);
    expect(document.omittedFindings).toBe(0);
    const [first] = document.findings;
    expect(first?.detail.rawEvent).toMatchObject({ data: { aws: { eventName: 'CreateAccessKey' } } });
    expect(first?.detail.comments.map((comment) => comment.body)).toEqual(['Chave desativada às 12:41.']);
    expect(first?.evidence).toEqual({ evidence: null, samplesPurgedAt: null });
    expect(first?.change.repeats.days).toBeGreaterThan(0);
    expect(first?.assessment.severity).toBe('high');
    expect(document.history.items.map((item) => item.kind)).toEqual(['created', 'comment', 'resolved']);
    expect(document.history.resolution?.note).toBe('Chave apagada e MFA ligado.');
    expect(document.remediations.items.map((action) => action.title)).toEqual([
      'Trocar a chave do incidente',
    ]);
    expect(document.remediations.total).toBe(1);
    // Alto, nunca crítico: sem prazo de orientação.
    expect(document.guidance).toBeNull();
  });

  it('só leitura: a exportação não grava nada', async () => {
    const { incident, older, newer } = await promote(analystA, tenantA);
    const counts = async () =>
      Promise.all([
        prisma.incidentEvent.count({ where: { incidentId: incident.id } }),
        prisma.findingComment.count({ where: { findingId: { in: [older.id, newer.id] } } }),
        prisma.incident.findUniqueOrThrow({ where: { id: incident.id }, select: { updatedAt: true } }),
      ]);
    const before = await counts();
    const response = await call(analystA).get(`/v1/incidents/${incident.id}/export`).expect(200);
    expect(await counts()).toEqual(before);
    // Leitura não entra na trilha de auditoria.
    expect(await prisma.auditLog.count({ where: { requestId: response.headers['x-request-id'] } })).toBe(0);
  });

  it('o id que não é UUID é recusado (400) e o que não existe dá 404', async () => {
    await call(readerA).get('/v1/incidents/nao-e-uuid/export').expect(400);
    await call(readerA).get(`/v1/incidents/${randomUUID()}/export`).expect(404);
  });

  describe('isolamento entre clientes', () => {
    it('B não exporta o incidente de A (404)', async () => {
      const { incident } = await promote(analystA, tenantA);
      await call(analystB).get(`/v1/incidents/${incident.id}/export`).expect(404);
    });

    it('a exportação de B não traz nada de A', async () => {
      const ofA = await promote(analystA, tenantA);
      const ofB = await promote(analystB, tenantB);
      await prisma.remediationAction.create({
        data: {
          tenantId: tenantA,
          title: 'Correção de A',
          priority: 'high',
          originKind: 'incident',
          originId: ofB.incident.id,
          dueDate: new Date('2026-12-31T00:00:00Z'),
          targetMonth: '2026-12',
        },
      });
      const document = await exportOf(analystB, ofB.incident.id);
      const text = JSON.stringify(document);
      for (const id of [ofA.incident.id, ofA.older.id, ofA.newer.id]) expect(text).not.toContain(id);
      expect(document.findings.map((finding) => finding.detail.id)).toEqual([ofB.older.id, ofB.newer.id]);
      // Nem a correção que A ligou (à mão, no banco) ao id do incidente de B.
      expect(document.remediations).toEqual({ items: [], total: 0 });
    });
  });
});
