import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  awaitingGuidanceSchema,
  criticalGuidanceSummarySchema,
  guidanceDueAt,
  incidentDetailSchema,
  incidentGuidanceItemSchema,
  incidentGuidanceListSchema,
  incidentSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { FindingSeverity } from '../src/generated/prisma/client.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

/**
 * Prazo de orientação do incidente crítico (08/12/2026): o relógio começa quando o incidente fica crítico (confirmado já
 * crítico ou elevado ao anexar), o prazo de 4 horas úteis fica gravado, e só a equipe da Verax registra a orientação, uma
 * vez, auditada na trilha do cliente. A fila "aguardando orientação" e o resumo do período, com os testes negativos A/B.
 */
describe('prazo de orientação do incidente crítico', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let analystA: TestSession;
  let analystB: TestSession;
  let verax: TestSession & { id: string };

  async function sessionFor(tenantId: string, role: 'analista_cliente' | 'leitura') {
    const user = await createSignedInUser(app, { role, tenantId });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token };
  }

  const call = (session: TestSession) => {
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

  async function selectTenant(tenantId: string) {
    await call(verax).post('/v1/session/tenant', { tenantId }).expect(200);
  }

  async function insertFinding(tenantId: string, severity: FindingSeverity) {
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

  /** Promove alertas novos das severidades dadas a um incidente, como o analista do cliente. */
  async function promote(session: TestSession, tenantId: string, severities: FindingSeverity[]) {
    const findings = await Promise.all(severities.map((severity) => insertFinding(tenantId, severity)));
    const response = await call(session)
      .post('/v1/incidents', { findingIds: findings.map((finding) => finding.id) })
      .expect(201);
    return incidentDetailSchema.parse(response.body);
  }

  /** O prazo do incidente pela rota própria (`null`: sem prazo, ou de outro cliente). */
  async function guidanceOf(session: TestSession, id: string) {
    const response = await call(session).get(`/v1/incidents/guidance?ids=${id}`).expect(200);
    return incidentGuidanceListSchema.parse(response.body).items[0] ?? null;
  }

  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A (prazo de orientação)');
    tenantB = await createTenant(app, 'Cliente B (prazo de orientação)');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    analystB = await sessionFor(tenantB, 'analista_cliente');
    const veraxUser = await createSignedInUser(app, { role: 'admin_verax' });
    const csrf = await withCsrf(app, veraxUser.cookie);
    verax = { id: veraxUser.id, cookie: csrf.cookie, csrfToken: csrf.token };
  });

  afterAll(async () => {
    await app.close();
  });

  it('o incidente confirmado já crítico ganha o prazo de 4 horas úteis; o alto, não', async () => {
    const before = Date.now();
    const critical = await promote(analystA, tenantA, ['critical', 'high']);
    expect(critical.severity).toBe('critical');
    // O detalhe de antes não muda (diferença de versão): o prazo vem pela rota própria.
    expect(critical).not.toHaveProperty('guidance');
    const guidance = await guidanceOf(analystA, critical.id);
    expect(guidance).not.toBeNull();
    const startedAt = new Date(guidance?.startedAt ?? '');
    expect(startedAt.getTime()).toBeGreaterThanOrEqual(before - 1000);
    expect(guidance).toMatchObject({
      dueAt: guidanceDueAt(startedAt).toISOString(),
      doneAt: null,
      note: null,
      by: null,
    });

    const high = await promote(analystA, tenantA, ['high']);
    expect(await guidanceOf(analystA, high.id)).toBeNull();
  });

  it('o incidente elevado a crítico ao anexar começa o relógio; baixar depois não o apaga', async () => {
    const incident = await promote(analystA, tenantA, ['high']);
    const critical = await insertFinding(tenantA, 'critical');
    const attached = await call(analystA)
      .post(`/v1/incidents/${incident.id}/findings`, { findingIds: [critical.id] })
      .expect(200);
    expect(incidentDetailSchema.parse(attached.body).severity).toBe('critical');
    const raised = await guidanceOf(analystA, incident.id);
    expect(raised?.dueAt).toBe(guidanceDueAt(new Date(raised?.startedAt ?? '')).toISOString());

    // Tirar o alerta crítico baixa a severidade, mas o prazo fica.
    const detached = await request(app.getHttpServer())
      .delete(`/v1/incidents/${incident.id}/findings/${critical.id}`)
      .set('Cookie', analystA.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', analystA.csrfToken)
      .expect(200);
    expect(incidentDetailSchema.parse(detached.body).severity).toBe('high');
    expect(await guidanceOf(analystA, incident.id)).toEqual(raised);
  });

  it('só a equipe da Verax registra a orientação: o cliente recebe 403, e nada muda', async () => {
    const incident = await promote(analystA, tenantA, ['critical']);
    const refused = await call(analystA)
      .post(`/v1/incidents/${incident.id}/guidance`, { note: 'Desative a chave agora.' })
      .expect(403);
    expect(refused.body).not.toHaveProperty('doneAt');
    const row = await prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
    expect(row.guidanceAt).toBeNull();
  });

  it('a Verax registra a orientação uma vez: o cliente vê o texto, e a trilha do cliente guarda', async () => {
    const incident = await promote(analystA, tenantA, ['critical']);
    await selectTenant(tenantA);
    const response = await call(verax)
      .post(`/v1/incidents/${incident.id}/guidance`, {
        note: '  Desative a chave de acesso e troque a senha.  ',
      })
      .expect(200);
    const registered = incidentGuidanceItemSchema.parse(response.body);
    expect(registered).toMatchObject({
      incidentId: incident.id,
      note: 'Desative a chave de acesso e troque a senha.',
      by: { id: verax.id },
    });
    expect(registered.doneAt).not.toBeNull();

    // O cliente vê o mesmo.
    expect(await guidanceOf(analystA, incident.id)).toEqual(registered);

    const entry = await entryOf(response);
    expect(entry).toMatchObject({
      action: 'incident.guidance',
      resourceType: 'incident',
      resourceId: incident.id,
      tenantId: tenantA,
      actorId: verax.id,
    });
    expect(entry.after).toMatchObject({ onTime: true, note: 'Desative a chave de acesso e troque a senha.' });

    const again = await call(verax)
      .post(`/v1/incidents/${incident.id}/guidance`, { note: 'De novo.' })
      .expect(409);
    expect(again.body).toMatchObject({ code: 'INCIDENT_GUIDANCE_DONE' });
  });

  it('recusa o incidente sem prazo (nunca ficou crítico) e o texto vazio', async () => {
    const incident = await promote(analystA, tenantA, ['high']);
    await selectTenant(tenantA);
    const refused = await call(verax)
      .post(`/v1/incidents/${incident.id}/guidance`, { note: 'Orientação.' })
      .expect(409);
    expect(refused.body).toMatchObject({ code: 'INCIDENT_NO_GUIDANCE_DEADLINE' });
    const critical = await promote(analystA, tenantA, ['critical']);
    await call(verax).post(`/v1/incidents/${critical.id}/guidance`, { note: '   ' }).expect(400);
  });

  it('a orientação registrada depois do prazo fica como atrasada na trilha', async () => {
    const incident = await promote(analystA, tenantA, ['critical']);
    const past = new Date(Date.now() - 30 * 24 * HOUR);
    await prisma.incident.update({
      where: { id: incident.id },
      data: { criticalSince: past, guidanceDueAt: guidanceDueAt(past) },
    });
    await selectTenant(tenantA);
    const response = await call(verax)
      .post(`/v1/incidents/${incident.id}/guidance`, { note: 'Orientação tardia.' })
      .expect(200);
    expect((await entryOf(response)).after).toMatchObject({ onTime: false });
  });

  it('a fila "aguardando orientação": só os sem orientação e não resolvidos, do prazo mais próximo ao mais distante', async () => {
    const tenant = await createTenant(app, 'Cliente C (fila de orientação)');
    const analyst = await sessionFor(tenant, 'analista_cliente');
    const later = await promote(analyst, tenant, ['critical']);
    const sooner = await promote(analyst, tenant, ['critical']);
    const resolved = await promote(analyst, tenant, ['critical']);
    const guided = await promote(analyst, tenant, ['critical']);
    await promote(analyst, tenant, ['high']);
    const base = new Date('2026-12-07T13:00:00Z');
    await prisma.incident.update({
      where: { id: sooner.id },
      data: { criticalSince: base, guidanceDueAt: guidanceDueAt(base) },
    });
    await call(analyst)
      .patch(`/v1/incidents/${resolved.id}`, { status: 'resolved', note: 'Contido.' })
      .expect(200);
    await selectTenant(tenant);
    await call(verax).post(`/v1/incidents/${guided.id}/guidance`, { note: 'Feito.' }).expect(200);

    const queue = awaitingGuidanceSchema.parse(
      (await call(analyst).get('/v1/incidents/guidance/awaiting').expect(200)).body,
    );
    expect(queue.items.map((item) => item.incident.id)).toEqual([sooner.id, later.id]);
    expect(queue.items.map((item) => item.guidance.incidentId)).toEqual([sooner.id, later.id]);
    expect(queue.total).toBe(2);
    expect(incidentSchema.safeParse(queue.items[0]?.incident).success).toBe(true);

    // Isolamento: o cliente B não vê a fila do C nem o prazo de um incidente do C.
    const other = awaitingGuidanceSchema.parse(
      (await call(analystB).get('/v1/incidents/guidance/awaiting').expect(200)).body,
    );
    expect(other.items.map((item) => item.incident.id)).not.toContain(sooner.id);
    expect(await guidanceOf(analystB, sooner.id)).toBeNull();
  });

  it('a Verax com outro cliente escolhido não registra no incidente do cliente A (404)', async () => {
    const incident = await promote(analystA, tenantA, ['critical']);
    await selectTenant(tenantB);
    await call(verax).post(`/v1/incidents/${incident.id}/guidance`, { note: 'Orientação.' }).expect(404);
    const row = await prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
    expect(row.guidanceAt).toBeNull();
  });

  it('o resumo do período: total, cumpridos, atrasados, em andamento e o tempo médio, só do cliente da sessão', async () => {
    const tenant = await createTenant(app, 'Cliente D (resumo do prazo)');
    const analyst = await sessionFor(tenant, 'analista_cliente');
    const met = await promote(analyst, tenant, ['critical']);
    const late = await promote(analyst, tenant, ['critical']);
    const open = await promote(analyst, tenant, ['critical']);
    const start = new Date('2026-11-09T12:00:00Z'); // segunda, 09:00 em Brasília (o dia 2 é Finados)
    const due = guidanceDueAt(start);
    await prisma.incident.update({
      where: { id: met.id },
      data: {
        criticalSince: start,
        guidanceDueAt: due,
        guidanceAt: new Date(start.getTime() + HOUR),
        guidanceNote: 'No prazo.',
      },
    });
    await prisma.incident.update({
      where: { id: late.id },
      data: { criticalSince: start, guidanceDueAt: due },
    });
    await prisma.incident.update({
      where: { id: open.id },
      data: {
        criticalSince: new Date('2026-12-20T12:00:00Z'),
        guidanceDueAt: new Date('2099-01-01T00:00:00Z'),
      },
    });
    const query = '/v1/incidents/guidance-summary?from=2026-11-01T03:00:00.000Z&to=2026-12-01T03:00:00.000Z';
    const summary = criticalGuidanceSummarySchema.parse((await call(analyst).get(query).expect(200)).body);
    expect(summary).toMatchObject({ total: 2, met: 1, late: 1, open: 0, averageBusinessMs: HOUR });

    // O cliente B não conta os incidentes do D.
    const other = criticalGuidanceSummarySchema.parse((await call(analystB).get(query).expect(200)).body);
    expect(other.total).toBe(0);

    await call(analyst).get('/v1/incidents/guidance?ids=nao-e-uuid').expect(400);
    await call(analyst)
      .get('/v1/incidents/guidance-summary?from=2026-12-01T03:00:00.000Z&to=2026-11-01T03:00:00.000Z')
      .expect(400);
  });
});
