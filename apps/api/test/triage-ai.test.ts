import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  detectionAiStatusSchema,
  type Role,
  type TriageAiPanelEvent,
  type TriageAiRequest,
  triageAiPanelEventSchema,
  triageAiRequestSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { DETECTION_AI_FETCH } from '../src/detection-ai/detection-ai.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { cleanCases, insertCase, insertFinding, insertIncident } from './support/cases.js';
import { ControlPlaneSyncRowLock } from './support/control-plane-sync-lock.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { LogCapture } from './support/log-capture.js';
import type { TestSession } from './support/tenant-isolation.js';

/**
 * A triagem com IA na tela Casos, no nó: a API monta o contexto dos casos ativos (filas de detecção e de postura) e dos
 * incidentes abertos do cliente da sessão, chama o plano de controle (um `fetch` falso: nenhum teste chama a IA de
 * verdade), devolve as referências antes do texto e confere de novo cada proposta. Só lê: nenhum alerta muda. O token e a
 * conversa nunca vão para o log.
 *
 * Dados fictícios: "Cliente Demo A/B", IPs das faixas de documentação.
 */

const ORIGIN = 'https://conta.exemplo.com.br';
const TOKEN = `vxai_01JF0000000000000000000001_${'A'.repeat(43)}`;
const SECRET_QUESTION = 'pergunta-secreta-da-triagem-que-nao-vai-para-o-log';
const MINUTE = 60_000;

const rowLock = new ControlPlaneSyncRowLock(inject('testDatabaseUrl'));

const ndjson = (events: unknown[]): Response =>
  new Response(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    status: 200,
    headers: { 'content-type': 'application/x-ndjson' },
  });

const readText = (response: request.Response, callback: (error: Error | null, body: string) => void) => {
  let data = '';
  response.setEncoding('utf8');
  response.on('data', (chunk: string) => {
    data += chunk;
  });
  response.on('end', () => callback(null, data));
};

async function sessionFor(app: NestExpressApplication, tenantId: string, role: Role): Promise<TestSession> {
  const user = await createSignedInUser(app, { role, tenantId });
  const { cookie, token } = await withCsrf(app, user.cookie);
  return { cookie, csrfToken: token };
}

const triage = (app: NestExpressApplication, as: TestSession, text = SECRET_QUESTION) =>
  request(app.getHttpServer())
    .post('/v1/detection-ai/triage')
    .set('Cookie', as.cookie)
    .set('Origin', TEST_WEB_ORIGIN)
    .set('X-CSRF-Token', as.csrfToken)
    .send({ messages: [{ role: 'user', text }] })
    .buffer(true)
    .parse(readText);

const eventsOf = (response: request.Response): TriageAiPanelEvent[] =>
  (response.body as string)
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => triageAiPanelEventSchema.parse(JSON.parse(line)));

describe('a triagem com IA nos casos', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let criticalCase: string;
  let highCase: string;
  let postureCase: string;
  let treatedCase: string;
  let vulnerabilityCase: string;
  let caseB: string;
  let openIncident: string;
  let closedIncident: string;
  let incidentB: string;
  const capture = new LogCapture();
  const calls: { url: string; authorization: string | null; body: TriageAiRequest; raw: string }[] = [];
  let reply: () => Response = () => ndjson([{ type: 'done', stopReason: 'end_turn', limitReached: false }]);

  const cpFetch: typeof fetch = (input, init) => {
    const raw = init?.body as string;
    calls.push({
      url: input instanceof Request ? input.url : input instanceof URL ? input.href : input,
      authorization: new Headers(init?.headers).get('authorization'),
      body: triageAiRequestSchema.parse(JSON.parse(raw)),
      raw,
    });
    return Promise.resolve(reply());
  };

  const session = (overrides: Record<string, unknown> = {}) => {
    const value = {
      token: TOKEN,
      expiresAt: new Date(Date.now() + 100 * MINUTE).toISOString(),
      limitReached: false,
      tenantId: tenantA.toLowerCase(),
      origin: ORIGIN,
      ...overrides,
    };
    return prisma.controlPlaneSync.upsert({
      where: { id: 'node' },
      create: { id: 'node', detectionAi: value },
      update: { detectionAi: value },
    });
  };
  const status = (as: TestSession) =>
    request(app.getHttpServer()).get('/v1/detection-ai/triage/status').set('Cookie', as.cookie);
  const findingStatuses = async () =>
    (
      await prisma.finding.findMany({
        where: { tenantId: { in: [tenantA, tenantB] } },
        select: { id: true, status: true, incidentId: true },
        orderBy: { id: 'asc' },
      })
    ).map((row) => `${row.id}:${row.status}:${row.incidentId ?? '-'}`);

  beforeAll(async () => {
    app = await createApp({
      casesMode: 'on',
      capture,
      overrideProviders: [{ provide: DETECTION_AI_FETCH, useValue: cpFetch }],
    });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (triagem com IA)');
    tenantB = await createTenant(app, 'Cliente Demo B (triagem com IA)');
    const caseWith = async (
      tenantId: string,
      overrides: Parameters<typeof insertCase>[2],
      findings: Parameters<typeof insertFinding>[2][],
    ) => {
      const id = await insertCase(prisma, tenantId, overrides);
      for (const finding of findings) await insertFinding(prisma, tenantId, { caseId: id, ...finding });
      return id;
    };
    highCase = await caseWith(
      tenantA,
      { title: 'Ataque ao login da aplicação', keyParts: [{ name: 'network', value: '203.0.113.0/24' }] },
      [{ severity: 'high' }, { severity: 'medium', status: 'investigating' }],
    );
    criticalCase = await caseWith(tenantA, { title: 'Chave de acesso usada de fora' }, [
      { severity: 'critical' },
    ]);
    postureCase = await caseWith(
      tenantA,
      { queue: 'posture', family: 'control', title: 'Controle reprovado' },
      [{ severity: 'medium' }],
    );
    // Fora do contexto: o caso sem alerta pendente, a fila de vulnerabilidades e o outro cliente.
    treatedCase = await caseWith(tenantA, { title: 'Caso já tratado' }, [
      { severity: 'critical', status: 'resolved' },
    ]);
    vulnerabilityCase = await caseWith(
      tenantA,
      { queue: 'vulnerability', family: 'package', ruleIds: ['23504'], accounts: ['agent:001'] },
      [{ severity: 'critical', accountId: 'agent:001' }],
    );
    caseB = await caseWith(tenantB, { title: 'Caso só do Cliente Demo B' }, [{ severity: 'critical' }]);
    openIncident = await insertIncident(prisma, tenantA, {
      status: 'open',
      keys: ['ip:203.0.113.7'],
      riskScore: 80,
    });
    closedIncident = await insertIncident(prisma, tenantA, { status: 'resolved', riskScore: 90 });
    incidentB = await insertIncident(prisma, tenantB, { status: 'open', riskScore: 90 });
  }, 60_000);

  afterAll(async () => {
    await cleanCases(prisma, [tenantA, tenantB]);
    await app.close();
  }, 60_000);

  beforeEach(async () => {
    await rowLock.acquire();
    await prisma.controlPlaneSync.deleteMany({});
    calls.length = 0;
    reply = () => ndjson([{ type: 'done', stopReason: 'end_turn', limitReached: false }]);
  });

  afterEach(async () => {
    await prisma.controlPlaneSync.deleteMany({});
    await rowLock.release();
  });

  it('a barra aparece a quem faz triagem; a leitura não pede (403)', async () => {
    await session();
    for (const role of ['admin_cliente', 'analista_cliente'] as const) {
      expect(
        detectionAiStatusSchema.parse((await status(await sessionFor(app, tenantA, role)).expect(200)).body),
      ).toEqual({ enabled: true, limitReached: false, canImplement: true });
    }
    await status(await sessionFor(app, tenantA, 'leitura')).expect(403);
    await triage(app, await sessionFor(app, tenantA, 'leitura')).expect(403);
    // O token do nó é do Cliente Demo A.
    expect((await status(await sessionFor(app, tenantB, 'admin_cliente')).expect(200)).body).toMatchObject({
      enabled: false,
    });
  });

  it('desligada ou sem limite: o erro vem no fluxo, sem chamar o plano de controle', async () => {
    const analyst = await sessionFor(app, tenantA, 'analista_cliente');
    expect(eventsOf(await triage(app, analyst).expect(200))).toEqual([
      { type: 'error', code: 'ai_disabled' },
    ]);
    await session({ limitReached: true });
    expect(eventsOf(await triage(app, analyst).expect(200))).toEqual([
      { type: 'error', code: 'limit_reached' },
    ]);
    await session({ tenantId: tenantB.toLowerCase() });
    expect(eventsOf(await triage(app, analyst).expect(200))).toEqual([
      { type: 'error', code: 'ai_disabled' },
    ]);
    expect(calls).toHaveLength(0);
  });

  it('manda os casos ativos por prioridade e os incidentes abertos, só do cliente da sessão, sem mudar nada', async () => {
    const analyst = await sessionFor(app, tenantA, 'analista_cliente');
    await session();
    const before = await findingStatuses();
    // A resposta usa as referências que o nó mandou: a do primeiro caso e a do incidente aberto.
    reply = () => {
      const context = calls.at(-1)?.body.context;
      const [first, second] = context?.cases ?? [];
      const incident = context?.incidents[0];
      return ndjson([
        { type: 'text', text: `Os dois parecem a mesma ação: [${first?.ref}] e [${second?.ref}].` },
        {
          type: 'proposal',
          id: 'p0',
          proposal: {
            action: 'attach',
            caseRefs: [first?.ref, second?.ref],
            closeReason: null,
            incidentRef: incident?.ref,
            rationale: 'O mesmo endereço do incidente.',
          },
        },
        {
          type: 'proposal',
          id: 'p1',
          proposal: {
            action: 'legitimate',
            caseRefs: ['cabcdef'],
            closeReason: 'expected',
            incidentRef: null,
            rationale: 'Um caso que não foi mandado.',
          },
        },
        { type: 'done', stopReason: 'end_turn', limitReached: false },
      ]);
    };
    const response = await triage(app, analyst).expect(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.headers['x-accel-buffering']).toBe('no');
    const events = eventsOf(response);
    expect(events.map((event) => event.type)).toEqual([
      'refs',
      'text',
      'proposal',
      'proposal_rejected',
      'done',
    ]);

    expect(calls).toHaveLength(1);
    const [call] = calls;
    expect(call?.url).toBe(`${ORIGIN}/v1/node-ai/triage`);
    expect(call?.authorization).toBe(`Bearer ${TOKEN}`);
    expect(call?.raw).not.toContain(TOKEN);
    expect(call?.body.messages).toEqual([{ role: 'user', text: SECRET_QUESTION }]);
    const context = call?.body.context;
    expect(context?.activeCases).toBe(3);
    expect(context?.cases.map((item) => item.title)).toEqual([
      'Chave de acesso usada de fora',
      'Ataque ao login da aplicação',
      'Controle reprovado',
    ]);
    expect(context?.cases.map((item) => item.queue)).toEqual(['detection', 'detection', 'posture']);
    expect(context?.cases[1]).toMatchObject({
      severity: 'high',
      pending: { critical: 0, high: 1, medium: 1, low: 0 },
      investigating: 1,
      keyParts: [{ name: 'network', value: '203.0.113.0/24' }],
    });
    expect(context?.incidents).toHaveLength(1);
    expect(context?.incidents[0]).toMatchObject({ status: 'open', keys: ['ip:203.0.113.7'] });
    // A IA não vê os ids: só as referências curtas. Nada do outro cliente, do caso tratado nem da outra fila.
    for (const id of [criticalCase, highCase, postureCase, treatedCase, vulnerabilityCase, caseB]) {
      expect(call?.raw).not.toContain(id);
    }
    for (const id of [openIncident, closedIncident, incidentB]) expect(call?.raw).not.toContain(id);
    expect(call?.raw).not.toContain('Caso só do Cliente Demo B');

    // As referências chegam antes do texto, com os ids deste nó.
    const refs = events[0];
    if (refs?.type !== 'refs') throw new Error('sem as referências');
    expect(refs.cases.map((item) => item.id)).toEqual([criticalCase, highCase, postureCase]);
    expect(refs.cases.map((item) => item.ref)).toEqual(context?.cases.map((item) => item.ref));
    expect(refs.incidents).toEqual([{ ref: context?.incidents[0]?.ref, id: openIncident }]);
    const proposal = events[2];
    if (proposal?.type !== 'proposal') throw new Error('sem a proposta');
    expect(proposal.proposal).toMatchObject({
      action: 'attach',
      incident: { id: openIncident },
      rationale: 'O mesmo endereço do incidente.',
    });
    expect(proposal.proposal.cases.map((item) => item.id)).toEqual([criticalCase, highCase]);

    // Só lê: nenhum alerta mudou de status nem de incidente.
    expect(await findingStatuses()).toEqual(before);
    // A trilha diz quem pediu e o tamanho do pedido, sem o conteúdo.
    const audit = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] as string },
    });
    expect(audit).toMatchObject({ action: 'detection_ai.triage', outcome: 'success', tenantId: tenantA });
    expect(audit.after).toEqual({ messages: 1, cases: 3, incidents: 1 });
    expect(JSON.stringify(audit)).not.toContain(SECRET_QUESTION);
    // O log não tem o token, a pergunta, a resposta nem o contexto.
    expect(capture.text).not.toContain(TOKEN);
    expect(capture.text).not.toContain(SECRET_QUESTION);
    expect(capture.text).not.toContain('parecem a mesma ação');
    expect(capture.text).not.toContain('Chave de acesso usada de fora');
  });

  it('o outro cliente manda só os casos dele', async () => {
    await session({ tenantId: tenantB.toLowerCase() });
    const response = await triage(app, await sessionFor(app, tenantB, 'analista_cliente')).expect(200);
    expect(eventsOf(response)[0]).toMatchObject({
      type: 'refs',
      cases: [{ id: caseB }],
      incidents: [{ id: incidentB }],
    });
    expect(calls[0]?.body.context.activeCases).toBe(1);
    expect(calls[0]?.raw).not.toContain('Chave de acesso usada de fora');
  });

  it('a recusa do plano de controle e a resposta fora do protocolo viram erro depois das referências', async () => {
    const analyst = await sessionFor(app, tenantA, 'analista_cliente');
    await session();
    reply = () => Response.json({ statusCode: 403, message: 'x', code: 'limit_reached' }, { status: 403 });
    expect(eventsOf(await triage(app, analyst).expect(200)).map((event) => event.type)).toEqual([
      'refs',
      'error',
    ]);
    reply = () => ndjson([{ type: 'text', text: 'começo' }, { type: 'outro' }]);
    expect(eventsOf(await triage(app, analyst).expect(200)).slice(1)).toEqual([
      { type: 'text', text: 'começo' },
      { type: 'error', code: 'unavailable' },
    ]);
  });
});

describe('a triagem com IA sem os casos', () => {
  let app: NestExpressApplication;

  beforeAll(async () => {
    app = await createApp({ casesMode: 'off' });
  }, 60_000);

  afterAll(async () => {
    await app.close();
  });

  it('com CASES_MODE=off a rota não existe (404), nem o status', async () => {
    const tenantId = await createTenant(app, 'Cliente Demo C (triagem com IA, casos desligados)');
    const analyst = await sessionFor(app, tenantId, 'analista_cliente');
    await triage(app, analyst).expect(404);
    await request(app.getHttpServer())
      .get('/v1/detection-ai/triage/status')
      .set('Cookie', analyst.cookie)
      .expect(404);
  });
});
