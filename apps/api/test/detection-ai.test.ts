import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  coverageNewCaseResultSchema,
  type DetectionAiChatRequest,
  type DetectionAiEvent,
  detectionAiChatRequestSchema,
  detectionAiStatusSchema,
  type NodeSyncRequest,
  nodeSyncRequestSchema,
  resolvePlan,
  type Role,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';
import { ControlPlaneNodeKey } from '../src/common/config/control-plane-sync.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { SyncLogger } from '../src/control-plane-sync/apply-source.js';
import { ControlPlaneSync } from '../src/control-plane-sync/control-plane-sync.js';
import { DETECTION_AI_FETCH } from '../src/detection-ai/detection-ai.service.js';
import { fixedTenantPlans } from '../src/plan/tenant-plan.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { ControlPlaneSyncRowLock } from './support/control-plane-sync-lock.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { LogCapture } from './support/log-capture.js';
import type { TestSession } from './support/tenant-isolation.js';

/**
 * A conversa com a IA na tela "Casos de uso", no nó: o worker guarda o token da sincronização (capacidade `detection_ai`),
 * a API mostra a barra só ao cliente ligado, monta o contexto do cliente da sessão, chama o plano de controle (um `fetch`
 * falso: nenhum teste chama a IA de verdade) e confere de novo cada proposta. O token e a conversa nunca vão para o log.
 *
 * Dados fictícios: "Cliente Demo A/B", IPs das faixas de documentação.
 */

const ORIGIN = 'https://conta.exemplo.com.br';
const TOKEN = `vxai_01JF0000000000000000000001_${'A'.repeat(43)}`;
const SECRET_QUESTION = 'pergunta-secreta-que-nao-vai-para-o-log';
const MINUTE = 60_000;

const rowLock = new ControlPlaneSyncRowLock(inject('testDatabaseUrl'));

/** A resposta do plano de controle em NDJSON. */
const ndjson = (events: unknown[]): Response =>
  new Response(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    status: 200,
    headers: { 'content-type': 'application/x-ndjson' },
  });

describe('a sessão da IA na sincronização', () => {
  let prisma: PrismaService;
  let tenantId: string;
  let clock: Date;
  const received: NodeSyncRequest[] = [];
  const lines: string[] = [];
  const logger: SyncLogger = {
    info: (fields, message) => lines.push(JSON.stringify({ fields, message })),
    warn: (fields, message) => lines.push(JSON.stringify({ fields, message })),
    error: (fields, message) => lines.push(JSON.stringify({ fields, message })),
  };
  /** O que o plano de controle responde: a seção, ou recusar a capacidade (o plano de controle de antes). */
  let answer: { detectionAi?: unknown; refuse?: boolean } = {};

  const fetchFake: typeof fetch = (_input, init) => {
    const body = nodeSyncRequestSchema.parse(JSON.parse(init?.body as string));
    received.push(body);
    if (answer.refuse === true && body.capabilities.includes('detection_ai')) {
      return Promise.resolve(Response.json({ message: 'Pedido inválido' }, { status: 400 }));
    }
    return Promise.resolve(
      Response.json({
        protocol: 1,
        generation: 1,
        pollAfterSeconds: 300,
        sources: [],
        users: [],
        ...(body.capabilities.includes('detection_ai') &&
          answer.detectionAi !== undefined && { detectionAi: answer.detectionAi }),
      }),
    );
  };

  const syncFor = (announceDetectionAi = true) =>
    new ControlPlaneSync(prisma, {
      config: {
        origin: ORIGIN,
        url: `${ORIGIN}/v1/node-sync`,
        commit: '0123456789abcdef0123456789abcdef01234567',
        users: true,
        credential: { kind: 'node_key', key: new ControlPlaneNodeKey('a'.repeat(43)) },
      },
      platform: 'vm',
      keyring: null,
      node: { egressIps: [], serviceAccountId: null, audience: 'https://verax.exemplo.com.br' },
      plans: fixedTenantPlans(resolvePlan('interno')),
      checks: { check: () => Promise.resolve({ keyIdSuffix: 'c0de', issuedAt: null, expiresAt: null }) },
      announceDetectionAi,
      logger,
      fetch: fetchFake,
      now: () => clock,
      random: () => 0.5,
      tenants: () => Promise.resolve([tenantId]),
    });
  const run = (sync: ControlPlaneSync) => sync.runOnce(new AbortController().signal);
  const stored = async () =>
    (await prisma.controlPlaneSync.findUniqueOrThrow({ where: { id: 'node' } })).detectionAi;

  beforeAll(async () => {
    prisma = new PrismaService({ DATABASE_URL: inject('testDatabaseUrl') });
    tenantId = (
      await prisma.tenant.create({
        data: { name: 'Cliente Demo A (IA, sincronização)' },
        select: { id: true },
      })
    ).id;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  beforeEach(async () => {
    await rowLock.acquire();
    await prisma.controlPlaneSync.deleteMany({});
    received.length = 0;
    lines.length = 0;
    answer = {};
    clock = new Date();
  });

  afterEach(async () => {
    await prisma.controlPlaneSync.deleteMany({});
    await rowLock.release();
  });

  it('anuncia a capacidade, guarda o token com o cliente e a origem, e apaga quando a IA desliga', async () => {
    const sync = syncFor();
    const expiresAt = new Date(clock.getTime() + 120 * MINUTE).toISOString();
    answer = { detectionAi: { token: TOKEN, expiresAt, limitReached: false } };
    await run(sync);
    expect(received[0]?.capabilities).toContain('detection_ai');
    expect(await stored()).toEqual({
      token: TOKEN,
      expiresAt,
      limitReached: false,
      tenantId: tenantId.toLowerCase(),
      origin: ORIGIN,
    });
    // Desligada para o cliente: o token sai.
    answer = { detectionAi: null };
    clock = new Date(clock.getTime() + 6 * MINUTE);
    await run(sync);
    expect(await stored()).toBeNull();
    expect(lines.join('\n')).not.toContain(TOKEN);
  });

  it('o plano de controle de antes recusa a capacidade: o nó refaz sem ela e não guarda token', async () => {
    const sync = syncFor();
    await prisma.controlPlaneSync.create({
      data: {
        id: 'node',
        detectionAi: {
          token: TOKEN,
          expiresAt: new Date(clock.getTime() + 60 * MINUTE).toISOString(),
          limitReached: false,
          tenantId: tenantId.toLowerCase(),
          origin: ORIGIN,
        },
      },
    });
    answer = { refuse: true };
    await run(sync);
    expect(received.map((body) => body.capabilities.includes('detection_ai'))).toEqual([true, false]);
    expect(await stored()).toBeNull();
  });

  it('sem a opção, não anuncia', async () => {
    await run(syncFor(false));
    expect(received[0]?.capabilities).not.toContain('detection_ai');
  });
});

describe('a conversa com a IA nos casos de uso', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let iocListA: string;
  let listB: string;
  const capture = new LogCapture();
  const calls: { url: string; authorization: string | null; body: DetectionAiChatRequest; raw: string }[] =
    [];
  let reply: () => Response = () => ndjson([{ type: 'done', stopReason: 'end_turn', limitReached: false }]);

  const cpFetch: typeof fetch = (input, init) => {
    const raw = init?.body as string;
    calls.push({
      url: input instanceof Request ? input.url : input instanceof URL ? input.href : input,
      authorization: new Headers(init?.headers).get('authorization'),
      body: detectionAiChatRequestSchema.parse(JSON.parse(raw)),
      raw,
    });
    return Promise.resolve(reply());
  };

  async function sessionFor(tenantId: string | null, role: Role): Promise<TestSession> {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token };
  }
  const status = (as: TestSession) =>
    request(app.getHttpServer()).get('/v1/detection-ai/status').set('Cookie', as.cookie);
  const chat = (as: TestSession, text = SECRET_QUESTION) =>
    request(app.getHttpServer())
      .post('/v1/detection-ai/chat')
      .set('Cookie', as.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', as.csrfToken)
      .send({ messages: [{ role: 'user', text }] })
      .buffer(true)
      .parse((response, callback) => {
        let data = '';
        response.setEncoding('utf8');
        response.on('data', (chunk: string) => {
          data += chunk;
        });
        response.on('end', () => callback(null, data));
      });
  const eventsOf = (response: request.Response): DetectionAiEvent[] =>
    (response.body as string)
      .split('\n')
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line) as DetectionAiEvent);
  const session = (overrides: Record<string, unknown> = {}) =>
    prisma.controlPlaneSync.upsert({
      where: { id: 'node' },
      create: { id: 'node', detectionAi: sessionValue(overrides) },
      update: { detectionAi: sessionValue(overrides) },
    });
  const sessionValue = (overrides: Record<string, unknown>) => ({
    token: TOKEN,
    expiresAt: new Date(Date.now() + 100 * MINUTE).toISOString(),
    limitReached: false,
    tenantId: tenantA.toLowerCase(),
    origin: ORIGIN,
    ...overrides,
  });

  beforeAll(async () => {
    app = await createApp({
      capture,
      overrideProviders: [{ provide: DETECTION_AI_FETCH, useValue: cpFetch }],
    });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (IA)');
    tenantB = await createTenant(app, 'Cliente Demo B (IA)');
    iocListA = (
      await prisma.detectionList.create({
        data: { tenantId: tenantA, name: 'Endereços do incidente A', kind: 'ip_cidr', purpose: 'ioc' },
      })
    ).id;
    await prisma.detectionListEntry.create({
      data: { tenantId: tenantA, listId: iocListA, value: '203.0.113.77/32' },
    });
    listB = (
      await prisma.detectionList.create({
        data: { tenantId: tenantB, name: 'Lista só do Cliente Demo B', kind: 'ip_cidr', purpose: 'ioc' },
      })
    ).id;
  });

  afterAll(async () => {
    await app.close();
  });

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

  it('a barra só aparece ao cliente ligado, com o token longe de vencer, e só para quem vê a tela', async () => {
    const adminA = await sessionFor(tenantA, 'admin_cliente');
    const adminB = await sessionFor(tenantB, 'admin_cliente');
    const off = { enabled: false, limitReached: false, canImplement: true };
    expect(detectionAiStatusSchema.parse((await status(adminA).expect(200)).body)).toEqual(off);
    await session();
    expect(detectionAiStatusSchema.parse((await status(adminA).expect(200)).body)).toEqual({
      enabled: true,
      limitReached: false,
      canImplement: true,
    });
    // O token do nó é do Cliente Demo A: o B não conversa com ele.
    expect(detectionAiStatusSchema.parse((await status(adminB).expect(200)).body)).toEqual(off);
    await session({ limitReached: true });
    expect((await status(adminA).expect(200)).body).toMatchObject({ enabled: true, limitReached: true });
    await session({ expiresAt: new Date(Date.now() + 5 * MINUTE).toISOString() });
    expect((await status(adminA).expect(200)).body).toMatchObject({ enabled: false });
    await status(await sessionFor(tenantA, 'analista_cliente')).expect(403);
    await status(await sessionFor(tenantA, 'leitura')).expect(403);
    expect(JSON.stringify((await status(adminA)).body)).not.toContain(TOKEN);
  });

  it('desligada ou sem limite: o erro vem no fluxo, sem chamar o plano de controle', async () => {
    const adminA = await sessionFor(tenantA, 'admin_cliente');
    expect(eventsOf(await chat(adminA).expect(200))).toEqual([{ type: 'error', code: 'ai_disabled' }]);
    await session({ limitReached: true });
    expect(eventsOf(await chat(adminA).expect(200))).toEqual([{ type: 'error', code: 'limit_reached' }]);
    // O token de outro cliente no banco (não acontece no nó dedicado) também não abre conversa.
    await session({ tenantId: tenantB.toLowerCase() });
    expect(eventsOf(await chat(adminA).expect(200))).toEqual([{ type: 'error', code: 'ai_disabled' }]);
    expect(calls).toHaveLength(0);
    // Sem papel de administrador, nem a conversa.
    await session();
    await chat(await sessionFor(tenantA, 'analista_cliente')).expect(403);
    expect(calls).toHaveLength(0);
  });

  it('manda o contexto do cliente da sessão, devolve o texto e só as propostas que valem neste nó', async () => {
    const adminA = await sessionFor(tenantA, 'admin_cliente');
    await session();
    reply = () =>
      ndjson([
        { type: 'text', text: 'Duas sugestões.' },
        {
          type: 'proposal',
          id: 'p0',
          proposal: {
            kind: 'tuning',
            scenarioId: 'SC-0002',
            changes: [{ group: 'bruteForce', param: 'failures', value: 40 }],
            enabled: null,
            rationale: 'Menos ruído.',
          },
        },
        {
          type: 'proposal',
          id: 'p1',
          proposal: {
            kind: 'list',
            targetListId: listB,
            list: { name: 'Lista só do Cliente Demo B', kind: 'ip_cidr', purpose: 'ioc', description: null },
            entries: ['198.51.100.9'],
            rationale: 'Vigiar.',
          },
        },
        {
          type: 'proposal',
          id: 'p2',
          proposal: {
            kind: 'rule',
            rule: {
              kind: 'ioc_match',
              name: 'Endereços do incidente',
              level: 12,
              mitre: null,
              mode: 'observe',
              spec: { specVersion: 1, listIds: [iocListA], albTraffic: true, findings: true },
            },
            rationale: 'Vigiar os endereços.',
          },
        },
        { type: 'done', stopReason: 'end_turn', limitReached: false },
      ]);
    const response = await chat(adminA).expect(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    const events = eventsOf(response);
    expect(events.map((event) => event.type)).toEqual([
      'text',
      'proposal',
      'proposal_rejected',
      'proposal',
      'done',
    ]);
    expect(events.filter((event) => event.type === 'proposal').map((event) => event.id)).toEqual([
      'p0',
      'p2',
    ]);

    expect(calls).toHaveLength(1);
    const [call] = calls;
    expect(call?.url).toBe(`${ORIGIN}/v1/node-ai/chat`);
    expect(call?.authorization).toBe(`Bearer ${TOKEN}`);
    expect(call?.raw).not.toContain(TOKEN);
    expect(call?.body.messages).toEqual([{ role: 'user', text: SECRET_QUESTION }]);
    // O contexto é do Cliente Demo A: a lista dele (só a contagem, sem os valores), nada do B.
    expect(call?.body.context.lists).toEqual([
      { id: iocListA, name: 'Endereços do incidente A', kind: 'ip_cidr', purpose: 'ioc', entries: 1 },
    ]);
    expect(call?.raw).not.toContain('203.0.113.77');
    expect(call?.raw).not.toContain(listB);
    expect(
      call?.body.context.scenarios.find((scenario) => scenario.id === 'SC-0002')?.params.length,
    ).toBeGreaterThan(0);

    // A trilha diz quem conversou, sem o conteúdo.
    const audit = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] as string },
    });
    expect(audit).toMatchObject({ action: 'detection_ai.chat', outcome: 'success' });
    expect(JSON.stringify(audit)).not.toContain(SECRET_QUESTION);
    // O log não tem o token, a pergunta nem a resposta.
    expect(capture.text).not.toContain(TOKEN);
    expect(capture.text).not.toContain(SECRET_QUESTION);
    expect(capture.text).not.toContain('Duas sugestões');
  });

  it('a recusa do plano de controle e a resposta fora do protocolo viram erro no fluxo', async () => {
    const adminA = await sessionFor(tenantA, 'admin_cliente');
    await session();
    reply = () => Response.json({ statusCode: 403, message: 'x', code: 'limit_reached' }, { status: 403 });
    expect(eventsOf(await chat(adminA).expect(200))).toEqual([{ type: 'error', code: 'limit_reached' }]);
    reply = () => ndjson([{ type: 'text', text: 'começo' }, { type: 'outro' }]);
    expect(eventsOf(await chat(adminA).expect(200))).toEqual([
      { type: 'text', text: 'começo' },
      { type: 'error', code: 'unavailable' },
    ]);
    // A resposta que acaba sem o fim também.
    reply = () => ndjson([{ type: 'text', text: 'meio' }]);
    expect(eventsOf(await chat(adminA).expect(200)).at(-1)).toEqual({ type: 'error', code: 'unavailable' });
  });

  it('o caso de uso novo vira pedido à Verax na trilha do cliente, só do administrador do cliente', async () => {
    const adminA = await sessionFor(tenantA, 'admin_cliente');
    const newCase = {
      title: 'Login de país novo',
      description: 'Avisar quando o login vem de um país novo.',
    };
    const send = (as: TestSession) =>
      request(app.getHttpServer())
        .post('/v1/detection-coverage/requests')
        .set('Cookie', as.cookie)
        .set('Origin', TEST_WEB_ORIGIN)
        .set('X-CSRF-Token', as.csrfToken)
        .send({ newCase });
    const response = await send(adminA).expect(201);
    expect(coverageNewCaseResultSchema.parse(response.body).newCase).toEqual(newCase);
    const audit = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] as string },
    });
    expect(audit).toMatchObject({ action: 'detection_coverage.request', tenantId: tenantA });
    expect(audit.after).toMatchObject({ newCase });
    // A equipe da Verax já é quem implementa: não pede a si mesma.
    await send(await sessionFor(null, 'admin_verax')).expect(403);
  });
});
