import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  DETECTION_LISTS_LIMIT,
  DETECTION_RULES_LIMIT,
  detectionListEntriesSchema,
  detectionListListSchema,
  detectionListSchema,
  detectionRuleListSchema,
  detectionRuleSchema,
  type Role,
  ROLES,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';

const HOUR = 60 * 60 * 1000;

const routeSpec = (overrides: Record<string, unknown> = {}) => ({
  specVersion: 1,
  sourceId: null,
  host: null,
  path: '/api/v2/lookup',
  methods: ['GET'],
  statusClasses: [],
  userAgents: ['script'],
  key: 'client',
  threshold: 300,
  windowMinutes: 1,
  allowListIds: [],
  ...overrides,
});

/**
 * As regras de detecção por cliente (`/v1/detection-rules` e `/v1/detection-lists`): só a equipe da Verax cadastra, com
 * o cliente escolhido; os administradores do cliente leem; ninguém alcança o que é de outro cliente.
 */
describe('regras de detecção por cliente: o cadastro', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let verax: TestSession & { userId: string };
  let veraxB: TestSession & { userId: string };
  let adminA: TestSession & { userId: string };
  const sessions = new Map<Role, TestSession & { userId: string }>();

  async function sessionFor(tenantId: string | null, role: Role) {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token, userId: user.id };
  }
  const get = (as: TestSession, path: string) =>
    request(app.getHttpServer()).get(path).set('Cookie', as.cookie);
  const write = (as: TestSession, method: 'post' | 'patch' | 'delete', path: string) => {
    const agent = request(app.getHttpServer());
    return agent[method](path)
      .set('Cookie', as.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', as.csrfToken);
  };
  const entryOf = (response: request.Response) =>
    prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } });

  async function newList(as: TestSession, body: Record<string, unknown> = {}) {
    const response = await write(as, 'post', '/v1/detection-lists')
      .send({ name: `Lista ${randomInt(1e6, 9e6)}`, kind: 'ip_cidr', purpose: 'ioc', ...body })
      .expect(201);
    return detectionListSchema.parse(response.body);
  }
  async function newRule(as: TestSession, body: Record<string, unknown> = {}) {
    const response = await write(as, 'post', '/v1/detection-rules')
      .send({ kind: 'route_rate', name: 'Consulta pública', level: 10, spec: routeSpec(), ...body })
      .expect(201);
    return detectionRuleSchema.parse(response.body);
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (regras)');
    tenantB = await createTenant(app, 'Cliente Demo B (regras)');
    verax = await sessionFor(null, 'admin_verax');
    await write(verax, 'post', '/v1/session/tenant').send({ tenantId: tenantA }).expect(200);
    veraxB = await sessionFor(null, 'admin_verax');
    await write(veraxB, 'post', '/v1/session/tenant').send({ tenantId: tenantB }).expect(200);
    adminA = await sessionFor(tenantA, 'admin_cliente');
    sessions.set('admin_verax', verax);
    sessions.set('admin_cliente', adminA);
    sessions.set('analista_cliente', await sessionFor(tenantA, 'analista_cliente'));
    sessions.set('leitura', await sessionFor(tenantA, 'leitura'));
  });

  afterAll(async () => {
    await app.close();
  });

  it('a regra nova observa por 24 h; a alteração muda o que veio, e tudo entra na trilha do cliente', async () => {
    const before = Date.now();
    const created = await newRule(verax, { mitre: 'T1499.002' });
    expect(created).toMatchObject({
      kind: 'route_rate',
      level: 10,
      mitre: 'T1499.002',
      mode: 'alert',
      observing: true,
      enabled: true,
      matchCount: 0,
      lastMatchAt: null,
      createdBy: verax.userId,
    });
    const until = new Date(created.observeUntil ?? 0).getTime();
    expect(until).toBeGreaterThanOrEqual(before + 24 * HOUR);
    expect(until).toBeLessThanOrEqual(Date.now() + 24 * HOUR);

    const response = await write(verax, 'patch', `/v1/detection-rules/${created.id}`)
      .send({ observeHours: 0, spec: routeSpec({ path: '/api/*/lookup', threshold: 120 }), enabled: false })
      .expect(200);
    const updated = detectionRuleSchema.parse(response.body);
    expect(updated).toMatchObject({ observing: false, observeUntil: null, enabled: false });
    expect(updated.spec).toMatchObject({ path: '/api/*/lookup', threshold: 120 });
    expect(await entryOf(response)).toMatchObject({
      action: 'detection_rule.update',
      resourceType: 'tenant',
      resourceId: tenantA,
      tenantId: tenantA,
      outcome: 'success',
      actorId: verax.userId,
    });
    const listed = detectionRuleListSchema.parse((await get(adminA, '/v1/detection-rules').expect(200)).body);
    expect(listed.items.find((rule) => rule.id === created.id)).toEqual(updated);

    // A configuração de outro tipo não entra.
    const mismatch = await write(verax, 'patch', `/v1/detection-rules/${created.id}`)
      .send({ spec: { specVersion: 1, listIds: [randomUUID()], albTraffic: true, findings: true } })
      .expect(400);
    expect(mismatch.body).toMatchObject({ code: 'DETECTION_KIND_MISMATCH' });
    const removed = await write(verax, 'delete', `/v1/detection-rules/${created.id}`).expect(204);
    expect(await entryOf(removed)).toMatchObject({ action: 'detection_rule.delete', tenantId: tenantA });
    expect(await prisma.detectionRule.count({ where: { id: created.id } })).toBe(0);
  });

  it('as listas: valores normalizados, repetidos ficam como estavam, o inválido diz a posição; a usada não sai', async () => {
    const list = await newList(verax, { description: 'Endereços do incidente' });
    const added = await write(verax, 'post', `/v1/detection-lists/${list.id}/entries`)
      .send({
        entries: [
          { value: ' 198.51.100.7 ', note: 'Origem da força bruta' },
          { value: '198.51.100.7/32' },
          { value: '2001:DB8::1' },
          { value: '192.0.2.0/24', expiresAt: new Date(Date.now() + 30 * 24 * HOUR).toISOString() },
        ],
      })
      .expect(200);
    expect(added.body).toEqual({ added: 3, duplicates: 1 });
    expect(await entryOf(added)).toMatchObject({ action: 'detection_list.entries_add', tenantId: tenantA });
    const again = await write(verax, 'post', `/v1/detection-lists/${list.id}/entries`)
      .send({ entries: [{ value: '198.51.100.7' }] })
      .expect(200);
    expect(again.body).toEqual({ added: 0, duplicates: 1 });
    const invalid = await write(verax, 'post', `/v1/detection-lists/${list.id}/entries`)
      .send({ entries: [{ value: '198.51.100.8' }, { value: '10.0.0.1/24' }] })
      .expect(400);
    expect(invalid.body).toMatchObject({ code: 'DETECTION_ENTRY_INVALID', details: { position: 2 } });
    const tooLong = await write(verax, 'post', `/v1/detection-lists/${list.id}/entries`)
      .send({
        entries: [{ value: '198.51.100.9', expiresAt: new Date(Date.now() + 400 * 24 * HOUR).toISOString() }],
      })
      .expect(400);
    expect(tooLong.body).toMatchObject({ code: 'DETECTION_ENTRY_INVALID' });

    const page = detectionListEntriesSchema.parse(
      (await get(adminA, `/v1/detection-lists/${list.id}/entries?pageSize=2`).expect(200)).body,
    );
    expect(page).toMatchObject({ total: 3, pageSize: 2 });
    const all = detectionListEntriesSchema.parse(
      (await get(adminA, `/v1/detection-lists/${list.id}/entries`).expect(200)).body,
    );
    expect(all.items.map((entry) => entry.value).sort()).toEqual([
      '192.0.2.0/24',
      '198.51.100.7/32',
      '2001:db8::1/128',
    ]);
    expect(all.items.find((entry) => entry.value === '198.51.100.7/32')).toMatchObject({
      note: 'Origem da força bruta',
      active: true,
    });

    // A regra só aceita a lista do tipo e da finalidade dela.
    const wrong = await write(verax, 'post', '/v1/detection-rules')
      .send({ kind: 'route_rate', name: 'Isenta', level: 7, spec: routeSpec({ allowListIds: [list.id] }) })
      .expect(400);
    expect(wrong.body).toMatchObject({ code: 'DETECTION_LIST_INVALID' });
    const rule = await newRule(verax, {
      kind: 'ioc_match',
      name: 'IOCs do incidente',
      level: 12,
      spec: { specVersion: 1, listIds: [list.id], albTraffic: true, findings: true },
    });
    const inUse = await write(verax, 'delete', `/v1/detection-lists/${list.id}`).expect(409);
    expect(inUse.body).toMatchObject({ code: 'DETECTION_LIST_IN_USE' });
    await write(verax, 'delete', `/v1/detection-rules/${rule.id}`).expect(204);
    const [entry] = all.items;
    await write(verax, 'delete', `/v1/detection-lists/${list.id}/entries/${entry?.id ?? ''}`).expect(204);
    await write(verax, 'delete', `/v1/detection-lists/${list.id}`).expect(204);
    expect(await prisma.detectionListEntry.count({ where: { listId: list.id } })).toBe(0);
  });

  it('o balanceador da regra é do cliente; os tetos de regras e de listas valem', async () => {
    const elsewhere = await prisma.cloudAccount.create({
      data: {
        tenantId: tenantB,
        provider: 'aws',
        accountId: String(randomInt(1e11, 9e11)),
        regions: ['sa-east-1'],
      },
      select: { id: true },
    });
    const foreign = await prisma.awsSource.create({
      data: {
        tenantId: tenantB,
        cloudAccountId: elsewhere.id,
        kind: 'elb_logs',
        region: 'sa-east-1',
        resourceId: `alb-${randomInt(1e6, 9e6)}`,
        name: 'alb',
        method: 's3',
        availability: 'available',
        state: 'available',
      },
      select: { id: true },
    });
    const refused = await write(verax, 'post', '/v1/detection-rules')
      .send({ kind: 'route_rate', name: 'Outro', level: 7, spec: routeSpec({ sourceId: foreign.id }) })
      .expect(400);
    expect(refused.body).toMatchObject({ code: 'DETECTION_SOURCE_INVALID' });

    const tenant = await createTenant(app, 'Cliente Demo C (tetos)');
    const full = await sessionFor(null, 'admin_verax');
    await write(full, 'post', '/v1/session/tenant').send({ tenantId: tenant }).expect(200);
    await prisma.detectionRule.createMany({
      data: Array.from({ length: DETECTION_RULES_LIMIT }, (_, i) => ({
        tenantId: tenant,
        kind: 'route_rate',
        name: `Regra ${i}`,
        spec: routeSpec(),
        level: 7,
      })),
    });
    const rules = await write(full, 'post', '/v1/detection-rules')
      .send({ kind: 'route_rate', name: 'Uma a mais', level: 7, spec: routeSpec() })
      .expect(409);
    expect(rules.body).toMatchObject({ code: 'DETECTION_RULE_LIMIT_REACHED' });
    await prisma.detectionList.createMany({
      data: Array.from({ length: DETECTION_LISTS_LIMIT }, (_, i) => ({
        tenantId: tenant,
        name: `Lista ${i}`,
        kind: 'ip_cidr',
        purpose: 'ioc',
      })),
    });
    const lists = await write(full, 'post', '/v1/detection-lists')
      .send({ name: 'Uma a mais', kind: 'domain', purpose: 'ioc' })
      .expect(409);
    expect(lists.body).toMatchObject({ code: 'DETECTION_LIST_LIMIT_REACHED' });
  });

  describe('quem pode o quê', () => {
    interface Call {
      name: string;
      method: 'get' | 'post' | 'patch' | 'delete';
      path: string;
      body?: object;
      ok: number;
    }
    /** Todas as rotas, com recursos novos a cada vez, criados pela equipe da Verax no cliente dado. */
    async function calls(as: TestSession): Promise<Call[]> {
      const list = await newList(as);
      const spare = await newList(as);
      const entries = await write(as, 'post', `/v1/detection-lists/${list.id}/entries`)
        .send({ entries: [{ value: `198.51.100.${randomInt(1, 250)}` }] })
        .expect(200);
      expect(entries.body).toMatchObject({ added: 1 });
      const [entry] = detectionListEntriesSchema.parse(
        (await get(as, `/v1/detection-lists/${list.id}/entries`).expect(200)).body,
      ).items;
      const rule = await newRule(as);
      const doomed = await newRule(as);
      return [
        { name: 'ler as regras', method: 'get', path: '/v1/detection-rules', ok: 200 },
        { name: 'ler as listas', method: 'get', path: '/v1/detection-lists', ok: 200 },
        { name: 'ler os valores', method: 'get', path: `/v1/detection-lists/${list.id}/entries`, ok: 200 },
        {
          name: 'criar regra',
          method: 'post',
          path: '/v1/detection-rules',
          body: { kind: 'route_rate', name: 'Nova', level: 7, spec: routeSpec() },
          ok: 201,
        },
        {
          name: 'alterar regra',
          method: 'patch',
          path: `/v1/detection-rules/${rule.id}`,
          body: { level: 8 },
          ok: 200,
        },
        { name: 'apagar regra', method: 'delete', path: `/v1/detection-rules/${doomed.id}`, ok: 204 },
        {
          name: 'criar lista',
          method: 'post',
          path: '/v1/detection-lists',
          body: { name: 'Nova', kind: 'domain', purpose: 'ioc' },
          ok: 201,
        },
        {
          name: 'alterar lista',
          method: 'patch',
          path: `/v1/detection-lists/${list.id}`,
          body: { name: 'Outra' },
          ok: 200,
        },
        {
          name: 'incluir valores',
          method: 'post',
          path: `/v1/detection-lists/${list.id}/entries`,
          body: { entries: [{ value: '192.0.2.1' }] },
          ok: 200,
        },
        {
          name: 'tirar valor',
          method: 'delete',
          path: `/v1/detection-lists/${list.id}/entries/${entry?.id ?? ''}`,
          ok: 204,
        },
        { name: 'apagar lista', method: 'delete', path: `/v1/detection-lists/${spare.id}`, ok: 204 },
      ];
    }
    const run = (as: TestSession, call: Call) =>
      call.method === 'get'
        ? get(as, call.path)
        : call.body === undefined
          ? write(as, call.method, call.path)
          : write(as, call.method, call.path).send(call.body);

    it.each(ROLES)('%s: os administradores leem, só a equipe da Verax cadastra', async (role) => {
      const reader = role === 'admin_cliente' || role === 'admin_verax';
      for (const call of await calls(verax)) {
        const response = await run(sessions.get(role) as TestSession, call);
        const expected =
          call.method === 'get' ? (reader ? call.ok : 403) : role === 'admin_verax' ? call.ok : 403;
        expect(response.status, call.name).toBe(expected);
        if (call.method === 'get') continue;
        expect(await entryOf(response), call.name).toMatchObject({
          outcome: role === 'admin_verax' ? 'success' : 'denied',
          tenantId: tenantA,
        });
      }
    });

    it('A não lê nem altera nada de B, em rota nenhuma', async () => {
      const ofB = await calls(veraxB);
      const snapshot = async () =>
        JSON.stringify(
          await Promise.all([
            prisma.detectionRule.findMany({ where: { tenantId: tenantB }, orderBy: { id: 'asc' } }),
            prisma.detectionList.findMany({ where: { tenantId: tenantB }, orderBy: { id: 'asc' } }),
            prisma.detectionListEntry.findMany({ where: { tenantId: tenantB }, orderBy: { id: 'asc' } }),
          ]),
        );
      const before = await snapshot();
      const ids = [...before.matchAll(/"id":"([0-9a-f-]{36})"/g)].map((match) => match[1] ?? '');
      expect(ids.length).toBeGreaterThan(4);
      for (const as of [verax, adminA]) {
        for (const call of ofB) {
          // As listagens de B, lidas por A, não trazem nada de B; o que é de B pelo id é 404.
          if (call.path === '/v1/detection-rules' || call.path === '/v1/detection-lists') {
            if (call.method !== 'get') continue;
            const text = JSON.stringify((await run(as, call)).body);
            for (const id of ids) expect(text, call.name).not.toContain(id);
            continue;
          }
          const response = await run(as, call);
          expect(response.status, call.name).toBe(as === adminA && call.method !== 'get' ? 403 : 404);
        }
      }
      expect(await snapshot()).toBe(before);
    });

    it('a equipe da Verax sem cliente escolhido não lê nada (409), e ninguém sem sessão (401)', async () => {
      const lost = await sessionFor(null, 'admin_verax');
      for (const path of ['/v1/detection-rules', '/v1/detection-lists']) {
        expect((await get(lost, path).expect(409)).body).toMatchObject({ code: 'TENANT_REQUIRED' });
        await request(app.getHttpServer()).get(path).expect(401);
      }
      await write(lost, 'post', '/v1/detection-lists')
        .send({ name: 'X', kind: 'ip_cidr', purpose: 'ioc' })
        .expect(409);
    });

    it('identificador fora do formato, campo a mais e regex: 400', async () => {
      await get(adminA, '/v1/detection-lists/lista/entries').expect(400);
      await write(verax, 'post', '/v1/detection-rules')
        .send({ kind: 'route_rate', name: 'X', level: 7, spec: routeSpec({ regex: '.*' }) })
        .expect(400);
      await write(verax, 'post', '/v1/detection-rules')
        .send({ kind: 'route_rate', name: 'X', level: 7, spec: routeSpec(), tenantId: tenantB })
        .expect(400);
      await write(verax, 'post', '/v1/detection-rules')
        .send({ kind: 'route_rate', name: 'X', level: 13, spec: routeSpec() })
        .expect(400);
      expect(
        detectionListListSchema.parse((await get(adminA, '/v1/detection-lists').expect(200)).body).limit,
      ).toBe(DETECTION_LISTS_LIMIT);
    });
  });
});
