import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  type Role,
  wafBlockPreviewSchema,
  wafBlockSettingsSchema,
  wafVeraxBlockListSchema,
  wafVeraxBlockSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AuditService } from '../src/common/audit/audit.service.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { WafBlockSync } from '../src/waf-blocks/waf-block-job.js';
import { WafBlocksSync } from '../src/waf-blocks/waf-blocks-job.js';
import { awsError } from './inventory/fake-aws.js';
import { clockAt, FakeCredentials } from './inventory/fake-job.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import type { TestSession } from './support/tenant-isolation.js';
import { customerWaf, fakeWaf, ipSetRef } from './waf-blocks/fake-waf.js';
import { fakeBlocker, SET_IDS } from './waf-blocks/fake-blocker.js';

const MINUTE = 60_000;
const accountId = () => String(randomInt(100_000_000_000, 999_999_999_999));

/**
 * O bloqueio de IP no WAF com aprovação (degraus 1 e 2): a prévia com as travas, a aprovação (só administradores), a
 * escrita pela tarefa `waf-block` só nas listas da Verax (com o `LockToken` e a concorrência), o prazo, o "Desfazer" e o
 * "Desfazer tudo", a auditoria, os avisos e o isolamento entre clientes.
 */
describe('bloqueio no WAF com aprovação', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let accountA: { id: string; accountId: string };
  const sessions = new Map<string, TestSession & { userId: string }>();

  async function sessionFor(tenantId: string | null, role: Role) {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token, userId: user.id };
  }
  const get = (as: TestSession, path: string) =>
    request(app.getHttpServer()).get(path).set('Cookie', as.cookie);
  const write = (as: TestSession, method: 'post' | 'patch', path: string) => {
    const agent = request(app.getHttpServer());
    return agent[method](path)
      .set('Cookie', as.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', as.csrfToken);
  };
  const as = (name: string) => {
    const session = sessions.get(name);
    if (session === undefined) throw new Error(`sessão ausente: ${name}`);
    return session;
  };

  async function finding(
    tenantId: string,
    sourceIp: string | null,
    ruleId = '990405',
    account = '111111111111',
  ) {
    const row = await prisma.finding.create({
      data: {
        tenantId,
        accountId: account,
        source: 'wazuh',
        sourceEventId: `wafb-${randomInt(1e9, 9e9)}`,
        logSource: 'alb',
        occurredAt: new Date(),
        severity: 'high',
        ruleId,
        ruleLevel: 10,
        title: 'Força bruta numa rota de login',
        mitreTactics: [],
        mitreTechniques: [],
        sourceIp,
      },
      select: { id: true },
    });
    return row.id;
  }

  beforeAll(async () => {
    app = await createApp({ wafBlocking: { enabled: true, never: '192.0.2.250/32', maxEntries: 3 } });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (bloqueio)');
    tenantB = await createTenant(app, 'Cliente Demo B (bloqueio)');
    accountA = await prisma.cloudAccount.create({
      data: {
        tenantId: tenantA,
        provider: 'aws',
        accountId: accountId(),
        regions: ['us-east-1'],
        connection: 'connected',
        ingestFrom: new Date('2026-11-01T00:00:00.000Z'),
      },
      select: { id: true, accountId: true },
    });
    // O WAF do cliente, lido pela tarefa da etapa 1, com a regra da Verax (contando) depois da liberação do escritório.
    const scope = customerWaf();
    scope.webAcls[0]?.rules.push({
      Name: 'Verax-Bloqueio',
      Priority: 3,
      Action: { Count: {} },
      Statement: ipSetRef('us-east-1', 'verax-bloqueio-v4', SET_IDS.blockV4),
    });
    scope.ipSets.push({ name: 'verax-bloqueio-v4', id: SET_IDS.blockV4, addresses: [] });
    const read = fakeWaf({ scopes: { 'REGIONAL:us-east-1': scope } });
    await new WafBlocksSync(prisma, new FakeCredentials(), read.factory, {
      name: `wafb-read-${randomInt(1e6, 9e6)}`,
      tenantIds: [tenantA],
    }).runOnce();
    await prisma.wafBlocker.create({
      data: {
        tenantId: tenantA,
        cloudAccountId: accountA.id,
        state: 'ready',
        setsTag: `us-east-1 REGIONAL ${SET_IDS.blockV4} ${SET_IDS.blockV6} ${SET_IDS.challengeV4} ${SET_IDS.challengeV6}`,
        checkedAt: new Date(),
      },
    });
    sessions.set('adminA', await sessionFor(tenantA, 'admin_cliente'));
    sessions.set('analystA', await sessionFor(tenantA, 'analista_cliente'));
    sessions.set('adminB', await sessionFor(tenantB, 'admin_cliente'));
    const verax = await sessionFor(null, 'admin_verax');
    await write(verax, 'post', '/v1/session/tenant').send({ tenantId: tenantA }).expect(200);
    sessions.set('veraxA', verax);
  });

  afterAll(async () => {
    await app.close();
  });

  function worker(blocker: ReturnType<typeof fakeBlocker>, now: () => Date) {
    return new WafBlockSync(prisma, new FakeCredentials(), blocker.factory, app.get(AuditService), {
      now,
      maxEntries: 3,
      tenantIds: [tenantA, tenantB],
      name: `wafb-${randomInt(1e6, 9e6)}`,
    });
  }

  it('desligado para o cliente: o botão mostra a trava, e a aprovação é recusada', async () => {
    const id = await finding(tenantA, '198.51.100.50');
    const preview = wafBlockPreviewSchema.parse(
      (await get(as('adminA'), `/v1/findings/${id}/waf-block`).expect(200)).body,
    );
    expect(preview).toMatchObject({ available: true, canApprove: true, allowed: false });
    expect(preview.guards.find((guard) => guard.guard === 'tenant_enabled')?.ok).toBe(false);
    await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(422);
  });

  it('o interruptor do cliente: só administradores, com auditoria; o analista lê e não muda', async () => {
    await write(as('analystA'), 'patch', '/v1/waf-blocks/settings').send({ enabled: true }).expect(403);
    const response = await write(as('adminA'), 'patch', '/v1/waf-blocks/settings')
      .send({ enabled: true })
      .expect(200);
    const settings = wafBlockSettingsSchema.parse(response.body);
    expect(settings).toMatchObject({ nodeEnabled: true, tenantEnabled: true, maxEntries: 3 });
    const [account] = settings.accounts;
    expect(account).toMatchObject({ accountId: accountA.accountId, blocker: 'ready', region: 'us-east-1' });
    expect(account?.rules).toEqual([
      expect.objectContaining({
        ruleName: 'Verax-Bloqueio',
        step: 'count',
        allowRulesAfter: [],
        mode: 'block',
      }),
    ]);
    const entry = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] },
    });
    expect(entry).toMatchObject({ action: 'waf_block.settings', tenantId: tenantA, outcome: 'success' });
    // O cliente B não vê nada do A.
    const other = wafBlockSettingsSchema.parse(
      (await get(as('adminB'), '/v1/waf-blocks/settings').expect(200)).body,
    );
    expect(other).toMatchObject({ tenantEnabled: false, accounts: [] });
  });

  it('as travas: faixa, privado, liberação do cliente, "não bloquear", CDN, lista nunca, distribuído e já bloqueado', async () => {
    const cases: [string | null, string, string][] = [
      ['10.0.0.5', '990405', 'public_address'],
      ['100.64.1.1', '990405', 'public_address'],
      ['127.0.0.1', '990405', 'public_address'],
      ['fe80::1', '990405', 'public_address'],
      ['198.51.100.10', '990405', 'not_customer_allowed'],
      ['198.51.100.200', '990405', 'not_protected_list'],
      ['192.0.2.250', '990405', 'not_never_list'],
      ['198.51.100.60', '990407', 'single_ip_alert'],
    ];
    for (const [ip, rule, guard] of cases) {
      const id = await finding(tenantA, ip, rule);
      const preview = wafBlockPreviewSchema.parse(
        (await get(as('adminA'), `/v1/findings/${id}/waf-block`).expect(200)).body,
      );
      expect(preview.allowed, `${ip} ${guard}`).toBe(false);
      expect(preview.guards.find((item) => item.guard === guard)?.ok, `${ip} ${guard}`).toBe(false);
      await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(422);
    }
    // Distribuído sem IP: nem botão.
    const noIp = await finding(tenantA, null, '990407');
    const preview = wafBlockPreviewSchema.parse(
      (await get(as('adminA'), `/v1/findings/${noIp}/waf-block`).expect(200)).body,
    );
    expect(preview.available).toBe(false);
    // Já na lista de bloqueio do cliente: mostra a lista e não age.
    const blocked = await finding(tenantA, '192.0.2.10');
    const already = wafBlockPreviewSchema.parse(
      (await get(as('adminA'), `/v1/findings/${blocked}/waf-block`).expect(200)).body,
    );
    expect(already.alreadyBlockedBy).toMatchObject({ listName: 'BloquerAuto' });
    await write(as('adminA'), 'post', `/v1/findings/${blocked}/waf-block`).send({}).expect(409);
  });

  it('o IP compartilhado pede a confirmação explícita e fica em 15 min', async () => {
    const ip = '198.51.100.77';
    for (const user of ['ana', 'bruno', 'carla']) {
      await prisma.finding.create({
        data: {
          tenantId: tenantA,
          accountId: '111111111111',
          source: 'wazuh',
          sourceEventId: `wafb-shared-${user}-${randomInt(1e9, 9e9)}`,
          logSource: 'cloudtrail',
          occurredAt: new Date(),
          severity: 'low',
          ruleId: '80253',
          ruleLevel: 3,
          title: 'Login no console',
          mitreTactics: [],
          mitreTechniques: [],
          sourceIp: ip,
          actorUser: `${user}@cliente-demo-a.example`,
        },
      });
    }
    const id = await finding(tenantA, ip);
    const preview = wafBlockPreviewSchema.parse(
      (await get(as('adminA'), `/v1/findings/${id}/waf-block`).expect(200)).body,
    );
    expect(preview.shared.suspected).toBe(true);
    expect(preview.durationMinutes).toBe(15);
    expect(preview.allowed).toBe(false);
    await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(422);
    const created = wafVeraxBlockSchema.parse(
      (
        await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`)
          .send({ confirmShared: true })
          .expect(201)
      ).body,
    );
    expect(created).toMatchObject({ ip, state: 'pending', durationMinutes: 15, sharedConfirmed: true });
    await write(as('adminA'), 'post', `/v1/waf-blocks/verax/${created.id}/undo`).send({}).expect(201);
  });

  it('aprovar, escrever só na lista da Verax com o LockToken, vencer e desfazer, com auditoria e aviso', async () => {
    const clock = clockAt(new Date());
    const blocker = fakeBlocker();
    const id = await finding(tenantA, '198.51.100.5');
    // O analista não aprova.
    await write(as('analystA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(403);
    const response = await write(as('veraxA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(201);
    const created = wafVeraxBlockSchema.parse(response.body);
    expect(created).toMatchObject({
      ip: '198.51.100.5',
      state: 'pending',
      durationMinutes: 15,
      findingId: id,
    });
    const approval = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] },
    });
    expect(approval).toMatchObject({
      action: 'waf_block.approve',
      resourceType: 'finding',
      resourceId: id,
      tenantId: tenantA,
    });
    // De novo: já está na lista da Verax.
    await write(as('veraxA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(409);

    // Outra escrita no meio (o LockToken vence uma vez): nada se perde.
    blocker.conflictOnce('verax-bloqueio-v4', '198.51.100.99/32');
    const report = await worker(blocker, clock.now).runOnce();
    expect(report).toMatchObject({ applied: 1, conflicts: 1 });
    expect(blocker.addresses('verax-bloqueio-v4')).toEqual(['198.51.100.5/32', '198.51.100.99/32']);
    // Só GetIPSet e UpdateIPSet, só nas listas da Verax, e o GetRole da etiqueta.
    expect(new Set(blocker.calls.map((call) => call.command))).toEqual(
      new Set(['GetIPSetCommand', 'UpdateIPSetCommand']),
    );
    expect(blocker.calls.every((call) => String(call.input['Name']).startsWith('verax-'))).toBe(true);
    const row = await prisma.wafBlock.findUniqueOrThrow({ where: { id: created.id } });
    expect(row).toMatchObject({ state: 'active' });
    const notice = await prisma.notification.findFirst({
      where: { tenantId: tenantA, kind: 'waf_block_applied' },
    });
    expect(notice).not.toBeNull();

    // Alguém apagou a entrada da lista à mão (ou a pilha foi atualizada): a conferência põe de volta.
    blocker.set('verax-bloqueio-v4', ['198.51.100.99/32']);
    expect(await worker(blocker, clock.now).runOnce()).toMatchObject({ reapplied: 1 });
    expect(blocker.addresses('verax-bloqueio-v4')).toContain('198.51.100.5/32');

    // O prazo vence: sai da lista, e a entrada de outra escrita fica.
    clock.advance(16 * MINUTE);
    expect(await worker(blocker, clock.now).runOnce()).toMatchObject({ removed: 1 });
    expect(blocker.addresses('verax-bloqueio-v4')).toEqual(['198.51.100.99/32']);
    expect(await prisma.wafBlock.findUniqueOrThrow({ where: { id: created.id } })).toMatchObject({
      state: 'removed',
      removalReason: 'expired',
    });

    // A segunda vez do mesmo IP: 1 h.
    const again = wafVeraxBlockSchema.parse(
      (await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(201)).body,
    );
    expect(again.durationMinutes).toBe(60);
    await worker(blocker, clock.now).runOnce();
    // Desfazer: sai da lista na volta seguinte.
    await write(as('analystA'), 'post', `/v1/waf-blocks/verax/${again.id}/undo`).send({}).expect(403);
    await write(as('adminB'), 'post', `/v1/waf-blocks/verax/${again.id}/undo`).send({}).expect(404);
    const undone = wafVeraxBlockSchema.parse(
      (await write(as('adminA'), 'post', `/v1/waf-blocks/verax/${again.id}/undo`).send({}).expect(201)).body,
    );
    expect(undone.state).toBe('removing');
    await worker(blocker, clock.now).runOnce();
    expect(blocker.addresses('verax-bloqueio-v4')).toEqual(['198.51.100.99/32']);
    const trail = await prisma.auditLog.findMany({
      where: { tenantId: tenantA, action: { startsWith: 'waf_block.' } },
      select: { action: true },
    });
    expect(new Set(trail.map((item) => item.action))).toEqual(
      new Set([
        'waf_block.settings',
        'waf_block.approve',
        'waf_block.applied',
        'waf_block.expired',
        'waf_block.undo',
        'waf_block.removed',
      ]),
    );
  });

  it('o teto da lista da Verax e "Desfazer tudo"', async () => {
    const clock = clockAt(new Date());
    const blocker = fakeBlocker();
    const ids: string[] = [];
    for (const ip of ['198.51.100.21', '198.51.100.22', '198.51.100.23']) {
      const id = await finding(tenantA, ip);
      ids.push(
        wafVeraxBlockSchema.parse(
          (await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(201)).body,
        ).id,
      );
    }
    const fourth = await finding(tenantA, '198.51.100.24');
    const full = wafBlockPreviewSchema.parse(
      (await get(as('adminA'), `/v1/findings/${fourth}/waf-block`).expect(200)).body,
    );
    expect(full.guards.find((guard) => guard.guard === 'capacity')).toMatchObject({ ok: false });
    await write(as('adminA'), 'post', `/v1/findings/${fourth}/waf-block`).send({}).expect(422);
    await worker(blocker, clock.now).runOnce();
    expect(blocker.addresses('verax-bloqueio-v4')).toHaveLength(3);
    const all = await write(as('adminA'), 'post', '/v1/waf-blocks/verax/undo-all').send({}).expect(201);
    expect(all.body).toEqual({ removing: 3, canceled: 0 });
    await worker(blocker, clock.now).runOnce();
    expect(blocker.addresses('verax-bloqueio-v4')).toEqual([]);
    const list = wafVeraxBlockListSchema.parse(
      (await get(as('adminA'), '/v1/waf-blocks/verax?state=closed').expect(200)).body,
    );
    expect(
      list.items.filter((item) => ids.includes(item.id)).every((item) => item.removalReason === 'undo_all'),
    ).toBe(true);
    // O cliente B não vê as entradas do A.
    const other = wafVeraxBlockListSchema.parse(
      (await get(as('adminB'), '/v1/waf-blocks/verax?state=closed').expect(200)).body,
    );
    expect(other.items).toEqual([]);
  });

  it('a escrita que falha 5 vezes vira falha, e nada fica na lista', async () => {
    const clock = clockAt(new Date());
    const blocker = fakeBlocker({ updateError: awsError('WAFInternalErrorException', 500) });
    const id = await finding(tenantA, '198.51.100.31');
    const created = wafVeraxBlockSchema.parse(
      (await write(as('adminA'), 'post', `/v1/findings/${id}/waf-block`).send({}).expect(201)).body,
    );
    for (let i = 0; i < 5; i += 1) await worker(blocker, clock.now).runOnce();
    expect(await prisma.wafBlock.findUniqueOrThrow({ where: { id: created.id } })).toMatchObject({
      state: 'failed',
      lastError: 'WAFInternalErrorException',
      attempts: 5,
    });
    expect(blocker.addresses('verax-bloqueio-v4')).toEqual([]);
    expect(
      await prisma.notification.findFirst({ where: { tenantId: tenantA, kind: 'waf_block_failed' } }),
    ).not.toBeNull();
  });
});
