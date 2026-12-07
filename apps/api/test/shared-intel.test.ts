import 'reflect-metadata';
import { randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  type NodeSyncRequest,
  nodeSyncRequestSchema,
  resolvePlan,
  type Role,
  type SharedIntelSignedList,
  sharedIntelStatusSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';
import type { FindingDraft } from '../src/alerts/finding-draft.js';
import { FindingStore } from '../src/alerts/finding-store.js';
import { ControlPlaneNodeKey } from '../src/common/config/control-plane-sync.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { SyncLogger } from '../src/control-plane-sync/apply-source.js';
import {
  ControlPlaneSync,
  type ControlPlaneSyncOptions,
} from '../src/control-plane-sync/control-plane-sync.js';
import { IocWatch } from '../src/detection-rules/ioc-findings.js';
import { IpIndex } from '../src/detection-rules/ip-index.js';
import { fixedTenantPlans } from '../src/plan/tenant-plan.js';
import { confirmedIndicators } from '../src/shared-intel/indicators.js';
import { ManagedListSource } from '../src/shared-intel/managed-list.js';
import { createSignedInUser, createTenant } from './support/auth-helpers.js';
import { ControlPlaneSyncRowLock } from './support/control-plane-sync-lock.js';
import { createApp } from './support/create-app.js';
import { sharedEntry, signedList, testSigningKey } from './support/shared-intel.js';
import { times } from './support/alb-lines.js';
import { deliver } from './support/fake-alb-s3.js';
import { MINUTE, NOON, webLogsHarness } from './support/web-logs-harness.js';

/**
 * Inteligência compartilhada no nó: o que sai (os indicadores dos alertas confirmados num incidente, sem nada do cliente),
 * a lista gerenciada que chega (conferida pela chave fixada) e o que ela faz (990603 no tráfego do balanceador, 990604 e o
 * sinal na severidade nos outros alertas), a sincronização com o plano de controle e a situação no painel.
 *
 * Dados fictícios: IPs das faixas de documentação (RFC 5737 e RFC 3849), conta 111111111111, chave gerada no teste.
 */

const DAY = 24 * 60 * MINUTE;
const ATTACKER = '203.0.113.7';

describe('inteligência compartilhada no nó', () => {
  let prisma: PrismaService;
  let h: ReturnType<typeof webLogsHarness>;
  const rowLock = new ControlPlaneSyncRowLock(inject('testDatabaseUrl'));

  beforeAll(() => {
    prisma = new PrismaService({ DATABASE_URL: inject('testDatabaseUrl') });
    h = webLogsHarness(prisma);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  /** A lista gerenciada de mentira: os endereços dados valem para qualquer cliente. */
  const sharedOf = (values: string[]) => {
    const index = new IpIndex();
    for (const value of values) index.add(value);
    return { forTenant: () => Promise.resolve({ index }) };
  };

  const draftOf = (tenantId: string, ip: string, extra: Partial<FindingDraft> = {}): FindingDraft => ({
    tenantId,
    accountId: '111111111111',
    source: 'wazuh',
    sourceEventId: `wazuh/111111111111/cloudtrail:${randomUUID()}:80254`,
    rawEventId: '1793527200.000001',
    occurredAt: new Date(NOON).toISOString(),
    severity: 'low',
    ruleId: '80254',
    ruleLevel: 5,
    title: 'Login no console com falha',
    logSource: 'cloudtrail',
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    resource: null,
    actorUser: 'dev',
    actorType: 'IAMUser',
    accessKeyId: null,
    sourceIp: ip,
    mitreTactics: [],
    mitreTechniques: [],
    ...extra,
  });

  describe('a lista gerenciada nos alertas', () => {
    it('o alerta de um indicador ganha o 990604 (alto) e sobe um degrau pelo sinal; outro endereço, nada', async () => {
      const tenantId = await h.newTenant('compartilhada nos alertas');
      const store = new FindingStore(prisma, undefined, {
        iocs: new IocWatch(prisma, { shared: sharedOf([`${ATTACKER}/32`]) }),
        baseline: null,
      });
      const now = new Date(NOON);
      expect(await store.persist(draftOf(tenantId, ATTACKER), null, now)).toBe('created');
      expect(await store.persist(draftOf(tenantId, '198.51.100.9'), null, now)).toBe('created');
      const rows = await prisma.finding.findMany({
        where: { tenantId },
        orderBy: [{ ruleId: 'asc' }, { createdAt: 'asc' }],
      });
      const companions = rows.filter((row) => row.ruleId === '990604');
      expect(companions).toHaveLength(1);
      expect(companions[0]).toMatchObject({
        severity: 'high',
        ruleLevel: 10,
        title: 'Indicador visto em outro cliente da Verax, em outro alerta',
        resource: 'detection:verax-shared-intel',
        logSource: 'cloudtrail',
        sourceIp: ATTACKER,
        eventName: 'Proteção compartilhada da Verax (alerta da regra 80254)',
        mitreTechniques: [],
      });
      const [raised, plain] = rows.filter((row) => row.ruleId === '80254');
      expect(raised).toMatchObject({ sourceIp: ATTACKER, severity: 'medium', baseSeverity: 'low' });
      expect(raised?.severityReasons).toEqual([
        expect.objectContaining({ code: 'ip_seen_elsewhere', direction: 'up' }),
      ]);
      expect(plain).toMatchObject({ sourceIp: '198.51.100.9', severity: 'low', severityReasons: null });
      // A lista gerenciada não tem linha de regra: nenhuma contagem foi tentada.
      expect(await prisma.detectionRule.count({ where: { tenantId } })).toBe(0);
    });

    it('no tráfego do balanceador, um pedido do indicador vira o 990603 (médio); a fonte confiável cala', async () => {
      // O 203.0.113.0/24 é de CDN nos testes do balanceador (`TEST_RANGES`): aqui, outras faixas de documentação.
      const site = await h.newSite('compartilhada no alb');
      const iocs = new IocWatch(prisma, { shared: sharedOf(['198.51.100.7/32', '192.0.2.66/32']) });
      await prisma.webTrustedSource.create({
        data: {
          tenantId: site.tenantId,
          sourceId: site.sourceId,
          cidr: '192.0.2.0/24',
          kind: 'pentest',
          reason: 'Pentest contratado',
          expiresAt: new Date(NOON + 30 * DAY),
        },
      });
      const { task, s3 } = h.newTask([site.tenantId], { iocs });
      const line = (client: string) =>
        times(1, (i) => ({
          client,
          method: 'GET',
          path: `/inicio?i=${i}`,
          status: 200,
          userAgent: 'Mozilla/5.0',
          time: NOON - 2 * MINUTE,
        }));
      deliver(s3, site.balancer, NOON, [
        ...line('198.51.100.7'),
        ...line('192.0.2.66'),
        ...line('198.51.100.99'),
      ]);
      await task.runOnce();
      const found = (await h.findings(site)).filter((finding) => finding.ruleId === '990603');
      expect(found).toHaveLength(1);
      expect(found[0]).toMatchObject({
        severity: 'medium',
        title: 'Indicador visto em outro cliente da Verax, no tráfego do balanceador',
        resource: 'detection:verax-shared-intel',
        sourceIp: '198.51.100.7',
      });
    });
  });

  describe('o que sai do nó', () => {
    it('só os alertas confirmados num incidente, sem os fechados como não-ataque, as faixas reservadas e as isenções', async () => {
      const tenantId = await h.newTenant('indicadores confirmados');
      const now = new Date();
      const incident = await prisma.incident.create({
        data: {
          tenantId,
          severity: 'high',
          riskScore: 70,
          findingCount: 1,
          firstSeenAt: now,
          lastSeenAt: now,
        },
        select: { id: true },
      });
      const allow = await prisma.detectionList.create({
        data: { tenantId, name: 'Parceiros', kind: 'ip_cidr', purpose: 'allow' },
        select: { id: true },
      });
      await prisma.detectionListEntry.create({
        data: { tenantId, listId: allow.id, value: '192.0.2.0/24' },
      });
      let n = 0;
      const finding = (ip: string | null, data: Record<string, unknown> = {}) => {
        n += 1;
        return prisma.finding.create({
          data: {
            tenantId,
            accountId: '111111111111',
            source: 'wazuh',
            sourceEventId: `wazuh/111111111111/cloudtrail:${randomUUID()}:${n}`,
            logSource: 'cloudtrail',
            occurredAt: new Date(now.getTime() - DAY),
            severity: 'high',
            ruleId: '80254',
            ruleLevel: 10,
            title: 'Login no console com falha',
            sourceIp: ip,
            incidentId: incident.id,
            actorUser: 'arn:aws:iam::111111111111:user/dev',
            ...data,
          },
        });
      };
      await finding(ATTACKER);
      await finding(ATTACKER, { occurredAt: new Date(now.getTime() - 5 * DAY) });
      // Do balanceador: as famílias de ferramenta da evidência (só as de ataque) vão junto.
      const web = await finding('198.51.100.70', { logSource: 'alb', source: 'aws', ruleId: '990403' });
      await prisma.findingEvidence.create({
        data: {
          findingId: web.id,
          tenantId,
          version: 1,
          data: { version: 1, userAgents: { families: ['nuclei', 'curl', 'sqlmap'], sample: null } },
          firstSeenAt: now,
          lastSeenAt: now,
        },
      });
      await finding('2001:db8:1:2::99', { status: 'resolved', closeReason: 'contained' });
      await finding('198.51.100.1', { status: 'resolved', closeReason: 'false_positive' });
      await finding('198.51.100.2', { incidentId: null });
      await finding('198.51.100.3', { status: 'legitimate', closeReason: 'expected' });
      await finding('198.51.100.4', { occurredAt: new Date(now.getTime() - 40 * DAY) });
      await finding('198.51.100.5', { ruleId: '990604', ruleLevel: 10 });
      await finding('198.51.100.6', { logSource: 'inspector' });
      await finding('10.1.2.3');
      await finding('100.64.0.9');
      await finding('192.0.2.77');
      await finding(null);

      const indicators = await confirmedIndicators(prisma, tenantId, now);
      const day = (offset: number) => new Date(now.getTime() - offset * DAY).toISOString().slice(0, 10);
      expect(indicators).toEqual(
        expect.arrayContaining([
          { kind: 'ip', value: `${ATTACKER}/32`, tools: [], firstSeen: day(5), lastSeen: day(1) },
          { kind: 'ip', value: '2001:db8:1:2::/64', tools: [], firstSeen: day(1), lastSeen: day(1) },
          {
            kind: 'ip',
            value: '198.51.100.70/32',
            tools: ['nuclei', 'sqlmap'],
            firstSeen: day(1),
            lastSeen: day(1),
          },
        ]),
      );
      expect(indicators).toHaveLength(3);
      // Nada do cliente: nem conta, usuário, o id dele ou o do incidente.
      const text = JSON.stringify(indicators);
      for (const secret of [tenantId, incident.id, '111111111111', 'arn:aws'])
        expect(text).not.toContain(secret);
    });
  });

  describe('a lista guardada no nó', () => {
    const key = testSigningKey();

    beforeEach(async () => {
      await rowLock.acquire();
      await prisma.controlPlaneSync.deleteMany({});
    });

    afterEach(async () => {
      await prisma.controlPlaneSync.deleteMany({});
      await rowLock.release();
    });

    async function storeList(signed: SharedIntelSignedList, reported: string[] = []) {
      await prisma.controlPlaneSync.create({
        data: {
          id: 'node',
          lastSuccessAt: new Date(),
          sharedIntel: { ...signed },
          sharedIntelVersion: '01JF0000000000000000000001',
          sharedIntelReported: reported,
          sharedIntelContribute: true,
        },
      });
    }

    it('sem o vencido, o que só este nó confirmou, as nuvens grandes e as isenções do cliente', async () => {
      const tenantId = await h.newTenant('lista gerenciada');
      const allow = await prisma.detectionList.create({
        data: { tenantId, name: 'Parceiros', kind: 'ip_cidr', purpose: 'allow' },
        select: { id: true },
      });
      await prisma.detectionListEntry.create({
        data: { tenantId, listId: allow.id, value: '198.51.100.0/24' },
      });
      await storeList(
        signedList(key, {
          entries: [
            sharedEntry(`${ATTACKER}/32`),
            sharedEntry('203.0.113.8/32', { customers: 1 }),
            sharedEntry('203.0.113.9/32', { customers: 2 }),
            sharedEntry('203.0.113.10/32', { expiresOn: '2020-01-01' }),
            sharedEntry('198.51.100.50/32'),
          ],
        }),
        ['203.0.113.8/32', '203.0.113.9/32'],
      );
      const source = new ManagedListSource(prisma, { trustedKeys: [key.x] });
      const now = new Date();
      const list = await source.nodeList(now);
      expect(list?.entries.map((entry) => entry.value)).toEqual([
        `${ATTACKER}/32`,
        '203.0.113.9/32',
        '198.51.100.50/32',
      ]);
      const tenant = await source.forTenant(tenantId, now);
      expect(tenant?.index.hasText(ATTACKER)).toBe(true);
      expect(tenant?.index.hasText('203.0.113.9')).toBe(true);
      expect(tenant?.index.hasText('198.51.100.50')).toBe(false);
      expect(await source.status(tenantId, true, now)).toEqual({
        state: 'on',
        indicators: 2,
        updatedAt: list?.issuedAt,
        contributing: true,
      });
      // Outro cliente, sem a isenção, vê os três.
      const other = await h.newTenant('lista gerenciada (outro cliente)');
      expect((await source.status(other, true, now)).indicators).toBe(3);
      // Sem a chave fixada, nenhuma lista.
      const untrusted = new ManagedListSource(prisma);
      expect(await untrusted.nodeList(now)).toBeNull();
      expect(await untrusted.status(tenantId, true, now)).toMatchObject({ state: 'waiting', indicators: 0 });
      expect(await untrusted.status(tenantId, false, now)).toEqual({
        state: 'off',
        indicators: 0,
        updatedAt: null,
        contributing: false,
      });
    });
  });

  describe('a sincronização com o plano de controle', () => {
    const ORIGIN = 'https://conta.exemplo.com.br';
    const key = testSigningKey();
    const lines: { level: string; fields: object; message: string }[] = [];
    const logger: SyncLogger = {
      info: (fields, message) => lines.push({ level: 'info', fields, message }),
      warn: (fields, message) => lines.push({ level: 'warn', fields, message }),
      error: (fields, message) => lines.push({ level: 'error', fields, message }),
    };
    let tenantId: string;
    let clock: Date;
    const received: NodeSyncRequest[] = [];
    let answer: { contribute: boolean; list: SharedIntelSignedList | null } | undefined;

    const fetchFake: typeof fetch = (_input, init) => {
      const body = nodeSyncRequestSchema.parse(JSON.parse(init?.body as string));
      received.push(body);
      return Promise.resolve(
        Response.json({
          protocol: 1,
          generation: 1,
          pollAfterSeconds: 300,
          sources: [],
          users: [],
          ...(body.sharedIntel !== undefined && answer !== undefined && { sharedIntel: answer }),
        }),
      );
    };

    beforeEach(async () => {
      await rowLock.acquire();
      await prisma.controlPlaneSync.deleteMany({});
      received.length = 0;
      lines.length = 0;
      answer = undefined;
      clock = new Date();
      tenantId = await h.newTenant('sincronização compartilhada');
      const incident = await prisma.incident.create({
        data: {
          tenantId,
          severity: 'high',
          riskScore: 70,
          findingCount: 1,
          firstSeenAt: clock,
          lastSeenAt: clock,
        },
        select: { id: true },
      });
      await prisma.finding.create({
        data: {
          tenantId,
          accountId: '111111111111',
          source: 'wazuh',
          sourceEventId: `wazuh/111111111111/cloudtrail:${randomUUID()}:80254`,
          logSource: 'cloudtrail',
          occurredAt: clock,
          severity: 'high',
          ruleId: '80254',
          ruleLevel: 10,
          title: 'Login no console com falha',
          sourceIp: ATTACKER,
          incidentId: incident.id,
        },
      });
    });

    afterEach(async () => {
      await prisma.controlPlaneSync.deleteMany({});
      await rowLock.release();
    });

    function syncFor(overrides: Partial<ControlPlaneSyncOptions> = {}) {
      return new ControlPlaneSync(prisma, {
        config: {
          origin: ORIGIN,
          url: `${ORIGIN}/v1/node-sync`,
          commit: '0123456789abcdef0123456789abcdef01234567',
          users: true,
          credential: { kind: 'node_key', key: new ControlPlaneNodeKey('a'.repeat(43)) },
        },
        platform: 'vm',
        keyring: null,
        node: {
          egressIps: ['198.51.100.20/32'],
          serviceAccountId: null,
          audience: 'https://verax.exemplo.com.br',
        },
        plans: fixedTenantPlans(resolvePlan('interno')),
        checks: { check: () => Promise.resolve({ keyIdSuffix: 'c0de', issuedAt: null, expiresAt: null }) },
        announceSharedIntel: true,
        sharedIntelKeys: [key.x],
        logger,
        fetch: fetchFake,
        now: () => clock,
        random: () => 0.5,
        tenants: () => Promise.resolve([tenantId]),
        ...overrides,
      });
    }
    const run = (sync: ControlPlaneSync) => sync.runOnce(new AbortController().signal);
    const row = () => prisma.controlPlaneSync.findUniqueOrThrow({ where: { id: 'node' } });
    const later = (ms: number) => {
      clock = new Date(clock.getTime() + ms);
    };

    it('só manda os indicadores depois que o plano de controle pede; guarda a lista que abre e nunca uma mais velha', async () => {
      const sync = syncFor();
      // O plano de controle anterior (sem a seção): nada muda.
      await run(sync);
      expect(received[0]?.capabilities).toEqual(['log_sources', 'users', 'shared_intel']);
      expect(received[0]?.sharedIntel).toEqual({ listVersion: null, indicators: [] });
      expect(await row()).toMatchObject({ sharedIntelContribute: false, sharedIntel: null });

      // O plano de controle pede e manda a lista.
      const first = signedList(key, { version: '01JF0000000000000000000002' }, clock);
      answer = { contribute: true, list: first };
      later(6 * MINUTE);
      await run(sync);
      expect(received.at(-1)?.sharedIntel?.indicators).toEqual([]);
      expect(await row()).toMatchObject({
        sharedIntelContribute: true,
        sharedIntelVersion: '01JF0000000000000000000002',
        sharedIntelReported: [],
      });

      // Na chamada seguinte, os indicadores vão, e o plano de controle os aceitou.
      answer = { contribute: true, list: null };
      later(6 * MINUTE);
      await run(sync);
      const sent = received.at(-1)?.sharedIntel;
      expect(sent?.listVersion).toBe('01JF0000000000000000000002');
      expect(sent?.indicators.map((item) => item.value)).toEqual([`${ATTACKER}/32`]);
      expect(await row()).toMatchObject({ sharedIntelReported: [`${ATTACKER}/32`] });

      // Uma lista mais velha (o plano de controle restaurado) não substitui; uma de outra chave é recusada.
      answer = {
        contribute: true,
        list: signedList(
          key,
          { version: '01JF0000000000000000000001', issuedAt: new Date(clock.getTime() - DAY).toISOString() },
          clock,
        ),
      };
      later(6 * MINUTE);
      await run(sync);
      expect((await row()).sharedIntelVersion).toBe('01JF0000000000000000000002');
      answer = {
        contribute: true,
        list: signedList(testSigningKey(), { version: '01JF0000000000000000000009' }, clock),
      };
      later(6 * MINUTE);
      await run(sync);
      expect((await row()).sharedIntelVersion).toBe('01JF0000000000000000000002');
      expect(
        lines.some((line) => (line.fields as { code?: string }).code === 'shared_intel_untrusted_key'),
      ).toBe(true);

      // O plano de controle para de pedir: o nó para de mandar.
      answer = { contribute: false, list: null };
      later(6 * MINUTE);
      await run(sync);
      later(6 * MINUTE);
      await run(sync);
      expect(received.at(-1)?.sharedIntel?.indicators).toEqual([]);
      expect(await row()).toMatchObject({ sharedIntelContribute: false, sharedIntelReported: [] });
    });

    it('sem a opção, não anuncia a capacidade nem manda a seção', async () => {
      await run(syncFor({ announceSharedIntel: false }));
      expect(received[0]?.capabilities).toEqual(['log_sources', 'users']);
      expect(received[0]?.sharedIntel).toBeUndefined();
    });
  });

  describe('GET /v1/shared-intel', () => {
    let app: NestExpressApplication;
    let tenantA: string;

    beforeAll(async () => {
      app = await createApp();
      tenantA = await createTenant(app, 'Cliente Demo A (proteção compartilhada)');
    });

    afterAll(async () => {
      await app.close();
    });

    beforeEach(async () => {
      await rowLock.acquire();
      await prisma.controlPlaneSync.deleteMany({});
    });

    afterEach(async () => {
      await prisma.controlPlaneSync.deleteMany({});
      await rowLock.release();
    });

    const as = async (role: Role) => (await createSignedInUser(app, { role, tenantId: tenantA })).cookie;
    const get = (cookie: string) =>
      request(app.getHttpServer()).get('/v1/shared-intel').set('Cookie', cookie);

    it('o administrador vê a situação, sem nenhum indicador; os outros papéis não', async () => {
      const admin = await as('admin_cliente');
      // O nó que não sincroniza com a Verax.
      expect(sharedIntelStatusSchema.parse((await get(admin).expect(200)).body)).toEqual({
        state: 'off',
        indicators: 0,
        updatedAt: null,
        contributing: false,
      });
      // Sincronizando, com uma lista que este nó não confia (a chave do código ainda vazia): esperando.
      await prisma.controlPlaneSync.create({
        data: {
          id: 'node',
          lastSuccessAt: new Date(),
          sharedIntel: { ...signedList(testSigningKey()) },
          sharedIntelVersion: '01JF0000000000000000000001',
          sharedIntelContribute: true,
        },
      });
      const body = (await get(admin).expect(200)).body as Record<string, unknown>;
      expect(sharedIntelStatusSchema.parse(body)).toEqual({
        state: 'waiting',
        indicators: 0,
        updatedAt: null,
        contributing: true,
      });
      expect(JSON.stringify(body)).not.toContain('203.0.113');
      await get(await as('analista_cliente')).expect(403);
      await get(await as('leitura')).expect(403);
    });
  });
});
