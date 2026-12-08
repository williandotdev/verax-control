import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import type { FindingDraft } from '../src/alerts/finding-draft.js';
import { FindingStore } from '../src/alerts/finding-store.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { IocWatch } from '../src/detection-rules/ioc-findings.js';
import type { Prisma } from '../src/generated/prisma/client.js';
import { times } from './support/alb-lines.js';
import { deliver } from './support/fake-alb-s3.js';
import { MINUTE, NOON, webLogsHarness } from './support/web-logs-harness.js';

const ATTACKER = '198.51.100.7';
const HOUR = 60 * MINUTE;

/** As regras por cliente no worker: o limite por rota e o IOC no ALB pela tarefa web-logs, e o IOC nos outros alertas. */
describe('regras de detecção por cliente no worker', () => {
  let prisma: PrismaService;
  let h: ReturnType<typeof webLogsHarness>;

  beforeAll(() => {
    prisma = new PrismaService({ DATABASE_URL: inject('testDatabaseUrl') });
    h = webLogsHarness(prisma);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  const rule = (tenantId: string, data: Partial<Prisma.DetectionRuleUncheckedCreateInput>) =>
    prisma.detectionRule.create({
      data: {
        tenantId,
        kind: 'route_rate',
        name: 'Consulta pública',
        level: 10,
        mode: 'alert',
        observeUntil: null,
        spec: {},
        ...data,
      },
      select: { id: true },
    });
  const routeSpec = (sourceId: string | null, extra: Record<string, unknown> = {}) => ({
    specVersion: 1,
    sourceId,
    host: null,
    path: '/api/v2/**',
    methods: ['GET'],
    statusClasses: [],
    userAgents: [],
    key: 'client',
    threshold: 30,
    windowMinutes: 1,
    allowListIds: [],
    ...extra,
  });
  async function iocList(tenantId: string, values: string[]): Promise<string> {
    const list = await prisma.detectionList.create({
      data: { tenantId, name: 'IOCs do incidente', kind: 'ip_cidr', purpose: 'ioc' },
      select: { id: true },
    });
    await prisma.detectionListEntry.createMany({
      data: values.map((value) => ({ tenantId, listId: list.id, value })),
    });
    return list.id;
  }
  const lookups = (count: number, client = ATTACKER) =>
    times(count, (i) => ({
      client,
      method: 'GET',
      path: `/api/v2/lookup?documento=${i}`,
      status: 200,
      userAgent: 'python-requests/2.32',
      time: NOON - 2 * MINUTE + i * 100,
    }));
  const stats = (id: string) =>
    prisma.detectionRule.findUniqueOrThrow({
      where: { id },
      select: { matchCount: true, lastMatchAt: true },
    });

  it('limite por rota: o achado 990600 com a regra no recurso, uma vez; a contagem da regra sobe uma vez', async () => {
    const site = await h.newSite('limite');
    const { id } = await rule(site.tenantId, { spec: routeSpec(site.sourceId) });
    const { task, s3 } = h.newTask([site.tenantId]);
    deliver(s3, site.balancer, NOON, lookups(40));
    expect(await task.runOnce()).toMatchObject({ status: 'done', detections: 1 });
    const found = (await h.findings(site)).filter((finding) => finding.ruleId === '990600');
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      logSource: 'alb',
      severity: 'high',
      resource: `detection:${id}`,
      sourceIp: ATTACKER,
      title: 'Limite de requisições numa rota ultrapassado',
      status: 'new',
    });
    expect(found[0]?.eventName).toContain('Consulta pública: 40 requisições em 1 min');
    expect(await stats(id)).toMatchObject({ matchCount: 1 });
    expect((await stats(id)).lastMatchAt).toBeInstanceOf(Date);
    // A passagem seguinte, sem linha nova, não grava nem conta de novo.
    expect(await task.runOnce()).toMatchObject({ detections: 0 });
    expect((await h.findings(site)).filter((finding) => finding.ruleId === '990600')).toHaveLength(1);
    expect(await stats(id)).toMatchObject({ matchCount: 1 });
  });

  it('observando (a regra nova, ou o balanceador nas primeiras 72 h): só a contagem da regra, nenhum achado', async () => {
    const site = await h.newSite('observando');
    const { id } = await rule(site.tenantId, {
      spec: routeSpec(null),
      observeUntil: new Date(NOON + 24 * HOUR),
    });
    const { task, s3 } = h.newTask([site.tenantId]);
    deliver(s3, site.balancer, NOON, lookups(40));
    expect(await task.runOnce()).toMatchObject({ detections: 1 });
    expect((await h.findings(site)).filter((finding) => finding.ruleId === '990600')).toEqual([]);
    expect(await stats(id)).toMatchObject({ matchCount: 1 });

    const quiet = await h.newSite('balanceador observando', { mode: 'observe' });
    const other = await rule(quiet.tenantId, { spec: routeSpec(quiet.sourceId) });
    const second = h.newTask([quiet.tenantId]);
    deliver(second.s3, quiet.balancer, NOON, lookups(40));
    expect(await second.task.runOnce()).toMatchObject({ detections: 1 });
    expect((await h.findings(quiet)).filter((finding) => finding.ruleId === '990600')).toEqual([]);
    expect(await stats(other.id)).toMatchObject({ matchCount: 1 });
  });

  it('a regra desligada, a de outro balanceador e a mudança pelo painel valem na passagem seguinte', async () => {
    const site = await h.newSite('mudança');
    const { id } = await rule(site.tenantId, { spec: routeSpec(randomUUID()) });
    const { task, s3, clock } = h.newTask([site.tenantId]);
    const at = (offset: number) => lookups(40).map((line) => ({ ...line, time: line.time + offset }));
    deliver(s3, site.balancer, NOON, at(0));
    expect(await task.runOnce()).toMatchObject({ detections: 0 });
    await prisma.detectionRule.update({ where: { id }, data: { spec: routeSpec(null), enabled: false } });
    deliver(s3, site.balancer, NOON + 5 * MINUTE, at(5 * MINUTE));
    clock.advance(6 * MINUTE);
    expect(await task.runOnce()).toMatchObject({ objects: 1, detections: 0 });
    await prisma.detectionRule.update({ where: { id }, data: { enabled: true } });
    deliver(s3, site.balancer, NOON + 10 * MINUTE, at(10 * MINUTE));
    clock.advance(6 * MINUTE);
    expect(await task.runOnce()).toMatchObject({ objects: 1, detections: 1 });
  });

  it('IOC no tráfego do ALB: um pedido do endereço da lista vira o achado 990601', async () => {
    const site = await h.newSite('ioc no alb');
    const listId = await iocList(site.tenantId, ['198.51.100.66/32']);
    const { id } = await rule(site.tenantId, {
      kind: 'ioc_match',
      name: 'IOCs do incidente',
      level: 12,
      spec: { specVersion: 1, listIds: [listId], albTraffic: true, findings: false },
    });
    const { task, s3 } = h.newTask([site.tenantId]);
    deliver(s3, site.balancer, NOON, [...lookups(1, '198.51.100.66'), ...lookups(3, '198.51.100.67')]);
    await task.runOnce();
    const found = (await h.findings(site)).filter((finding) => finding.ruleId === '990601');
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      severity: 'critical',
      resource: `detection:${id}`,
      sourceIp: '198.51.100.66',
    });
  });

  describe('IOC nos alertas das outras fontes (990602)', () => {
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
    const findingsOf = (tenantId: string) =>
      prisma.finding.findMany({ where: { tenantId }, orderBy: [{ ruleId: 'asc' }, { createdAt: 'asc' }] });

    it('o alerta de um endereço da lista ganha o achado 990602, uma vez por regra, endereço e hora', async () => {
      const tenantId = await h.newTenant('ioc nos alertas');
      const listId = await iocList(tenantId, ['198.51.100.0/24']);
      const { id } = await rule(tenantId, {
        kind: 'ioc_match',
        name: 'IOCs do incidente',
        level: 12,
        mitre: 'T1071',
        spec: { specVersion: 1, listIds: [listId], albTraffic: false, findings: true },
      });
      const store = new FindingStore(prisma, undefined, { iocs: new IocWatch(prisma) });
      const now = new Date(NOON);
      // O evento do alerta enxuto vai junto: o detalhe do 990602 não depende do indexer (sem log bruto, 04/12/2026).
      const alertEvent = {
        rule: { id: '80254', level: 5 },
        data: { aws: { eventName: 'ConsoleLogin', sourceIPAddress: '198.51.100.23' } },
        _excerpt: { version: 1, omitted: 0 },
      };
      expect(await store.persist(draftOf(tenantId, '198.51.100.23', { alertEvent }), null, now)).toBe(
        'created',
      );
      expect(await store.persist(draftOf(tenantId, '198.51.100.23'), null, now)).toBe('created');
      expect(await store.persist(draftOf(tenantId, '192.0.2.10'), null, now)).toBe('created');
      const rows = await findingsOf(tenantId);
      const companions = rows.filter((row) => row.ruleId === '990602');
      expect(companions).toHaveLength(1);
      expect(companions[0]).toMatchObject({
        logSource: 'cloudtrail',
        severity: 'critical',
        resource: `detection:${id}`,
        sourceIp: '198.51.100.23',
        rawEventId: '1793527200.000001',
        alertEvent,
        eventName: 'IOCs do incidente (alerta da regra 80254)',
        status: 'new',
        // A técnica da regra do cliente e a tática que sai dela (pela matriz do ATT&CK).
        mitreTechniques: ['T1071'],
        mitreTactics: ['Command and Control'],
      });
      expect(rows.filter((row) => row.ruleId === '80254')).toHaveLength(3);
      expect(await stats(id)).toMatchObject({ matchCount: 1 });
    });

    it('a exceção do cliente para a 990602 vale; observando, nenhum achado, só a contagem', async () => {
      const tenantId = await h.newTenant('ioc com exceção');
      const listId = await iocList(tenantId, ['198.51.100.0/24']);
      await rule(tenantId, {
        kind: 'ioc_match',
        name: 'IOCs do incidente',
        level: 10,
        spec: { specVersion: 1, listIds: [listId], albTraffic: false, findings: true },
      });
      const user = await prisma.user.create({
        data: {
          id: randomUUID(),
          tenantId,
          email: `analista-${randomUUID()}@cliente.example`,
          name: 'Analista',
          role: 'admin_cliente',
        },
        select: { id: true },
      });
      await prisma.alertException.create({
        data: {
          tenantId,
          ruleId: '990602',
          field: 'ip',
          value: '198.51.100.40',
          reason: 'Varredura autorizada',
          createdById: user.id,
        },
      });
      const store = new FindingStore(prisma, undefined, { iocs: new IocWatch(prisma) });
      await store.persist(draftOf(tenantId, '198.51.100.40'), null, new Date(NOON));
      const [companion] = (await findingsOf(tenantId)).filter((row) => row.ruleId === '990602');
      expect(companion).toMatchObject({ status: 'legitimate' });
      expect(companion?.exceptionId).toMatch(/^[0-9a-f-]{36}$/);

      const quiet = await h.newTenant('ioc observando');
      const quietList = await iocList(quiet, ['198.51.100.0/24']);
      const watching = await rule(quiet, {
        kind: 'ioc_match',
        name: 'IOCs do incidente',
        level: 10,
        mode: 'observe',
        spec: { specVersion: 1, listIds: [quietList], albTraffic: false, findings: true },
      });
      const quietStore = new FindingStore(prisma, undefined, { iocs: new IocWatch(prisma) });
      await quietStore.persist(draftOf(quiet, '198.51.100.41'), null, new Date(NOON));
      expect((await findingsOf(quiet)).map((row) => row.ruleId)).toEqual(['80254']);
      expect(await stats(watching.id)).toMatchObject({ matchCount: 1 });
    });
  });
});
