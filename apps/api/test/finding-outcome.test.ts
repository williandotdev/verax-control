import 'reflect-metadata';
import { randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { qualityReportSchema, type SeverityReason } from '@verax/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ContainmentSource } from '../src/alerts/containment.js';
import type { FindingDraft } from '../src/alerts/finding-draft.js';
import { FindingStore } from '../src/alerts/finding-store.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createTenant } from './support/auth-helpers.js';
import { cleanCases } from './support/cases.js';
import { createApp } from './support/create-app.js';
import {
  caseWith,
  findingsById,
  operate,
  type Operator,
  operatorFor,
  patch,
  post,
  read,
  statusRequest,
  undo,
} from './support/triage.js';

/**
 * Triagem mais certeira (03/12/2026): a severidade ajustada pelo desfecho na gravação, o motivo do fechamento (um alerta e
 * em massa, com o desfazer) e a qualidade das regras, com a sugestão de exceção.
 */
describe('desfecho e motivo do fechamento', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  const tenants: string[] = [];

  const newTenant = async (name: string): Promise<string> => {
    const id = await createTenant(app, `Cliente Demo (desfecho: ${name})`);
    tenants.push(id);
    return id;
  };

  beforeAll(async () => {
    app = await createApp({ casesMode: 'on' });
    await app.listen(0, '127.0.0.1');
    prisma = app.get(PrismaService);
  }, 60_000);

  afterAll(async () => {
    await cleanCases(prisma, tenants);
    await app.close();
  }, 60_000);

  function draft(tenantId: string, overrides: Partial<FindingDraft> = {}): FindingDraft {
    return {
      tenantId,
      accountId: '111111111111',
      source: 'wazuh',
      sourceEventId: `desfecho-${randomUUID()}`,
      occurredAt: new Date().toISOString(),
      severity: 'high',
      ruleId: '80202',
      ruleLevel: 10,
      title: 'Achado de teste',
      logSource: 'cloudtrail',
      eventName: null,
      region: null,
      resource: null,
      actorUser: null,
      actorType: null,
      accessKeyId: null,
      sourceIp: '198.51.100.10',
      mitreTactics: [],
      mitreTechniques: [],
      ...overrides,
    };
  }

  const stored = (tenantId: string, sourceEventId: string) =>
    prisma.finding.findFirstOrThrow({
      where: { tenantId, sourceEventId },
      select: { id: true, severity: true, baseSeverity: true, severityReasons: true },
    });

  describe('severidade ajustada na gravação', () => {
    it('rajada de injeção barrada pelo WAF: crítica pela regra, alta pelo desfecho, e o aviso é o de alto', async () => {
      const tenantId = await newTenant('waf');
      const store = new FindingStore(prisma);
      const blocked = draft(tenantId, {
        severity: 'critical',
        ruleId: '100512',
        ruleLevel: 12,
        logSource: 'waf',
        eventName: 'BLOCK:SQLi_QUERYARGUMENTS',
      });
      expect(await store.persist(blocked, null, new Date())).toBe('created');
      const row = await stored(tenantId, blocked.sourceEventId);
      expect(row).toMatchObject({ severity: 'high', baseSeverity: 'critical' });
      expect(row.severityReasons as SeverityReason[]).toEqual([
        expect.objectContaining({ code: 'waf_blocked', direction: 'down' }),
      ]);
      const notices = await prisma.notification.findMany({ where: { tenantId }, select: { kind: true } });
      expect(notices).toEqual([{ kind: 'high_finding' }]);
    });

    it('sem sinal nenhum, as colunas novas ficam nulas', async () => {
      const tenantId = await newTenant('sem sinal');
      const plain = draft(tenantId);
      await new FindingStore(prisma).persist(plain, null, new Date());
      expect(await stored(tenantId, plain.sourceEventId)).toMatchObject({
        severity: 'high',
        baseSeverity: null,
        severityReasons: null,
      });
    });

    it('login no console depois de falhas do mesmo IP eleva; as falhas de outro cliente e de outro IP não contam', async () => {
      const tenantId = await newTenant('login');
      const other = await newTenant('login B');
      const store = new FindingStore(prisma);
      const at = Date.now();
      const failure = (tenant: string, ip: string, minutesBefore: number) =>
        draft(tenant, {
          severity: 'low',
          ruleId: '80254',
          ruleLevel: 5,
          sourceIp: ip,
          occurredAt: new Date(at - minutesBefore * 60_000).toISOString(),
        });
      // Duas falhas no mesmo IP e cliente, uma noutro IP, e muitas no mesmo IP de outro cliente: não basta.
      for (const item of [
        failure(tenantId, '203.0.113.7', 30),
        failure(tenantId, '203.0.113.7', 20),
        failure(tenantId, '203.0.113.8', 10),
        failure(other, '203.0.113.7', 15),
        failure(other, '203.0.113.7', 14),
        failure(other, '203.0.113.7', 13),
      ]) {
        await store.persist(item, null, new Date());
      }
      const login = (minutesAfter: number) =>
        draft(tenantId, {
          severity: 'medium',
          ruleId: '100302',
          ruleLevel: 8,
          eventName: 'ConsoleLogin',
          sourceIp: '203.0.113.7',
          occurredAt: new Date(at + minutesAfter * 60_000).toISOString(),
        });
      const first = login(0);
      await store.persist(first, null, new Date());
      expect(await stored(tenantId, first.sourceEventId)).toMatchObject({
        severity: 'medium',
        baseSeverity: null,
      });
      // A terceira falha do mesmo IP: o login seguinte sobe um degrau.
      await store.persist(failure(tenantId, '203.0.113.7', -1), null, new Date());
      const second = login(2);
      await store.persist(second, null, new Date());
      const row = await stored(tenantId, second.sourceEventId);
      expect(row).toMatchObject({ severity: 'high', baseSeverity: 'medium' });
      expect((row.severityReasons as SeverityReason[])[0]).toMatchObject({
        code: 'login_after_failures',
        direction: 'up',
        text: 'Login no console depois de 3 falhas do mesmo IP na última hora.',
      });
    });

    it('o sinal de contenção rebaixa um degrau; no crítico do GuardDuty, só informa; a falha da fonte não impede a gravação', async () => {
      const tenantId = await newTenant('contenção');
      const lookups: string[] = [];
      const containment: ContainmentSource = {
        lookup: (tenant, ip) => {
          lookups.push(`${tenant}|${ip}`);
          if (ip === '192.0.2.99') return Promise.reject(new Error('fora do ar'));
          return Promise.resolve({ blocked: true, list: 'bloqueio-manual' });
        },
      };
      const store = new FindingStore(prisma, undefined, { containment });
      const high = draft(tenantId, { sourceIp: '192.0.2.1' });
      const guardDuty = draft(tenantId, {
        severity: 'critical',
        logSource: 'guardduty',
        sourceIp: '192.0.2.2',
      });
      const failing = draft(tenantId, { sourceIp: '192.0.2.99' });
      for (const item of [high, guardDuty, failing]) await store.persist(item, null, new Date());
      expect(lookups).toEqual([`${tenantId}|192.0.2.1`, `${tenantId}|192.0.2.2`, `${tenantId}|192.0.2.99`]);
      const lowered = await stored(tenantId, high.sourceEventId);
      expect(lowered).toMatchObject({ severity: 'medium', baseSeverity: 'high' });
      expect(lowered.severityReasons).toEqual([
        {
          code: 'ip_contained',
          direction: 'down',
          text: 'O IP já está bloqueado no WAF (lista bloqueio-manual).',
        },
      ]);
      const kept = await stored(tenantId, guardDuty.sourceEventId);
      expect(kept).toMatchObject({ severity: 'critical', baseSeverity: 'critical' });
      expect(kept.severityReasons).toEqual([
        expect.objectContaining({ code: 'ip_contained', direction: 'info' }),
      ]);
      expect(await stored(tenantId, failing.sourceEventId)).toMatchObject({
        severity: 'high',
        baseSeverity: null,
      });
    });

    it('a avaliação pela API mostra a ajustada, a da regra e o motivo', async () => {
      const tenantId = await newTenant('avaliação');
      const flow = draft(tenantId, { ruleId: '100401', logSource: 'vpc_flow', eventName: 'REJECT' });
      await new FindingStore(prisma).persist(flow, null, new Date());
      const { id } = await stored(tenantId, flow.sourceEventId);
      const who = await operatorFor(app, tenantId, 'leitura');
      const response = await read(app, who, `/v1/findings/${id}/assessment`);
      expect(response.status).toBe(200);
      expect(response.body).toEqual({
        severity: 'medium',
        baseSeverity: 'high',
        reasons: [
          {
            code: 'network_rejected',
            direction: 'down',
            text: 'O grupo de segurança ou a ACL da rede rejeitou as conexões (REJECT).',
          },
        ],
        closeReason: null,
      });
    });
  });

  describe('confirmação e versão nova', () => {
    it('promover a incidente devolve a severidade da regra ao alerta rebaixado; nunca abaixa o elevado', async () => {
      const tenantId = await newTenant('promover');
      const who = await operatorFor(app, tenantId, 'admin_cliente');
      const store = new FindingStore(prisma);
      const blocked = draft(tenantId, {
        severity: 'critical',
        ruleId: '100512',
        ruleLevel: 12,
        logSource: 'waf',
        eventName: 'BLOCK:SQLi_BODY',
      });
      const raised = draft(tenantId, { severity: 'medium', logSource: 'waf', eventName: 'COUNT' });
      for (const item of [blocked, raised]) await store.persist(item, null, new Date());
      const lowered = await stored(tenantId, blocked.sourceEventId);
      const up = await stored(tenantId, raised.sourceEventId);
      expect([lowered.severity, up.severity]).toEqual(['high', 'high']);
      const response = await post(app, who, '/v1/incidents', { findingIds: [lowered.id, up.id] });
      expect(response.status, JSON.stringify(response.body)).toBe(201);
      expect((response.body as { severity: string }).severity).toBe('critical');
      expect((await stored(tenantId, blocked.sourceEventId)).severity).toBe('critical');
      expect((await stored(tenantId, raised.sourceEventId)).severity).toBe('high');
    });

    it('o alerta não triado que absorve a versão nova refaz o ajuste com os sinais dela', async () => {
      const tenantId = await newTenant('versão nova');
      const store = new FindingStore(prisma);
      const key = `desfecho-cadeia-${randomUUID()}`;
      const version = (hour: string, eventName: string) =>
        draft(tenantId, {
          severity: 'high',
          ruleId: '100401',
          logSource: 'vpc_flow',
          eventName,
          sourceEventId: key,
          recurrence: { lastSeenAt: hour, chainKey: key, sourceEventId: `${key}@${hour}` },
        });
      await store.persist(version('2026-12-03T10:00:00.000Z', 'REJECT'), null, new Date());
      expect(await stored(tenantId, key)).toMatchObject({ severity: 'medium', baseSeverity: 'high' });
      // A versão seguinte já não foi rejeitada: o alerta, ainda não triado, volta à severidade da regra.
      await store.persist(version('2026-12-03T11:00:00.000Z', 'ACCEPT'), null, new Date());
      expect(await stored(tenantId, key)).toMatchObject({
        severity: 'high',
        baseSeverity: null,
        severityReasons: null,
      });
      expect(await prisma.finding.count({ where: { tenantId } })).toBe(1);
    });
  });

  describe('motivo do fechamento em massa', () => {
    it('fechar em massa pede o motivo; o motivo vai para cada alerta e para a operação; o desfazer devolve o de antes', async () => {
      const tenantId = await newTenant('lote');
      const who: Operator = await operatorFor(app, tenantId, 'admin_cliente');
      const { caseId, ids } = await caseWith(prisma, tenantId, [{}, {}, { status: 'investigating' }]);
      const missing = await post(
        app,
        who,
        '/v1/triage-operations',
        statusRequest({ caseIds: [caseId] }, 3, { status: 'legitimate', closeReason: undefined }),
      );
      expect(missing.status).toBe(400);
      expect(missing.body).toMatchObject({ code: 'CLOSE_REASON_REQUIRED' });
      const wrong = await post(
        app,
        who,
        '/v1/triage-operations',
        statusRequest({ caseIds: [caseId] }, 3, { status: 'legitimate', closeReason: 'true_positive' }),
      );
      expect(wrong.status).toBe(400);
      expect(await prisma.triageOperation.count({ where: { tenantId } })).toBe(0);

      const made = await operate(
        app,
        who,
        statusRequest({ caseIds: [caseId] }, 3, { status: 'legitimate', closeReason: 'false_positive' }),
      );
      expect(made).toMatchObject({ status: 'legitimate', closeReason: 'false_positive', changed: 3 });
      const after = await findingsById(prisma, ids);
      expect(ids.map((id) => after.get(id)?.closeReason)).toEqual([
        'false_positive',
        'false_positive',
        'false_positive',
      ]);
      await undo(app, who, made.id);
      const undone = await findingsById(prisma, ids);
      expect(ids.map((id) => [undone.get(id)?.status, undone.get(id)?.closeReason])).toEqual([
        ['new', null],
        ['new', null],
        ['investigating', null],
      ]);
    });
  });

  describe('qualidade das regras', () => {
    it('as taxas por regra e a sugestão de exceção, só com os alertas do próprio cliente', async () => {
      const tenantId = await newTenant('qualidade');
      const other = await newTenant('qualidade B');
      const who = await operatorFor(app, tenantId, 'admin_cliente');
      const ip = '198.51.100.77';
      const alert = { ruleId: '100510', actorUser: null };
      const { ids } = await caseWith(prisma, tenantId, [
        { ...alert, sourceIp: ip },
        { ...alert, sourceIp: ip },
        { ...alert, sourceIp: ip },
        { ...alert, sourceIp: '198.51.100.78' },
      ]);
      // O outro cliente fecha o mesmo IP como falso positivo: não conta para este.
      const { ids: theirs } = await caseWith(prisma, other, [
        { ...alert, sourceIp: ip },
        { ...alert, sourceIp: ip },
        { ...alert, sourceIp: ip },
      ]);
      const theirWho = await operatorFor(app, other, 'admin_cliente');
      for (const id of theirs) {
        await patch(app, theirWho, `/v1/findings/${id}/status`, {
          status: 'legitimate',
          closeReason: 'false_positive',
        }).expect(200);
      }
      for (const id of ids.slice(0, 3)) {
        await patch(app, who, `/v1/findings/${id}/status`, {
          status: 'legitimate',
          closeReason: 'false_positive',
        }).expect(200);
      }
      await patch(app, who, `/v1/findings/${ids[3]}/status`, {
        status: 'resolved',
        closeReason: 'true_positive',
      }).expect(200);
      const response = await read(app, who, '/v1/reports/quality?period=7d');
      expect(response.status, JSON.stringify(response.body)).toBe(200);
      const report = qualityReportSchema.parse(response.body);
      expect(report.items).toEqual([
        expect.objectContaining({
          ruleId: '100510',
          findings: 4,
          decided: 4,
          falsePositive: 3,
          truePositive: 1,
          falsePositivePercent: 75,
          truePositivePercent: 25,
        }),
      ]);
      expect(report.suggestions).toEqual([
        expect.objectContaining({ ruleId: '100510', field: 'ip', value: ip, falsePositives: 3 }),
      ]);
      expect(report.suggestRule).toEqual({ min: 3, days: 14 });
    });
  });
});
