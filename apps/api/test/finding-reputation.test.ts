import 'reflect-metadata';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { findingAssessmentSchema, type SeverityReason } from '@verax/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FindingDraft } from '../src/alerts/finding-draft.js';
import { FindingStore } from '../src/alerts/finding-store.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { loadIpReputation } from '../src/reputation/ip-reputation.js';
import { decodeReputation } from '../src/reputation/ip-reputation-format.js';
import { createTenant } from './support/auth-helpers.js';
import { cleanCases } from './support/cases.js';
import { createApp } from './support/create-app.js';
import { operatorFor, read } from './support/triage.js';

/**
 * Reputação do IP de origem (03/12/2026, parte 2 da triagem mais certeira): o sinal na severidade ajustada, na gravação, e a
 * reputação na avaliação do alerta pela API, só com os alertas do próprio cliente.
 *
 * Os endereços saem da própria tabela embutida (a primeira rede da DROP e a primeira saída do Tor fora da DROP, as duas fora
 * de rede compartilhada, e um endereço da TIM, móvel): o teste não depende da versão dos dados.
 */
const tables = decodeReputation(
  gunzipSync(readFileSync(new URL('../src/reputation/data/ip-reputation.bin.gz', import.meta.url))),
);
const ipv4 = (word: number): string =>
  `${word >>> 24}.${(word >>> 16) & 255}.${(word >>> 8) & 255}.${word & 255}`;
/** O primeiro endereço só nas listas `flags` e fora de rede compartilhada (o motivo do CGNAT não entra no meio). */
const firstWithFlags = (flags: number): string => {
  const lookup = loadIpReputation();
  for (let at = 0; at < tables.listV4Flags.length; at += 1) {
    if (tables.listV4Flags[at] !== flags) continue;
    const ip = ipv4(tables.listV4Starts[at] ?? 0);
    if (lookup.reputationOf(ip)?.sharedIpPossible === false) return ip;
  }
  throw new Error(`nenhuma faixa com as listas ${flags}`);
};
const DROP_IP = firstWithFlags(1);
const TOR_IP = firstWithFlags(2);
const MOBILE_IP = ipv4(tables.asnV4Starts[tables.asnV4Index.indexOf(tables.asns.indexOf(26615))] ?? 0);

describe('reputação do IP de origem', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  const tenants: string[] = [];

  const newTenant = async (name: string): Promise<string> => {
    const id = await createTenant(app, `Cliente Demo (reputação: ${name})`);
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
      sourceEventId: `reputacao-${randomUUID()}`,
      occurredAt: new Date().toISOString(),
      severity: 'medium',
      ruleId: '990404',
      ruleLevel: 8,
      title: 'Achado de teste',
      logSource: 'alb',
      eventName: null,
      region: null,
      resource: null,
      actorUser: null,
      actorType: null,
      accessKeyId: null,
      sourceIp: DROP_IP,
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

  it('os endereços do teste são os esperados', () => {
    expect([DROP_IP, TOR_IP, MOBILE_IP].every((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip))).toBe(true);
  });

  describe('na gravação', () => {
    it('IP da DROP num ataque eleva um degrau, com o motivo; no alto, só informa (fraco não leva a crítico)', async () => {
      const tenantId = await newTenant('drop');
      const store = new FindingStore(prisma);
      const medium = draft(tenantId);
      const high = draft(tenantId, { severity: 'high', sourceIp: TOR_IP, logSource: 'waf', eventName: 'X' });
      for (const item of [medium, high]) expect(await store.persist(item, null, new Date())).toBe('created');
      const raised = await stored(tenantId, medium.sourceEventId);
      expect(raised).toMatchObject({ severity: 'high', baseSeverity: 'medium' });
      expect(raised.severityReasons as SeverityReason[]).toEqual([
        expect.objectContaining({ code: 'ip_blocklisted', direction: 'up' }),
      ]);
      const kept = await stored(tenantId, high.sourceEventId);
      expect(kept).toMatchObject({ severity: 'high', baseSeverity: 'high' });
      expect(kept.severityReasons as SeverityReason[]).toEqual([
        expect.objectContaining({ code: 'ip_tor', direction: 'info' }),
      ]);
    });

    it('o WAF que barrou e a DROP se anulam no médio: a severidade fica a da regra, com os dois motivos', async () => {
      const tenantId = await newTenant('anula');
      const blocked = draft(tenantId, { logSource: 'waf', eventName: 'BLOCK:SQLi' });
      await new FindingStore(prisma).persist(blocked, null, new Date());
      const row = await stored(tenantId, blocked.sourceEventId);
      expect(row).toMatchObject({ severity: 'medium', baseSeverity: 'medium' });
      expect((row.severityReasons as SeverityReason[]).map(({ code }) => code)).toEqual([
        'waf_blocked',
        'ip_blocklisted',
      ]);
    });

    it('operadora móvel num ataque só informa; fora de alerta de ataque, a reputação não entra', async () => {
      const tenantId = await newTenant('móvel');
      const store = new FindingStore(prisma);
      const mobile = draft(tenantId, {
        sourceIp: MOBILE_IP,
        logSource: 'cloudtrail',
        mitreTactics: ['Credential Access'],
      });
      const quiet = draft(tenantId, { logSource: 'cloudtrail', ruleId: '80202' });
      for (const item of [mobile, quiet]) await store.persist(item, null, new Date());
      const shared = await stored(tenantId, mobile.sourceEventId);
      expect(shared).toMatchObject({ severity: 'medium', baseSeverity: 'medium' });
      expect(shared.severityReasons as SeverityReason[]).toEqual([
        expect.objectContaining({ code: 'ip_shared', direction: 'info' }),
      ]);
      expect(await stored(tenantId, quiet.sourceEventId)).toMatchObject({
        severity: 'medium',
        baseSeverity: null,
        severityReasons: null,
      });
    });
  });

  describe('na avaliação pela API', () => {
    it('mostra a reputação do IP; sem reputação (endereço reservado), o campo não vem', async () => {
      const tenantId = await newTenant('avaliação');
      const store = new FindingStore(prisma);
      const listed = draft(tenantId, { logSource: 'cloudtrail', ruleId: '80202' });
      const reserved = draft(tenantId, { sourceIp: '198.51.100.10' });
      for (const item of [listed, reserved]) await store.persist(item, null, new Date());
      const who = await operatorFor(app, tenantId, 'leitura');

      const first = await read(
        app,
        who,
        `/v1/findings/${(await stored(tenantId, listed.sourceEventId)).id}/assessment`,
      );
      expect(first.status).toBe(200);
      const body = findingAssessmentSchema.parse(first.body);
      expect(body.reputation).toMatchObject({ lists: ['spamhaus_drop'], sharedIpPossible: false });

      const second = await read(
        app,
        who,
        `/v1/findings/${(await stored(tenantId, reserved.sourceEventId)).id}/assessment`,
      );
      expect(second.status).toBe(200);
      expect(second.body).not.toHaveProperty('reputation');
    });

    it('o usuário do cliente B não lê a avaliação (nem a reputação) de um alerta do cliente A', async () => {
      const tenantA = await newTenant('A');
      const tenantB = await newTenant('B');
      const alert = draft(tenantA);
      await new FindingStore(prisma).persist(alert, null, new Date());
      const { id } = await stored(tenantA, alert.sourceEventId);
      const fromB = await operatorFor(app, tenantB, 'leitura');
      const response = await read(app, fromB, `/v1/findings/${id}/assessment`);
      expect(response.status).toBe(404);
      expect(JSON.stringify(response.body)).not.toContain(DROP_IP);
      expect(JSON.stringify(response.body)).not.toContain('spamhaus_drop');
    });
  });
});
