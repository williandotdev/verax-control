import { randomBytes, randomUUID } from 'node:crypto';
import type { SeverityReason } from '@verax/shared';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import type { FindingDraft } from '../src/alerts/finding-draft.js';
import { FindingStore } from '../src/alerts/finding-store.js';
import {
  BASELINE_CAPS,
  BASELINE_RETENTION_DAYS,
  baselineDigest,
  type BaselineKind,
} from '../src/baseline/baseline-kinds.js';
import type { IpNetworkLookup } from '../src/baseline/ip-network.js';
import { TenantBaseline } from '../src/baseline/tenant-baseline.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { SYSTEM_WRITTEN_MODELS, TenantScopeViolation } from '../src/common/prisma/tenant-scope.js';
import { RetentionJob } from '../src/retention/retention-job.js';
import type { WebEvidence } from '../src/weblogs/evidence.js';
import { cleanCases, onlyTenantPhases } from './support/cases.js';

/**
 * O histórico do cliente (a linha de base) na gravação dos alertas: aprende, só diz "novo" depois da janela de aprendizado,
 * nunca mistura um cliente com outro, respeita o teto, nunca impede a gravação do alerta, compara o volume do ALB com os 7
 * dias anteriores e sai no expurgo.
 */
describe('histórico do cliente (linha de base)', () => {
  let prisma: PrismaService;
  const tenants: string[] = [];
  const DAY_MS = 24 * 60 * 60 * 1000;
  const HOUR_MS = 60 * 60 * 1000;
  /** Uma hora cheia, longe das bordas do dia. */
  const T0 = new Date(Math.floor(Date.now() / HOUR_MS) * HOUR_MS - 30 * DAY_MS);
  const later = (days: number, hours = 0) => new Date(T0.getTime() + days * DAY_MS + hours * HOUR_MS);

  beforeAll(() => {
    prisma = new PrismaService({ DATABASE_URL: inject('testDatabaseUrl') });
  });

  afterAll(async () => {
    await cleanCases(prisma, tenants);
    await prisma.$disconnect();
  });

  async function customer(name: string): Promise<string> {
    const { id } = await prisma.tenant.create({
      data: { name: `Cliente Demo ${name} (histórico)` },
      select: { id: true },
    });
    tenants.push(id);
    return id;
  }

  /** País e rede de mentira: o último octeto escolhe. */
  const COUNTRY: Record<string, string> = { '1': 'US', '2': 'BR', '3': 'DE' };
  const countries = (ip: string): string | null => COUNTRY[ip.split('.').at(-1) ?? ''] ?? null;
  const networks: IpNetworkLookup = (ip) => ({
    asn: 64_500 + Number(ip.split('.').at(-1)),
    org: null,
    network: ip.endsWith('.3') ? 'hosting' : 'residential',
  });
  const storeWith = (options: { onError?: (stage: string, error: unknown) => void } = {}) =>
    new FindingStore(prisma, undefined, {
      baseline: new TenantBaseline(prisma, { countries, ipNetwork: networks, ...options }),
    });

  function login(
    tenantId: string,
    ip: string,
    at: Date,
    user = 'arn:aws:iam::111111111111:user/ana',
  ): FindingDraft {
    return {
      tenantId,
      accountId: '111111111111',
      source: 'wazuh',
      sourceEventId: `historico-${randomUUID()}`,
      occurredAt: at.toISOString(),
      severity: 'medium',
      ruleId: '100302',
      ruleLevel: 8,
      title: 'Login no console sem MFA',
      logSource: 'cloudtrail',
      eventName: 'ConsoleLogin',
      region: 'us-east-1',
      resource: null,
      actorUser: user,
      actorType: 'IAMUser',
      accessKeyId: null,
      sourceIp: ip,
      mitreTactics: [],
      mitreTechniques: [],
    };
  }

  const reasonsOf = async (draft: FindingDraft) => {
    const row = await prisma.finding.findFirstOrThrow({
      where: { tenantId: draft.tenantId, sourceEventId: draft.sourceEventId },
      select: { severity: true, baseSeverity: true, severityReasons: true },
    });
    return {
      severity: row.severity,
      baseSeverity: row.baseSeverity,
      codes: ((row.severityReasons ?? []) as SeverityReason[]).map(
        ({ code, direction }) => `${code}:${direction}`,
      ),
    };
  };
  const values = async (tenantId: string, kind?: BaselineKind) =>
    (
      await prisma.forTenant(tenantId).tenantBaseline.findMany({
        where: kind === undefined ? {} : { kind },
        select: { kind: true, value: true, seenHours: true },
        orderBy: [{ kind: 'asc' }, { value: 'asc' }],
      })
    ).map(({ kind, value, seenHours }) => `${kind}:${value}:${seenHours}`);

  /** Um tipo que já aprendeu (começou há 15 dias), com os valores dados. */
  async function learnedKind(tenantId: string, kind: BaselineKind, known: readonly string[]): Promise<void> {
    const startedAt = later(-15);
    await prisma.tenantBaselineTrack.create({ data: { tenantId, kind, startedAt, lastSeenAt: startedAt } });
    if (known.length === 0) return;
    await prisma.tenantBaseline.createMany({
      data: known.map((value) => ({ tenantId, kind, value, firstSeenAt: startedAt, lastSeenAt: startedAt })),
    });
  }

  it('aprende desde o primeiro alerta e só diz "novo" depois de 14 dias', async () => {
    const tenantId = await customer('aprendizado');
    const store = storeWith();
    const first = login(tenantId, '198.51.100.1', T0);
    expect(await store.persist(first, null, T0)).toBe('created');
    // Aprendendo: nada é novo, e a severidade é a da regra.
    expect(await reasonsOf(first)).toEqual({ severity: 'medium', baseSeverity: null, codes: [] });
    const ana = baselineDigest(tenantId, 'external_actor', 'arn:aws:iam::111111111111:user/ana');
    expect(await values(tenantId)).toEqual([
      `external_actor:${ana}:1`,
      'login_asn:AS64501:1',
      'login_country:US:1',
    ]);

    // Ainda no aprendizado, outro país também só é aprendido.
    const early = login(tenantId, '198.51.100.2', later(13));
    await store.persist(early, null, later(13));
    expect((await reasonsOf(early)).codes).toEqual([]);

    // Depois de 14 dias: país e rede novos; o mesmo usuário não é novo. Sem outro sinal de ataque, o histórico só informa
    // (`baseline/corroborate.ts`): a severidade fica a da regra.
    const fresh = login(tenantId, '198.51.100.3', later(15));
    await store.persist(fresh, null, later(15));
    expect(await reasonsOf(fresh)).toEqual({
      severity: 'medium',
      baseSeverity: 'medium',
      codes: ['first_seen_country:info', 'first_seen_asn:info'],
    });
    // Visto de novo (o país e a rede já conhecidos), nada; o usuário novo, sim.
    const again = login(tenantId, '198.51.100.1', later(15, 2), 'arn:aws:iam::111111111111:user/bruno');
    await store.persist(again, null, later(15, 2));
    expect((await reasonsOf(again)).codes).toEqual(['first_seen_user:info']);
    // A última vez visto conta as horas, no máximo uma por hora.
    await store.persist(login(tenantId, '198.51.100.1', later(15, 2)), null, later(15, 2));
    expect(await values(tenantId, 'login_country')).toEqual([
      'login_country:BR:1',
      'login_country:DE:1',
      'login_country:US:2',
    ]);
  });

  it('a releitura do mesmo alerta não aprende de novo nem muda nada', async () => {
    const tenantId = await customer('releitura');
    await learnedKind(tenantId, 'login_country', []);
    const store = storeWith();
    const draft = login(tenantId, '198.51.100.2', T0);
    expect(await store.persist(draft, null, T0)).toBe('created');
    expect((await reasonsOf(draft)).codes).toContain('first_seen_country:info');
    expect(await store.persist(draft, null, T0)).toBe('duplicate');
    expect(await values(tenantId, 'login_country')).toEqual(['login_country:BR:1']);
  });

  describe('isolamento entre clientes', () => {
    it('o histórico de um cliente nunca vale para o outro', async () => {
      const a = await customer('A');
      const b = await customer('B');
      for (const tenantId of [a, b]) await learnedKind(tenantId, 'login_country', []);
      // A já viu os EUA; B nunca.
      await prisma.tenantBaseline.create({
        data: { tenantId: a, kind: 'login_country', value: 'US', firstSeenAt: T0, lastSeenAt: T0 },
      });
      const store = storeWith();
      const inA = login(a, '198.51.100.1', T0);
      const inB = login(b, '198.51.100.1', T0);
      await store.persist(inA, null, T0);
      await store.persist(inB, null, T0);
      expect((await reasonsOf(inA)).codes).not.toContain('first_seen_country:info');
      expect((await reasonsOf(inB)).codes).toContain('first_seen_country:info');
      // O mesmo usuário nos dois clientes vira dois valores, que não se comparam.
      const [userA] = await values(a, 'external_actor');
      const [userB] = await values(b, 'external_actor');
      expect(userA).toBeDefined();
      expect(userA).not.toBe(userB);
    });

    it('o tipo que aprende num cliente não tira o outro do aprendizado', async () => {
      const a = await customer('A, aprendido');
      const b = await customer('B, aprendendo');
      await learnedKind(a, 'login_country', []);
      const store = storeWith();
      const inB = login(b, '198.51.100.2', T0);
      await store.persist(inB, null, T0);
      expect((await reasonsOf(inB)).codes).toEqual([]);
      const track = await prisma.forTenant(b).tenantBaselineTrack.findUniqueOrThrow({
        where: { tenantId_kind: { tenantId: b, kind: 'login_country' } },
      });
      expect(track.startedAt).toEqual(T0);
    });

    it('no escopo do cliente, a linha de base é só leitura, e só do próprio cliente', async () => {
      const a = await customer('A, escopo');
      const b = await customer('B, escopo');
      await learnedKind(b, 'login_country', ['BR']);
      const scopedA = prisma.forTenant(a);
      const scopedB = prisma.forTenant(b);
      expect(await scopedA.tenantBaseline.count({ where: { tenantId: b } })).toBe(0);
      expect(await scopedA.tenantBaselineTrack.count({ where: { tenantId: b } })).toBe(0);
      expect(await scopedB.tenantBaseline.count()).toBe(1);
      for (const model of ['tenantBaseline', 'tenantBaselineTrack'] as const) {
        expect(SYSTEM_WRITTEN_MODELS).toContain(model);
        const delegate = scopedB[model] as unknown as Record<string, (args: object) => unknown>;
        for (const operation of ['create', 'createMany', 'update', 'updateMany', 'upsert', 'deleteMany']) {
          expect(() => delegate[operation]?.({ where: {}, data: {} }), `${model}.${operation}`).toThrow(
            TenantScopeViolation,
          );
        }
      }
    });
  });

  it('cheio, o valor desconhecido não é gravado nem dito novo', async () => {
    const tenantId = await customer('teto');
    const cap = BASELINE_CAPS.login_country;
    await learnedKind(
      tenantId,
      'login_country',
      Array.from({ length: cap }, (_, i) => `X${i.toString(36).padStart(3, '0')}`),
    );
    const draft = login(tenantId, '198.51.100.2', T0);
    await storeWith().persist(draft, null, T0);
    expect((await reasonsOf(draft)).codes).not.toContain('first_seen_country:info');
    expect(await prisma.tenantBaseline.count({ where: { tenantId, kind: 'login_country' } })).toBe(cap);
    expect(
      await prisma.tenantBaseline.count({ where: { tenantId, kind: 'login_country', value: 'BR' } }),
    ).toBe(0);
  });

  describe('a linha de base nunca impede a gravação do alerta', () => {
    it('com a leitura fora do ar, o alerta entra sem o sinal, e a falha é avisada', async () => {
      const tenantId = await customer('leitura fora');
      const errors: string[] = [];
      const broken = new Proxy(prisma, {
        get(target, property) {
          if (property === 'forTenant') {
            return () => {
              throw new Error('fora do ar');
            };
          }
          return Reflect.get(target, property) as unknown;
        },
      });
      const store = new FindingStore(prisma, undefined, {
        baseline: new TenantBaseline(broken, { countries, onError: (stage) => errors.push(stage) }),
      });
      const draft = login(tenantId, '198.51.100.1', T0);
      expect(await store.persist(draft, null, T0)).toBe('created');
      expect(await reasonsOf(draft)).toEqual({ severity: 'medium', baseSeverity: null, codes: [] });
      expect(errors).toEqual(['assess']);
    });

    it('com a gravação fora do ar, o alerta entra com o sinal, e só não aprende', async () => {
      const tenantId = await customer('gravação fora');
      await learnedKind(tenantId, 'login_country', []);
      const errors: string[] = [];
      const broken = new Proxy(prisma, {
        get(target, property) {
          const value: unknown = Reflect.get(target, property);
          if (property !== 'tenantBaseline' && property !== 'tenantBaselineTrack') return value;
          return new Proxy(value as object, {
            get(delegate, operation) {
              if (operation === 'createMany' || operation === 'updateMany') {
                return () => Promise.reject(new Error('fora do ar'));
              }
              return Reflect.get(delegate, operation) as unknown;
            },
          });
        },
      });
      const store = new FindingStore(prisma, undefined, {
        baseline: new TenantBaseline(broken, { countries, onError: (stage) => errors.push(stage) }),
      });
      const draft = login(tenantId, '198.51.100.2', T0);
      expect(await store.persist(draft, null, T0)).toBe('created');
      expect((await reasonsOf(draft)).codes).toContain('first_seen_country:info');
      expect(errors).toEqual(['learn']);
      expect(await values(tenantId)).toEqual([]);
    });

    it('desligada (null), nenhuma consulta e nenhum sinal', async () => {
      const tenantId = await customer('desligada');
      await learnedKind(tenantId, 'login_country', []);
      const draft = login(tenantId, '198.51.100.2', T0);
      await new FindingStore(prisma, undefined, { baseline: null }).persist(draft, null, T0);
      expect((await reasonsOf(draft)).codes).toEqual([]);
      expect(await values(tenantId)).toEqual([]);
    });
  });

  describe('volume do ALB contra os 7 dias anteriores', () => {
    const LB = 'app/loja/0123456789abcdef';

    async function balancer(tenantId: string, multiplier = 1): Promise<string> {
      const account = await prisma.cloudAccount.create({
        data: {
          tenantId,
          provider: 'aws',
          accountId: String(100_000_000_000 + Math.floor(Math.random() * 8e11)),
          regions: ['us-east-1'],
        },
      });
      const { id: sourceId } = await prisma.awsSource.create({
        data: {
          tenantId,
          cloudAccountId: account.id,
          kind: 'elb_logs',
          region: 'us-east-1',
          resourceId: 'loja',
          name: 'loja',
          method: 's3',
          availability: 'available',
          state: 'available',
        },
      });
      await prisma.webEngineState.create({
        data: { tenantId, sourceId, loadBalancer: LB, version: 1, state: { version: 1 } },
      });
      await prisma.webSourceSettings.create({
        data: { tenantId, sourceId, mode: 'alert', thresholdMultiplier: multiplier },
      });
      return sourceId;
    }

    /**
     * O tráfego da mesma hora nos dias anteriores: `flagged[i]` é o dia `i + 1` atrás (em dois países, para somar). Com
     * `split`, o segundo país tem a conta em `loginFailures` (a falha de login à parte, desde 04/12/2026).
     */
    async function history(
      tenantId: string,
      sourceId: string,
      hour: Date,
      flagged: readonly number[],
      split = false,
    ) {
      for (const [i, count] of flagged.entries()) {
        const at = new Date(hour.getTime() - (i + 1) * DAY_MS);
        const recent = i === 0;
        for (const country of ['BR', 'US']) {
          const row = {
            tenantId,
            sourceId,
            country,
            clientClass: 'direct',
            requests: BigInt(count),
            blocked: 0n,
            clientErrors: 0n,
            serverErrors: 0n,
            flagged: split && country === 'US' ? 0n : BigInt(count / 2),
            loginFailures: split && country === 'US' ? BigInt(count / 2) : 0n,
          };
          // O dia anterior ainda está nos intervalos de 5 minutos.
          if (recent)
            await prisma.webTrafficSlot.create({
              data: { ...row, slotStart: new Date(at.getTime() + 600_000) },
            });
          else await prisma.webTrafficHour.create({ data: { ...row, hourStart: at } });
        }
      }
    }

    function brute(tenantId: string, windowTo: Date, failures: number): FindingDraft {
      const from = new Date(windowTo.getTime() - 15 * 60_000);
      const evidence: WebEvidence = {
        version: 1,
        ruleId: '990405',
        windowFrom: from.toISOString(),
        windowTo: windowTo.toISOString(),
        firstSeenAt: from.toISOString(),
        lastSeenAt: windowTo.toISOString(),
        client: '198.51.100.9',
        clientClass: 'direct',
        host: null,
        route: '/login',
        routeKind: 'login',
        routeSemantics: 'observed',
        counters: {
          requests: failures,
          blocked: 0,
          errors: 0,
          toolRequests: 0,
          probes: 0,
          distinctPaths: 1,
          attempts: failures,
          failures,
          successes: 0,
          clients: 1,
          answered: 0,
        },
        blockedPercent: 0,
        statuses: [{ status: '401', count: failures }],
        probeFamilies: [],
        routes: [],
        clients: [],
        userAgents: { families: [], sample: null },
        samples: [],
        pointers: [],
        truncated: false,
        notes: [],
      };
      return {
        tenantId,
        accountId: '111111111111',
        source: 'aws',
        sourceEventId: `historico-alb-${randomBytes(8).toString('hex')}`,
        occurredAt: windowTo.toISOString(),
        severity: 'medium',
        ruleId: '990405',
        ruleLevel: 7,
        title: 'Força bruta numa rota de login por um mesmo endereço',
        logSource: 'alb',
        eventName: null,
        region: 'us-east-1',
        resource: `alb:${LB}`,
        actorUser: null,
        actorType: null,
        accessKeyId: null,
        sourceIp: '198.51.100.9',
        mitreTactics: [],
        mitreTechniques: [],
        evidence,
      };
    }

    // Janela que termina 10 min depois da hora cheia: o histórico é desta hora.
    const hour = new Date(Math.floor(Date.now() / HOUR_MS) * HOUR_MS - 2 * HOUR_MS);
    const windowTo = new Date(hour.getTime() + 10 * 60_000);

    it('acima de 5 vezes o normal da mesma hora: sozinho, só informa', async () => {
      const tenantId = await customer('volume alto');
      const sourceId = await balancer(tenantId);
      // `flagged` por dia: 20 (10 + 10 dos dois países), a mediana.
      await history(tenantId, sourceId, hour, [20, 20, 20, 20, 20, 20, 20]);
      // 40 falhas em 15 min = 160 por hora; o normal é 20: oito vezes.
      const draft = brute(tenantId, windowTo, 40);
      await storeWith().persist(draft, null, new Date());
      const reasons = await reasonsOf(draft);
      expect(reasons).toMatchObject({ severity: 'medium', baseSeverity: 'medium' });
      expect(reasons.codes).toEqual(['volume_above_baseline:info']);
    });

    it('a falha de login à parte entra no histórico: ataque mais falha de login, como antes de 04/12', async () => {
      const tenantId = await customer('volume com falha de login');
      const sourceId = await balancer(tenantId);
      // 40 por dia: 20 como ataque (`flagged`) e 20 como falha de login (`loginFailures`). O normal é 40.
      await history(tenantId, sourceId, hour, [40, 40, 40, 40, 40, 40, 40], true);
      // 160 por hora são 4 vezes o normal: nada. Só com `flagged` (20), seriam 8 vezes.
      const draft = brute(tenantId, windowTo, 40);
      await storeWith().persist(draft, null, new Date());
      expect((await reasonsOf(draft)).codes).toEqual([]);
    });

    it('dentro do normal, ou com o mesmo dia da semana cheio: nada', async () => {
      const tenantId = await customer('volume normal');
      const sourceId = await balancer(tenantId);
      // Mediana 20, mas há 7 dias (o mesmo dia da semana) houve 400.
      await history(tenantId, sourceId, hour, [20, 20, 20, 20, 20, 20, 400]);
      const draft = brute(tenantId, windowTo, 40);
      await storeWith().persist(draft, null, new Date());
      expect((await reasonsOf(draft)).codes).toEqual([]);
    });

    it('o multiplicador do cliente vale para o piso', async () => {
      const tenantId = await customer('volume multiplicador');
      const sourceId = await balancer(tenantId, 3);
      await history(tenantId, sourceId, hour, [0, 0, 0, 0, 0, 0, 0]);
      // 40 em 15 min = 160 por hora: abaixo do piso de 60 vezes 3.
      const draft = brute(tenantId, windowTo, 40);
      await storeWith().persist(draft, null, new Date());
      expect((await reasonsOf(draft)).codes).toEqual([]);
    });

    it('sem 7 dias de tráfego guardado (aprendendo), sem fonte ou de outro cliente: nada', async () => {
      const tenantId = await customer('volume aprendendo');
      const sourceId = await balancer(tenantId);
      await history(tenantId, sourceId, hour, [0, 0, 0]);
      const draft = brute(tenantId, windowTo, 400);
      await storeWith().persist(draft, null, new Date());
      expect((await reasonsOf(draft)).codes).toEqual([]);

      // O balanceador com o mesmo nome em outro cliente, com histórico: não vale para este.
      const other = await customer('volume, outro cliente');
      const otherSource = await balancer(other);
      await history(other, otherSource, hour, [20, 20, 20, 20, 20, 20, 20]);
      const lonely = await customer('volume sem fonte');
      const orphan = brute(lonely, windowTo, 400);
      await storeWith().persist(orphan, null, new Date());
      expect((await reasonsOf(orphan)).codes).toEqual([]);
    });
  });

  describe('expurgo', () => {
    const now = new Date(new Date().setUTCHours(23, 59, 0, 0));
    const old = new Date(now.getTime() - (BASELINE_RETENTION_DAYS + 1) * DAY_MS);
    const recent = new Date(now.getTime() - DAY_MS);

    const purge = (tenantIds: readonly string[]) =>
      new RetentionJob(onlyTenantPhases(prisma), {
        historyDays: 365,
        name: `historico-${randomBytes(6).toString('hex')}`,
        pauseMs: 0,
        batch: 2,
        tenantIds,
      }).maybeRun(now);

    it(`sai o valor não visto há ${BASELINE_RETENTION_DAYS} dias e o tipo parado; só do cliente da vez`, async () => {
      const tenantId = await customer('expurgo');
      const other = await customer('expurgo, outro');
      for (const id of [tenantId, other]) {
        await prisma.tenantBaselineTrack.createMany({
          data: [
            { tenantId: id, kind: 'login_country', startedAt: old, lastSeenAt: recent },
            { tenantId: id, kind: 'login_agent', startedAt: old, lastSeenAt: old },
          ],
        });
        await prisma.tenantBaseline.createMany({
          data: [
            { tenantId: id, kind: 'login_country', value: 'US', firstSeenAt: old, lastSeenAt: old },
            { tenantId: id, kind: 'login_country', value: 'BR', firstSeenAt: old, lastSeenAt: old },
            { tenantId: id, kind: 'login_country', value: 'DE', firstSeenAt: old, lastSeenAt: old },
            { tenantId: id, kind: 'login_country', value: 'AR', firstSeenAt: old, lastSeenAt: recent },
            { tenantId: id, kind: 'login_agent', value: 'a'.repeat(32), firstSeenAt: old, lastSeenAt: old },
          ],
        });
      }
      const report = await purge([tenantId]);
      // Três países e um User-Agent (em lotes de 2), e o tipo parado.
      expect(report).toMatchObject({ status: 'done', deleted: { baseline: 5 } });
      expect(await values(tenantId)).toEqual(['login_country:AR:1']);
      expect(
        (await prisma.forTenant(tenantId).tenantBaselineTrack.findMany({ select: { kind: true } })).map(
          ({ kind }) => kind,
        ),
      ).toEqual(['login_country']);
      // O outro cliente não estava nesta execução: tudo fica.
      expect(await values(other)).toHaveLength(5);
      const trail = await prisma.auditLog.findFirstOrThrow({
        where: { tenantId, action: 'retention.purge' },
        orderBy: { occurredAt: 'desc' },
      });
      expect((trail.after as { deleted: Record<string, number> }).deleted).toMatchObject({ baseline: 5 });
    });

    it('sem nada a sair, o relatório e a trilha ficam como antes', async () => {
      const tenantId = await customer('expurgo vazio');
      const report = await purge([tenantId]);
      expect(report.deleted).not.toHaveProperty('baseline');
    });

    it('o cliente que sai leva o histórico junto', async () => {
      const tenantId = await customer('excluído');
      await learnedKind(tenantId, 'login_country', ['US']);
      await prisma.tenant.delete({ where: { id: tenantId } });
      expect(await prisma.tenantBaseline.count({ where: { tenantId } })).toBe(0);
      expect(await prisma.tenantBaselineTrack.count({ where: { tenantId } })).toBe(0);
    });
  });
});
