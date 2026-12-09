import 'reflect-metadata';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { GetQueryResultsCommand, StartQueryCommand } from '@aws-sdk/client-cloudwatch-logs';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DEFAULT_LOGIN_TUNING } from '@verax/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FindingStore } from '../src/alerts/finding-store.js';
import type { DiscoveryClientFactory } from '../src/aws/discovery/clients.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { TenantScopeViolation } from '../src/common/prisma/tenant-scope.js';
import { LoginChecks } from '../src/weblogs/collect/login-checks.js';
import type { WebFindingDraft } from '../src/weblogs/draft.js';
import { sealEvidence } from '../src/weblogs/evidence.js';
import { createApp } from './support/create-app.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** As tentativas das 15:00 às 15:20; o log do WAF do período está pronto às 15:31. */
const FIRST = Date.UTC(2026, 11, 9, 15, 0, 0);
const LAST = FIRST + 20 * MINUTE;
const NOW = LAST + 20 * MINUTE;
const REGION = 'us-east-1';
const GROUP = 'aws-waf-logs-loja';
const CLIENT = '198.51.100.7';
const ROUTE = '/api/login';
const JA4_BROWSER = 't13d1516h2_8daaf6152771_02713d6af862';
const JA4_TOOL = 't13d181200_e8a523a41297_ef7df7f74e48';
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36';
const iso = (ms: number) => new Date(ms).toISOString();
const insightsTime = (ms: number) => iso(ms).replace('T', ' ').replace('Z', '');

type Row = Record<string, string>;

/** O CloudWatch Logs falso: responde à consulta dos sinais com as linhas dadas, e anota o que chegou. */
class FakeInsights {
  readonly started: { logGroup: string; query: string; startTime: number; endTime: number }[] = [];
  rows: Row[] = [];
  failWith: string | null = null;
  bytesPerQuery = 20_000_000;

  send(command: unknown): Promise<unknown> {
    if (command instanceof StartQueryCommand) {
      if (this.failWith !== null) {
        return Promise.reject(Object.assign(new Error(this.failWith), { name: this.failWith }));
      }
      this.started.push({
        logGroup: command.input.logGroupNames?.[0] ?? '',
        query: command.input.queryString ?? '',
        startTime: command.input.startTime ?? 0,
        endTime: command.input.endTime ?? 0,
      });
      return Promise.resolve({ queryId: randomUUID() });
    }
    if (command instanceof GetQueryResultsCommand) {
      return Promise.resolve({
        status: 'Complete',
        statistics: { bytesScanned: this.bytesPerQuery, recordsScanned: 50_000 },
        results: this.rows.map((row) => Object.entries(row).map(([field, value]) => ({ field, value }))),
      });
    }
    return Promise.reject(new Error('comando inesperado'));
  }
}

/** Uma linha da consulta: as tentativas de login do endereço na rota, com a impressão e o cabeçalho. */
function loginRow(overrides: Row = {}): Row {
  return {
    ip: CLIENT,
    ja4: JA4_BROWSER,
    method: 'POST',
    route: ROUTE,
    agent: 'Mozilla',
    requests: '13',
    first_at: insightsTime(FIRST),
    last_at: insightsTime(LAST),
    ua_sample: CHROME,
    ...overrides,
  };
}

/**
 * A 990406 conferida no log do WAF (`weblogs/collect/login-checks.ts`): o achado espera no banco, a consulta só agrega, e o
 * alerta sai com o sinal, não sai sem ele, ou sai como antes quando não dá para conferir.
 */
describe('a 990406 conferida no log do WAF', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
  });

  afterAll(async () => {
    await app.close();
  });

  /** Um cliente com um balanceador alertando e o grupo do log do WAF coletando, na mesma conta e região. */
  async function site(name: string, options: { header?: string; mode?: 'alert' | 'observe' } = {}) {
    const tenantId = (
      await prisma.tenant.create({ data: { name: `Cliente Demo A (${name})` }, select: { id: true } })
    ).id;
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId,
        provider: 'aws',
        accountId: String(randomInt(100_000_000_000, 999_999_999_999)),
        regions: [REGION],
        connection: 'connected',
        ingestFrom: new Date(NOW - 10 * 24 * HOUR),
      },
      select: { id: true, accountId: true },
    });
    const albName = `loja-${randomInt(1e6, 9e6)}`;
    const alb = await prisma.awsSource.create({
      data: {
        tenantId,
        cloudAccountId: account.id,
        kind: 'elb_logs',
        region: REGION,
        resourceId: albName,
        name: albName,
        details: { destinationType: 's3', bucket: 'acessos' },
        method: 's3',
        availability: 'available',
        permission: 'granted',
        origin: 'discovered',
        authorizedAt: new Date(NOW - 5 * 24 * HOUR),
        authorizedBy: 'usuario-de-teste',
        collectFrom: new Date(NOW - 5 * 24 * HOUR),
        state: 'collecting',
      },
      select: { id: true },
    });
    await prisma.webSourceSettings.create({
      data: { sourceId: alb.id, tenantId, mode: options.mode ?? 'alert' },
    });
    const waf = await prisma.awsSource.create({
      data: {
        tenantId,
        cloudAccountId: account.id,
        kind: 'cloudwatch_log_group',
        region: REGION,
        resourceId: GROUP,
        name: GROUP,
        details: { destinationType: 'cloudwatch', logGroup: GROUP, category: 'waf' },
        method: 'cloudwatch',
        availability: 'available',
        permission: 'granted',
        origin: 'discovered',
        authorizedAt: new Date(NOW - 2 * 24 * HOUR),
        authorizedBy: 'usuario-de-teste',
        collectFrom: new Date(NOW - 2 * 24 * HOUR),
        state: 'collecting',
      },
      select: { id: true },
    });
    if (options.header !== undefined) {
      await prisma.detectionTuning.create({
        data: {
          tenantId,
          scenarioId: 'SC-0002',
          values: { ...DEFAULT_LOGIN_TUNING },
          enabled: true,
          visitorHeader: options.header,
        },
      });
    }
    return {
      tenantId,
      cloudAccountId: account.id,
      accountId: account.accountId,
      albId: alb.id,
      wafId: waf.id,
    };
  }
  type Site = Awaited<ReturnType<typeof site>>;

  function checker(tenantId: string) {
    const fake = new FakeInsights();
    const clients = (() => ({ logs: () => fake })) as unknown as DiscoveryClientFactory;
    const credentials = { credentialsFor: () => () => Promise.reject(new Error('sem rede nos testes')) };
    let clock = NOW;
    const checks = new LoginChecks(prisma, new FindingStore(prisma), credentials, clients, {
      now: () => new Date(clock),
      sleep: () => Promise.resolve(),
      pollMs: 0,
      tenantIds: [tenantId],
    });
    return {
      fake,
      checks,
      setClock: (ms: number) => {
        clock = ms;
      },
    };
  }

  /** A 990406 como o motor do ALB a monta (`draft.ts`). */
  function draftOf(target: Site, overrides: { lastMs?: number; key?: string } = {}): WebFindingDraft {
    const lastMs = overrides.lastMs ?? LAST;
    const client = CLIENT;
    const key = overrides.key ?? `aws/${target.accountId}/alb:${randomBytes(20).toString('hex')}`;
    const evidence = sealEvidence({
      version: 1,
      ruleId: '990406',
      windowFrom: iso(FIRST - 40 * MINUTE),
      windowTo: iso(lastMs + 5 * MINUTE),
      firstSeenAt: iso(FIRST),
      lastSeenAt: iso(lastMs),
      client,
      clientClass: 'direct',
      host: 'loja.example.com',
      route: ROUTE,
      routeKind: 'login',
      routeSemantics: 'observed',
      counters: {
        requests: 14,
        blocked: 0,
        errors: 0,
        toolRequests: 0,
        probes: 0,
        distinctPaths: 1,
        attempts: 13,
        failures: 12,
        successes: 1,
        clients: 1,
        answered: 0,
      },
      blockedPercent: 0,
      statuses: [
        { status: '401', count: 12 },
        { status: '2xx', count: 1 },
      ],
      probeFamilies: [],
      routes: [{ path: ROUTE, count: 13 }],
      clients: [],
      userAgents: { families: [], sample: null },
      samples: [],
      pointers: [],
      truncated: false,
      notes: ['valid_account_possible'],
    });
    const hour = iso(Math.floor(lastMs / HOUR) * HOUR);
    return {
      tenantId: target.tenantId,
      accountId: target.accountId,
      source: 'aws',
      sourceEventId: key,
      occurredAt: iso(lastMs),
      severity: 'high',
      ruleId: '990406',
      ruleLevel: 10,
      title: 'Falhas de login seguidas de sucesso (possível acesso indevido)',
      logSource: 'alb',
      eventName: '12 falhas de login e depois 1 sucesso na mesma rota, em 60 min',
      region: REGION,
      resource: 'alb:app/loja/0123456789abcdef',
      actorUser: null,
      actorType: null,
      accessKeyId: null,
      sourceIp: client,
      mitreTactics: ['Credential Access', 'Initial Access'],
      mitreTechniques: ['T1078', 'T1110'],
      recurrence: { lastSeenAt: hour, chainKey: key, sourceEventId: `${key}@${hour}` },
      evidence,
      correlation: { firstSeenAt: iso(FIRST), lastSeenAt: iso(lastMs), keys: [`web:actor:${client}`] },
    };
  }

  const authorize = () => Promise.resolve();
  const hold = (checks: LoginChecks, target: Site, draft: WebFindingDraft, at = NOW) =>
    checks.hold({ tenantId: target.tenantId, sourceId: target.albId }, draft, new Date(at), authorize);
  const findings = (tenantId: string) =>
    prisma.finding.findMany({
      where: { tenantId, ruleId: '990406' },
      select: { eventName: true, sourceIp: true, evidence: { select: { data: true } } },
    });
  const notesOf = (finding: { evidence: { data: unknown } | null }) =>
    (finding.evidence?.data as { notes?: string[] } | undefined)?.notes ?? [];
  const checkOf = (tenantId: string) =>
    prisma.webLoginCheck.findFirstOrThrow({
      where: { tenantId },
      select: { state: true, draft: true, notes: true, checkFrom: true, checkTo: true, readyAt: true },
    });

  it('1. sem o cabeçalho do visitante: espera o log do WAF e alerta com a nota; a consulta só agrega e é medida', async () => {
    const target = await site('cabeçalho', { header: 'x-demo-visitor' });
    const { fake, checks, setClock } = checker(target.tenantId);
    const draft = draftOf(target);
    // Às 15:25 o log do WAF do período ainda não chegou: o achado espera, sem alerta e sem consulta.
    setClock(LAST + 5 * MINUTE);
    expect(await hold(checks, target, draft, LAST + 5 * MINUTE)).toBeNull();
    await checks.resolve(new AbortController().signal);
    expect(fake.started).toHaveLength(0);
    expect(await findings(target.tenantId)).toHaveLength(0);
    const waiting = await checkOf(target.tenantId);
    expect(waiting).toMatchObject({ state: 'pending', checkFrom: new Date(FIRST), checkTo: new Date(LAST) });
    expect(waiting.readyAt.getTime()).toBe(LAST + MINUTE + 10 * MINUTE);

    setClock(NOW);
    fake.rows = [loginRow({ with_header: '1' })];
    await checks.resolve(new AbortController().signal);
    expect(fake.started).toHaveLength(1);
    const [query] = fake.started;
    expect(query).toMatchObject({ logGroup: GROUP, startTime: (FIRST - MINUTE) / 1000 });
    expect(query?.query).toContain('[Xx]-[Dd][Ee][Mm][Oo]-[Vv][Ii][Ss][Ii][Tt][Oo][Rr]');
    expect(query?.query).not.toContain(CLIENT);
    const [finding] = await findings(target.tenantId);
    expect(finding?.sourceIp).toBe(CLIENT);
    expect(finding?.eventName).toContain('sem o cabeçalho do visitante');
    expect(notesOf(finding ?? { evidence: null })).toContain('waf_no_visitor_header');
    expect(await checkOf(target.tenantId)).toMatchObject({
      state: 'alerted',
      draft: null,
      notes: ['waf_no_visitor_header'],
    });
    // O que a consulta varreu entra no medidor do grupo; as linhas não contam de novo.
    const analyzed = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { sourceId: target.wafId } });
    expect(analyzed.queries).toBe(1);
    expect(Number(analyzed.records)).toBe(0);
    expect(Number(analyzed.bytesScanned)).toBe(fake.bytesPerQuery);
    expect(checks.takeCounts()).toMatchObject({ held: 1, alerted: 1, dropped: 0, unchecked: 0, queries: 1 });

    // A atualização seguinte do mesmo alerta sai na hora, com a nota.
    const counters = { ...draft.evidence.counters, failures: 15 };
    const later = await hold(checks, target, { ...draft, evidence: { ...draft.evidence, counters } });
    expect(later?.evidence.notes).toContain('waf_no_visitor_header');
  });

  it('2. impressão TLS de ferramenta: alerta com a nota, sem cabeçalho definido', async () => {
    const target = await site('impressão');
    const { fake, checks } = checker(target.tenantId);
    await hold(checks, target, draftOf(target));
    fake.rows = [loginRow({ ja4: JA4_TOOL })];
    await checks.resolve(new AbortController().signal);
    expect(fake.started[0]?.query).not.toContain('with_header');
    const [finding] = await findings(target.tenantId);
    expect(notesOf(finding ?? { evidence: null })).toEqual(['valid_account_possible', 'waf_tool_ja4']);
    expect(finding?.eventName).toContain('impressão TLS de ferramenta');
  });

  it('3. o log do WAF lido e nenhum sinal: nada sai; fica só a decisão, e a atividade nova volta a esperar', async () => {
    const target = await site('limpo', { header: 'x-demo-visitor' });
    const { fake, checks, setClock } = checker(target.tenantId);
    const draft = draftOf(target);
    await hold(checks, target, draft);
    fake.rows = [loginRow({ with_header: '13' })];
    await checks.resolve(new AbortController().signal);
    expect(await findings(target.tenantId)).toHaveLength(0);
    expect(await checkOf(target.tenantId)).toMatchObject({ state: 'dropped', draft: null, notes: [] });
    expect(checks.takeCounts()).toMatchObject({ dropped: 1, alerted: 0, unchecked: 0 });
    // A reavaliação do motor (o mesmo período) não espera de novo nem alerta.
    expect(await hold(checks, target, draft)).toBeNull();
    expect(await checkOf(target.tenantId)).toMatchObject({ state: 'dropped' });
    // Atividade depois do período conferido: volta a esperar, e a nova conferência acha o sinal.
    const lastMs = LAST + 30 * MINUTE;
    expect(await hold(checks, target, draftOf(target, { lastMs, key: draft.sourceEventId }))).toBeNull();
    expect(await checkOf(target.tenantId)).toMatchObject({ state: 'pending', checkTo: new Date(lastMs) });
    setClock(lastMs + 12 * MINUTE);
    fake.rows = [
      loginRow({ with_header: '13' }),
      loginRow({
        agent: 'python-requests',
        ua_sample: 'python-requests/2.32.3',
        requests: '4',
        with_header: '0',
      }),
    ];
    await checks.resolve(new AbortController().signal);
    const [finding] = await findings(target.tenantId);
    expect(notesOf(finding ?? { evidence: null })).toEqual(
      expect.arrayContaining(['waf_no_visitor_header', 'waf_tool_ja4']),
    );
  });

  it('4. sem como conferir: o endereço fora do log do WAF, a consulta recusada, o grupo retirado; alerta como antes', async () => {
    // O endereço não aparece no log do WAF do período.
    const absent = await site('ausente');
    const first = checker(absent.tenantId);
    await hold(first.checks, absent, draftOf(absent));
    first.fake.rows = [loginRow({ ip: '203.0.113.9' })];
    await first.checks.resolve(new AbortController().signal);
    const [unseen] = await findings(absent.tenantId);
    expect(notesOf(unseen ?? { evidence: null })).toContain('waf_unchecked');
    expect(unseen?.eventName).toBe('12 falhas de login e depois 1 sucesso na mesma rota, em 60 min');

    // A AWS recusa a consulta.
    const denied = await site('recusa');
    const second = checker(denied.tenantId);
    await hold(second.checks, denied, draftOf(denied));
    second.fake.failWith = 'AccessDeniedException';
    await second.checks.resolve(new AbortController().signal);
    const [refused] = await findings(denied.tenantId);
    expect(notesOf(refused ?? { evidence: null })).toContain('waf_unchecked');
    expect(second.checks.takeCounts()).toMatchObject({ unchecked: 1, failed: 1 });

    // O grupo do WAF saiu da coleta enquanto o achado esperava: sai como antes, sem consulta.
    const withdrawn = await site('retirado');
    const third = checker(withdrawn.tenantId);
    await hold(third.checks, withdrawn, draftOf(withdrawn));
    await prisma.awsSource.update({
      where: { id: withdrawn.wafId },
      data: { revokedAt: new Date(NOW), state: 'revoked' },
    });
    await third.checks.resolve(new AbortController().signal);
    expect(third.fake.started).toHaveLength(0);
    const [late] = await findings(withdrawn.tenantId);
    expect(notesOf(late ?? { evidence: null })).toContain('waf_unchecked');
  });

  it('o balanceador posto para observar, ou retirado, não recebe o alerta guardado', async () => {
    const observing = await site('observando');
    const first = checker(observing.tenantId);
    await hold(first.checks, observing, draftOf(observing));
    await prisma.webSourceSettings.updateMany({
      where: { sourceId: observing.albId },
      data: { mode: 'observe' },
    });
    await first.checks.resolve(new AbortController().signal);
    expect(await findings(observing.tenantId)).toHaveLength(0);
    expect(await prisma.webLoginCheck.count({ where: { tenantId: observing.tenantId } })).toBe(0);

    const revoked = await site('retirado-alb');
    const second = checker(revoked.tenantId);
    await hold(second.checks, revoked, draftOf(revoked));
    await prisma.awsSource.update({
      where: { id: revoked.albId },
      data: { revokedAt: new Date(NOW), state: 'revoked' },
    });
    second.fake.rows = [loginRow({ ja4: JA4_TOOL })];
    await second.checks.resolve(new AbortController().signal);
    expect(await findings(revoked.tenantId)).toHaveLength(0);
    expect(await prisma.webLoginCheck.count({ where: { tenantId: revoked.tenantId } })).toBe(0);
  });

  it('a espera é do sistema e de um cliente só; passadas 24 h, sai', async () => {
    const a = await site('isolamento A');
    const b = await site('isolamento B');
    const { checks, setClock } = checker(a.tenantId);
    await hold(checks, a, draftOf(a));
    expect(await prisma.forTenant(b.tenantId).webLoginCheck.count()).toBe(0);
    expect(await prisma.forTenant(a.tenantId).webLoginCheck.count()).toBe(1);
    // Só o sistema grava: no escopo do cliente, a escrita é recusada antes do banco (síncrona).
    expect(() => prisma.forTenant(a.tenantId).webLoginCheck.deleteMany({ where: {} })).toThrow(
      TenantScopeViolation,
    );
    setClock(NOW + 25 * HOUR);
    await checks.resolve(new AbortController().signal);
    expect(await prisma.webLoginCheck.count({ where: { tenantId: a.tenantId } })).toBe(0);
  });
});
