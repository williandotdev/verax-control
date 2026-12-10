import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import { GetQueryResultsCommand, StartQueryCommand } from '@aws-sdk/client-cloudwatch-logs';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { analyzedUsageSchema, findingEvidenceSchema } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FindingStore } from '../src/alerts/finding-store.js';
import type { DiscoveryClientFactory } from '../src/aws/discovery/clients.js';
import { CollectorCursors } from '../src/collectors/collector-cursor.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { findWazuhSourceRows, toWazuhSources } from '../src/aws/wazuh-sources.js';
import { WAF_WINDOW_MS } from '../src/waf-insights/queries.js';
import {
  WAF_INSIGHTS_SOURCES_PER_RUN,
  WafInsights,
  wafInsightsStream,
} from '../src/waf-insights/waf-insights-job.js';
import { createSignedInUser } from './support/auth-helpers.js';
import { createApp } from './support/create-app.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** O relógio dos testes: 15:17, com a janela das 15:00 às 15:05 já assentada (10 min depois do fim). */
const NOW = Date.UTC(2026, 11, 4, 15, 17, 0);
const REGION = 'us-east-1';
const GROUP = 'aws-waf-logs-loja-api';
const JA4_SCRIPT = 't13d1516h2_8daaf6152771_b0da82dd1658';
const JA4_PROXY = 't12i0909h1_76e208dd3e22_ed8a5a6b3e4f';
const JA4_BROWSER = 't13d1516h2_8daaf6152771_02713d6af862';

type Row = Record<string, string>;

/** O CloudWatch Logs falso: responde às consultas pelo texto, e anota o que chegou. */
class FakeInsights {
  readonly started: { logGroup: string; query: string; startTime: number; endTime: number }[] = [];
  ja4Rows: Row[] = [];
  routeRows: Row[] = [];
  blockedRows: Row[] = [];
  bytesPerQuery = 50_000_000;
  failWith: string | null = null;
  /** O erro da AWS por grupo (os outros grupos respondem). */
  readonly failGroups = new Map<string, string>();
  private readonly queries = new Map<string, 'ja4' | 'routes' | 'blocked'>();

  send(command: unknown): Promise<unknown> {
    if (command instanceof StartQueryCommand) {
      const failure = this.failGroups.get(command.input.logGroupNames?.[0] ?? '') ?? this.failWith;
      if (failure !== null) {
        return Promise.reject(Object.assign(new Error(failure), { name: failure }));
      }
      const query = command.input.queryString ?? '';
      this.started.push({
        logGroup: command.input.logGroupNames?.[0] ?? '',
        query,
        startTime: command.input.startTime ?? 0,
        endTime: command.input.endTime ?? 0,
      });
      const queryId = randomUUID();
      this.queries.set(
        queryId,
        query.includes('by ja4, route') ? 'routes' : query.includes('by ip, rule') ? 'blocked' : 'ja4',
      );
      return Promise.resolve({ queryId });
    }
    if (command instanceof GetQueryResultsCommand) {
      const kind = this.queries.get(command.input.queryId ?? '');
      const rows = kind === 'routes' ? this.routeRows : kind === 'blocked' ? this.blockedRows : this.ja4Rows;
      return Promise.resolve({
        status: 'Complete',
        statistics: { bytesScanned: this.bytesPerQuery, recordsScanned: 100_000 },
        results: rows.map((row) => Object.entries(row).map(([field, value]) => ({ field, value }))),
      });
    }
    return Promise.reject(new Error('comando inesperado'));
  }
}

const insightsTime = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace('Z', '');
const WINDOW_START = Date.UTC(2026, 11, 4, 15, 0, 0);

/** Um cliente de script percorrendo saldos e um JA4 espalhado em muitos endereços, no meio do navegador comum. */
function attackRows(fake: FakeInsights): void {
  fake.ja4Rows = [
    {
      ja4: JA4_BROWSER,
      requests: '900',
      allowed_requests: '900',
      clients: '300',
      agents: '20',
      countries: '2',
      first_at: insightsTime(WINDOW_START),
      last_at: insightsTime(WINDOW_START + 4 * MINUTE),
      ip_sample: '203.0.113.80',
      ua_sample: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
    },
    {
      ja4: JA4_PROXY,
      requests: '60',
      allowed_requests: '60',
      clients: '58',
      agents: '40',
      countries: '6',
      first_at: insightsTime(WINDOW_START + MINUTE),
      last_at: insightsTime(WINDOW_START + 4 * MINUTE),
      ip_sample: '203.0.113.50',
      ua_sample: 'python-httpx/0.27.0',
    },
  ];
  fake.routeRows = [
    {
      ja4: JA4_SCRIPT,
      route: '/api/v2/wallet/0/balance',
      action: 'ALLOW',
      agent: 'python-requests',
      rule: '-',
      requests: '45',
      clients: '1',
      identifiers: '45',
      first_at: insightsTime(WINDOW_START + MINUTE),
      last_at: insightsTime(WINDOW_START + 3 * MINUTE),
      ip_sample: '198.51.100.7',
      ua_sample: 'python-requests/2.32.3',
    },
  ];
}

describe('o log do WAF de passagem (tarefa waf-insights)', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
  });

  afterAll(async () => {
    await app.close();
  });

  async function newSource(name: string, overrides: { tenantId?: string; group?: string } = {}) {
    const group = overrides.group ?? GROUP;
    const tenantId =
      overrides.tenantId ??
      (await prisma.tenant.create({ data: { name: `Cliente Demo (${name})` }, select: { id: true } })).id;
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
    const source = await prisma.awsSource.create({
      data: {
        tenantId,
        cloudAccountId: account.id,
        kind: 'cloudwatch_log_group',
        region: REGION,
        resourceId: group,
        name: group,
        details: { destinationType: 'cloudwatch', logGroup: group, category: 'waf' },
        method: 'cloudwatch',
        availability: 'available',
        loggingState: null,
        permission: 'granted',
        origin: 'discovered',
        authorizedAt: new Date(NOW - 2 * HOUR),
        authorizedBy: 'usuario-de-teste',
        collectFrom: new Date('2026-12-04'),
        state: 'authorized',
        stateCode: 'awaiting_collector',
      },
      select: { id: true },
    });
    return { tenantId, accountRow: account.id, accountId: account.accountId, sourceId: source.id };
  }

  function newTask(tenantIds: string[], options: { dailyScanBytes?: number; now?: number } = {}) {
    const fake = new FakeInsights();
    const clients = (() => ({ logs: () => fake })) as unknown as DiscoveryClientFactory;
    const credentials = { credentialsFor: () => () => Promise.reject(new Error('sem rede nos testes')) };
    let clock = options.now ?? NOW;
    const task = new WafInsights(prisma, credentials, clients, {
      name: `waf-insights-${randomUUID().slice(0, 8)}`,
      now: () => new Date(clock),
      sleep: () => Promise.resolve(),
      tenantIds,
      ...(options.dailyScanBytes !== undefined && { dailyScanBytes: options.dailyScanBytes }),
    });
    return {
      fake,
      task,
      advance: (ms: number) => {
        clock += ms;
      },
    };
  }

  const findings = (tenantId: string) =>
    prisma.finding.findMany({
      where: { tenantId },
      select: {
        id: true,
        ruleId: true,
        logSource: true,
        source: true,
        resource: true,
        sourceIp: true,
        severity: true,
        evidence: { select: { version: true, data: true } },
      },
      orderBy: { ruleId: 'asc' },
    });

  it('analisa a janela na conta do cliente: só agregados, os achados com a evidência, o volume analisado à parte', async () => {
    const site = await newSource('ataque');
    const { fake, task } = newTask([site.tenantId]);
    attackRows(fake);
    const report = await task.runOnce();
    // A primeira janela é de 1 h antes (14:15); até 3 janelas por execução, duas consultas cada.
    expect(report).toMatchObject({ status: 'done', sources: 1, queries: 6, windows: 3, failed: 0 });
    expect(fake.started).toHaveLength(6);
    expect(new Set(fake.started.map((query) => query.logGroup))).toEqual(new Set([GROUP]));
    const firstFrom = Math.min(...fake.started.map((query) => query.startTime)) * 1000;
    expect(firstFrom).toBe(NOW - HOUR - 2 * MINUTE);

    const found = await findings(site.tenantId);
    const rules = found.map((finding) => finding.ruleId);
    expect(rules).toEqual(expect.arrayContaining(['990700', '990702', '990704']));
    for (const finding of found) {
      expect(finding).toMatchObject({ logSource: 'waf', source: 'aws', resource: `waf-logs:${GROUP}` });
      expect(finding.evidence?.version).toBe(2);
    }
    expect(found.find((finding) => finding.ruleId === '990704')).toMatchObject({
      sourceIp: '198.51.100.7',
      severity: 'high',
    });
    expect(found.find((finding) => finding.ruleId === '990702')?.sourceIp).toBeNull();

    // A evidência sai pela rota do achado, no contrato do painel.
    const admin = await createSignedInUser(app, { role: 'admin_cliente', tenantId: site.tenantId });
    const evidence = await request(app.getHttpServer())
      .get(`/v1/findings/${found[0]?.id ?? ''}/evidence`)
      .set('Cookie', admin.cookie)
      .expect(200);
    const parsed = findingEvidenceSchema.parse(evidence.body);
    expect(parsed.evidence?.version).toBe(2);

    // O volume analisado: as duas consultas da janela, fora do medidor do plano.
    const analyzed = await prisma.analyzedUsageDay.findMany({ where: { tenantId: site.tenantId } });
    expect(analyzed).toHaveLength(1);
    // Sem IP nas listas de bloqueio: nada a contar, e as janelas contam como contadas inteiras.
    expect(analyzed[0]).toMatchObject({ queries: 6, windows: 3, skipped: 0, countedWindows: 3 });
    expect(Number(analyzed[0]?.bytesScanned)).toBe(6 * fake.bytesPerQuery);
    expect(await prisma.ingestUsage.count({ where: { tenantId: site.tenantId } })).toBe(0);
    expect(await prisma.ingestUsageDay.count({ where: { tenantId: site.tenantId } })).toBe(0);

    // A fonte está coletando; o cursor está no fim da janela.
    expect(
      await prisma.awsSource.findUniqueOrThrow({ where: { id: site.sourceId }, select: { state: true } }),
    ).toEqual({ state: 'collecting' });
    const cursor = await new CollectorCursors(prisma).read(
      { cloudAccountId: site.accountRow, stream: wafInsightsStream(GROUP), region: REGION },
      new Date(NOW),
    );
    expect(cursor.cursorAt?.getTime()).toBe(firstFrom + 3 * WAF_WINDOW_MS);

    // A linha de base aprendeu a impressão do navegador (só o resumo); a do ataque, que gerou achado, ficou de fora.
    const learned = await prisma.tenantBaseline.findMany({
      where: { tenantId: site.tenantId, kind: 'waf_ja4' },
      select: { value: true },
    });
    expect(learned).toHaveLength(1);
    expect(learned[0]?.value).toMatch(/^[0-9a-f]{32}$/);
    expect(report.truncated).toBe(0);
    // A primeira execução do arquivo aquece a API e o login (scrypt e MFA): o tempo padrão não basta no Windows.
  }, 120_000);

  it('cada janela uma vez: até 3 por execução, e a mesma atividade não duplica o achado', async () => {
    const site = await newSource('janelas');
    const { fake, task, advance } = newTask([site.tenantId]);
    attackRows(fake);
    const first = await task.runOnce();
    expect(first.windows).toBe(3);
    const before = (await findings(site.tenantId)).length;
    // Logo depois, ainda não está na hora (a próxima leitura é 1 min depois da última janela lida).
    expect(await task.runOnce()).toMatchObject({ notDue: 1, queries: 0 });
    advance(7 * MINUTE);
    const second = await task.runOnce();
    expect(second.windows).toBeGreaterThanOrEqual(1);
    expect(second.windows).toBeLessThanOrEqual(3);
    // A mesma atividade (a mesma hora) cai nas mesmas chaves.
    expect((await findings(site.tenantId)).length).toBe(before);
    const analyzed = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(analyzed.windows).toBe(first.windows + second.windows);
  });

  it('os grupos em recuo não ocupam a vaga: com 20 recusados, o 21º, que tem permissão, é lido', async () => {
    const tenantId = (
      await prisma.tenant.create({ data: { name: 'Cliente Demo (vagas)' }, select: { id: true } })
    ).id;
    const refused = Array.from(
      { length: WAF_INSIGHTS_SOURCES_PER_RUN },
      (_, i) => `aws-waf-logs-recusado-${i}`,
    );
    for (const group of refused) await newSource(`vagas ${group}`, { tenantId, group });
    const healthy = await newSource('vagas saudável', { tenantId, group: 'aws-waf-logs-saudavel' });
    // O saudável já tinha sido lido (a ordem antiga, pela última leitura, o deixava sempre atrás dos recusados).
    await prisma.awsSource.update({
      where: { id: healthy.sourceId },
      data: { lastSyncAt: new Date(NOW - HOUR), state: 'collecting' },
    });
    const { fake, task, advance } = newTask([tenantId]);
    attackRows(fake);
    for (const group of refused) fake.failGroups.set(group, 'AccessDeniedException');
    const first = await task.runOnce();
    expect(first).toMatchObject({ sources: 21, deferred: 1, failed: 20, windows: 0 });
    advance(3 * MINUTE);
    const second = await task.runOnce();
    expect(second).toMatchObject({ sources: 21, notDue: 20, failed: 0 });
    expect(second.windows).toBeGreaterThanOrEqual(1);
    expect(new Set(fake.started.map((query) => query.logGroup))).toContain('aws-waf-logs-saudavel');
  });

  it('a janela paga cuja gravação falha: o volume entra, o cursor recua e a fonte conta a falha', async () => {
    const site = await newSource('falha na gravação');
    const { fake, task, advance } = newTask([site.tenantId]);
    attackRows(fake);
    const persist = vi
      .spyOn(FindingStore.prototype, 'persist')
      .mockRejectedValue(new Error('lock da conta preso'));
    try {
      const report = await task.runOnce();
      expect(report).toMatchObject({ windows: 0, queries: 2, failed: 1, failures: { detect_failed: 1 } });
    } finally {
      persist.mockRestore();
    }
    // A varredura foi cobrada: está no volume analisado (e conta no teto do dia), sem a janela.
    const paid = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(paid).toMatchObject({ queries: 2, windows: 0 });
    expect(Number(paid.bytesScanned)).toBe(2 * fake.bytesPerQuery);
    // O cursor não andou e recuou: a execução seguinte não consulta de novo na hora.
    const key = { cloudAccountId: site.accountRow, stream: wafInsightsStream(GROUP), region: REGION };
    const cursor = await new CollectorCursors(prisma).read(key, new Date(NOW));
    expect(cursor).toMatchObject({ cursorAt: null, failures: 1 });
    expect(cursor.nextRunAt.getTime()).toBeGreaterThan(NOW);
    expect(await task.runOnce()).toMatchObject({ notDue: 1, queries: 0 });
    // Passado o recuo, a janela é lida de novo e conta uma vez.
    advance(6 * MINUTE);
    const retry = await task.runOnce();
    expect(retry.failed).toBe(0);
    expect(retry.windows).toBeGreaterThanOrEqual(1);
    const after = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(after.windows).toBe(retry.windows);
    expect(after.queries).toBe(2 + retry.queries);
  });

  it('a consulta que chega ao teto de linhas: a janela conta como truncada, no relatório e na fonte', async () => {
    const site = await newSource('teto de linhas');
    const { fake, task } = newTask([site.tenantId]);
    attackRows(fake);
    const browser = fake.ja4Rows[0];
    if (browser === undefined) throw new Error('sem a linha do navegador');
    fake.ja4Rows = Array.from({ length: 10_000 }, () => browser);
    fake.routeRows = [];
    const report = await task.runOnce();
    expect(report.windows).toBeGreaterThanOrEqual(1);
    expect(report.truncated).toBe(report.windows);
    expect(
      await prisma.awsSource.findUniqueOrThrow({ where: { id: site.sourceId }, select: { stateCode: true } }),
    ).toEqual({ stateCode: 'waf_rows_capped' });
  });

  it('o Wazuh nunca lê o grupo do WAF: a lista do manager fica de fora dele', async () => {
    const site = await newSource('wazuh');
    const rows = await findWazuhSourceRows(prisma, [site.tenantId]);
    const list = toWazuhSources(rows);
    expect(JSON.stringify(list)).not.toContain(GROUP);
  });

  it('sem a permissão das consultas: a fonte fica com a ação negada, nada é analisado e o cursor não anda', async () => {
    const site = await newSource('sem permissão');
    const { fake, task } = newTask([site.tenantId]);
    fake.failWith = 'AccessDeniedException';
    const report = await task.runOnce();
    expect(report).toMatchObject({ windows: 0, failed: 1, failures: { 'logs:StartQuery': 1 } });
    expect(
      await prisma.awsSource.findUniqueOrThrow({
        where: { id: site.sourceId },
        select: { state: true, stateCode: true, permission: true, permissionDetail: true },
      }),
    ).toEqual({
      state: 'permission_error',
      stateCode: 'logs:StartQuery',
      permission: 'missing',
      permissionDetail: 'logs:StartQuery',
    });
    expect(await prisma.analyzedUsageDay.count({ where: { tenantId: site.tenantId } })).toBe(0);
    expect(await findings(site.tenantId)).toEqual([]);
    // O recuo: a execução seguinte não tenta de novo (cada tentativa é uma linha no CloudTrail do cliente).
    fake.failWith = null;
    expect(await task.runOnce()).toMatchObject({ notDue: 1, queries: 0 });
  });

  it('o grupo apagado: a fonte some (source_missing)', async () => {
    const site = await newSource('apagado');
    const { fake, task } = newTask([site.tenantId]);
    fake.failWith = 'ResourceNotFoundException';
    await task.runOnce();
    expect(
      await prisma.awsSource.findUniqueOrThrow({
        where: { id: site.sourceId },
        select: { state: true, stateCode: true },
      }),
    ).toEqual({ state: 'source_missing', stateCode: 'not_found' });
  });

  it('o teto do dia: as janelas passam a ser puladas e contadas, sem consulta, e a fonte diz por quê', async () => {
    const site = await newSource('teto');
    const { fake, task } = newTask([site.tenantId], { dailyScanBytes: 1 });
    attackRows(fake);
    // A primeira janela é consultada (o dia ainda está em zero); a seguinte já passou do teto.
    const report = await task.runOnce();
    expect(report.queries).toBe(2);
    expect(report.skipped).toBeGreaterThanOrEqual(1);
    const analyzed = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(analyzed.queries).toBe(2);
    expect(analyzed.skipped).toBeGreaterThanOrEqual(1);
    expect(
      await prisma.awsSource.findUniqueOrThrow({ where: { id: site.sourceId }, select: { stateCode: true } }),
    ).toEqual({ stateCode: 'waf_scan_budget' });
  });

  /** Uma lista do WAF da conta, com os valores, como a tarefa `waf-blocks` a guarda. */
  async function wafList(
    site: { tenantId: string; accountRow: string },
    name: string,
    usage: 'block' | 'allow',
    values: string[],
  ) {
    const list = await prisma.wafList.create({
      data: {
        tenantId: site.tenantId,
        cloudAccountId: site.accountRow,
        kind: 'ip_set',
        key: `arn:aws:wafv2:${REGION}:111111111111:regional/ipset/${name}/${randomUUID()}`,
        name,
        region: REGION,
        scope: 'REGIONAL',
        usage,
        origin: 'customer_automation',
        entryCount: values.length,
        firstSeenAt: new Date(NOW - 24 * HOUR),
        lastSeenAt: new Date(NOW - 5 * MINUTE),
      },
      select: { id: true },
    });
    await prisma.wafListEntry.createMany({
      data: values.map((value) => ({
        tenantId: site.tenantId,
        listId: list.id,
        kind: 'ip',
        value,
        firstSeenAt: new Date(NOW - 24 * HOUR),
      })),
    });
  }

  /** A resposta da consulta das barradas: os IPs das listas, um de liberação e um de fora. */
  function blockedRows(fake: FakeInsights): void {
    const row = (ip: string, rule: string, requests: number) => ({
      ip,
      rule,
      requests: String(requests),
      last_at: insightsTime(WINDOW_START + 2 * MINUTE),
    });
    fake.blockedRows = [
      row('198.51.100.7', 'BloquearAuto', 40),
      row('198.51.100.7', 'AWS-AWSManagedRulesCommonRuleSet', 2),
      row('203.0.113.80', 'BloquearNaApi', 10),
      row('192.0.2.5', 'Limite-Por-IP', 5),
      row('192.0.2.99', 'Default_Action', 100),
    ];
  }

  it('as barradas dos IPs das listas de bloqueio: a terceira consulta, sem IP no texto, gravada uma vez por janela', async () => {
    const site = await newSource('barradas');
    await wafList(site, 'BloquearAuto', 'block', ['198.51.100.7/32', '203.0.113.0/24']);
    await wafList(site, 'Escritorio', 'allow', ['192.0.2.5/32']);
    const { fake, task } = newTask([site.tenantId]);
    attackRows(fake);
    blockedRows(fake);
    const report = await task.runOnce();
    expect(report).toMatchObject({ windows: 3, queries: 9, counted: 3, failed: 0 });
    const blockedQueries = fake.started.filter((query) => query.query.includes('by ip, rule'));
    expect(blockedQueries).toHaveLength(3);
    // Nada do cliente no texto: nem os endereços das listas, nem o grupo.
    for (const { query } of fake.started) {
      for (const text of ['198.51.100', '203.0.113', '192.0.2', GROUP]) expect(query).not.toContain(text);
    }
    const counts = await prisma.wafBlockedCount.findMany({
      where: { tenantId: site.tenantId },
      select: { sourceId: true, value: true, rule: true, requests: true, lastAt: true },
      orderBy: [{ value: 'asc' }, { rule: 'asc' }],
    });
    // As três janelas somam no mesmo dia; o IP da lista de liberação e o de fora não entram.
    expect(counts.map(({ value, rule, requests }) => [value, rule, Number(requests)])).toEqual([
      ['198.51.100.7/32', 'AWS-AWSManagedRulesCommonRuleSet', 6],
      ['198.51.100.7/32', 'BloquearAuto', 120],
      ['203.0.113.0/24', 'BloquearNaApi', 30],
    ]);
    expect(counts.every((count) => count.sourceId === site.sourceId)).toBe(true);
    expect(counts[0]?.lastAt.toISOString()).toBe(new Date(WINDOW_START + 2 * MINUTE).toISOString());
    const analyzed = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(analyzed).toMatchObject({ queries: 9, windows: 3, countedWindows: 3 });
    expect(Number(analyzed.bytesScanned)).toBe(9 * fake.bytesPerQuery);
    // A próxima execução não chega antes da hora: nada soma de novo.
    expect(await task.runOnce()).toMatchObject({ notDue: 1, queries: 0 });
    expect(await prisma.wafBlockedCount.count({ where: { tenantId: site.tenantId } })).toBe(3);
  });

  it('as barradas param num terço do teto do dia, e a falha da consulta delas não para a janela', async () => {
    const site = await newSource('barradas no teto');
    await wafList(site, 'BloquearAuto', 'block', ['198.51.100.7/32']);
    // 400 MB por dia (50 MB por consulta): a primeira janela (150 MB) conta; dali em diante, só as duas de sempre.
    const { fake, task } = newTask([site.tenantId], { dailyScanBytes: 400_000_000 });
    attackRows(fake);
    blockedRows(fake);
    const report = await task.runOnce();
    expect(report).toMatchObject({ windows: 3, queries: 7, counted: 1 });
    const analyzed = await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: site.tenantId } });
    expect(analyzed).toMatchObject({ windows: 3, countedWindows: 1 });
    const auto = await prisma.wafBlockedCount.findFirstOrThrow({
      where: { tenantId: site.tenantId, rule: 'BloquearAuto' },
    });
    expect(Number(auto.requests)).toBe(40);

    // A consulta das barradas recusada: as detecções e o cursor seguem, a janela fica sem a contagem.
    const other = await newSource('barradas com falha');
    await wafList(other, 'BloquearAuto', 'block', ['198.51.100.7/32']);
    const failing = newTask([other.tenantId]);
    attackRows(failing.fake);
    const send = failing.fake.send.bind(failing.fake);
    failing.fake.send = (command: unknown) =>
      command instanceof StartQueryCommand && (command.input.queryString ?? '').includes('by ip, rule')
        ? Promise.reject(
            Object.assign(new Error('MalformedQueryException'), { name: 'MalformedQueryException' }),
          )
        : send(command);
    expect(await failing.task.runOnce()).toMatchObject({ windows: 3, counted: 0, failed: 0 });
    expect(
      await prisma.analyzedUsageDay.findFirstOrThrow({ where: { tenantId: other.tenantId } }),
    ).toMatchObject({ windows: 3, countedWindows: 0 });
    expect(await prisma.wafBlockedCount.count({ where: { tenantId: other.tenantId } })).toBe(0);
  });

  it('a lista de IOCs com impressões JA4 vale no log do WAF (990603), com a regra do cliente no recurso', async () => {
    const site = await newSource('ioc ja4');
    const list = await prisma.detectionList.create({
      data: { tenantId: site.tenantId, name: 'JA4 do incidente', kind: 'ja4', purpose: 'ioc' },
      select: { id: true },
    });
    await prisma.detectionListEntry.create({
      data: { tenantId: site.tenantId, listId: list.id, value: JA4_PROXY },
    });
    const rule = await prisma.detectionRule.create({
      data: {
        tenantId: site.tenantId,
        kind: 'ioc_match',
        name: 'Atacante do incidente',
        level: 12,
        mode: 'alert',
        observeUntil: null,
        spec: { specVersion: 1, listIds: [list.id], albTraffic: true, findings: false },
      },
      select: { id: true },
    });
    const { fake, task } = newTask([site.tenantId]);
    attackRows(fake);
    await task.runOnce();
    const ioc = (await findings(site.tenantId)).find((finding) => finding.ruleId === '990603');
    expect(ioc).toMatchObject({ resource: `detection:${rule.id}`, severity: 'critical', logSource: 'waf' });
    expect(
      await prisma.detectionRule.findUniqueOrThrow({ where: { id: rule.id }, select: { matchCount: true } }),
    ).toEqual({ matchCount: 1 });
    // A mesma impressão na janela seguinte, na mesma hora, não conta de novo.
  });

  it('a fonte revogada sai: nada é consultado', async () => {
    const site = await newSource('revogada');
    await prisma.awsSource.update({
      where: { id: site.sourceId },
      data: { revokedAt: new Date(NOW - MINUTE), state: 'revoked' },
    });
    const { fake, task } = newTask([site.tenantId]);
    expect(await task.runOnce()).toMatchObject({ sources: 0, queries: 0 });
    expect(fake.started).toEqual([]);
  });

  it('GET /v1/plan/analyzed: só o do cliente da sessão, só para quem lê o plano', async () => {
    const mine = await newSource('analisado A');
    const other = await newSource('analisado B');
    for (const [site, bytes] of [
      [mine, 7_000_000_000],
      [other, 9_000_000_000],
    ] as const) {
      await prisma.analyzedUsageDay.create({
        data: {
          tenantId: site.tenantId,
          sourceId: site.sourceId,
          day: new Date(new Date().toISOString().slice(0, 10)),
          bytesScanned: BigInt(bytes),
          records: 1_000n,
          queries: 4,
          windows: 2,
        },
      });
    }
    const admin = await createSignedInUser(app, { role: 'admin_cliente', tenantId: mine.tenantId });
    const response = await request(app.getHttpServer())
      .get('/v1/plan/analyzed')
      .set('Cookie', admin.cookie)
      .expect(200);
    const body = analyzedUsageSchema.parse(response.body);
    expect(body.sources.map((source) => source.sourceId)).toEqual([mine.sourceId]);
    expect(body.totals.bytesScanned).toBe(7_000_000_000);
    expect(body.usdPerGbScanned).toBe(0.005);

    const reader = await createSignedInUser(app, { role: 'leitura', tenantId: mine.tenantId });
    await request(app.getHttpServer()).get('/v1/plan/analyzed').set('Cookie', reader.cookie).expect(403);
    await request(app.getHttpServer()).get('/v1/plan/analyzed').expect(401);
    // Uma sessão válida de outro cliente não vê o deste.
    const stranger = await createSignedInUser(app, { role: 'admin_cliente', tenantId: other.tenantId });
    const theirs = analyzedUsageSchema.parse(
      (await request(app.getHttpServer()).get('/v1/plan/analyzed').set('Cookie', stranger.cookie).expect(200))
        .body,
    );
    expect(theirs.sources.map((source) => source.sourceId)).toEqual([other.sourceId]);
  });
});
