import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  ipContainmentSchema,
  paginatedSchema,
  wafBlockEntrySchema,
  wafBlocksOverviewSchema,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { usageDay } from '../src/usage/usage-meter.js';
import { ipContainment, ipContainmentMany } from '../src/waf-blocks/ip-containment.js';
import { WAF_BLOCKS_STREAM, WafBlocksSync } from '../src/waf-blocks/waf-blocks-job.js';
import { awsError } from './inventory/fake-aws.js';
import { clockAt, FakeCredentials } from './inventory/fake-job.js';
import { createSignedInUser, createTenant } from './support/auth-helpers.js';
import { createApp } from './support/create-app.js';
import { customerWaf, type FakeWafAccount, fakeWaf } from './waf-blocks/fake-waf.js';

const START = new Date('2026-12-03T12:00:00.000Z');
const MINUTE = 60_000;
const accountId = () => String(randomInt(100_000_000_000, 999_999_999_999));
const entriesSchema = paginatedSchema(wafBlockEntrySchema);

/**
 * A tarefa `waf-blocks` (só leitura) e a tela Bloqueios: a leitura do WAF, a classificação das listas, a diferença
 * entre leituras ("na lista desde" e "saiu em"), a pilha anterior ao modelo 5, o selo do alerta (`ipContainment`) e o
 * isolamento entre clientes.
 */
describe('bloqueios do WAF: a leitura e a tela', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
  });

  afterAll(async () => {
    await app.close();
  });

  function account(tenantId: string) {
    return prisma.cloudAccount.create({
      data: {
        tenantId,
        provider: 'aws',
        accountId: accountId(),
        regions: ['us-east-1'],
        connection: 'connected',
        ingestFrom: new Date('2026-11-01T00:00:00.000Z'),
      },
    });
  }

  function setup(tenantIds: string[], waf: FakeWafAccount) {
    const clock = clockAt(START);
    const credentials = new FakeCredentials();
    const fake = fakeWaf(waf);
    const sync = new WafBlocksSync(prisma, credentials, fake.factory, {
      name: `waf-${randomInt(1e6, 9e6)}`,
      now: clock.now,
      tenantIds,
    });
    return { sync, clock, credentials, fake };
  }

  async function signedIn(tenantId: string) {
    const user = await createSignedInUser(app, { role: 'analista_cliente', tenantId });
    return user.cookie;
  }

  async function finding(tenantId: string, sourceIp: string | null) {
    const row = await prisma.finding.create({
      data: {
        tenantId,
        accountId: '111111111111',
        source: 'wazuh',
        sourceEventId: `waf-${randomInt(1e9, 9e9)}`,
        logSource: 'cloudtrail',
        occurredAt: START,
        severity: 'high',
        ruleId: '990405',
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

  it('lê as listas, classifica pelo uso nas regras e pela origem, e guarda "na lista desde"', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF)');
    const row = await account(tenant);
    const { sync } = setup([tenant], { scopes: { 'REGIONAL:us-east-1': customerWaf() } });
    const report = await sync.runOnce();
    expect(report).toMatchObject({ status: 'done', read: 1, partial: 0, failed: 0, added: 9, removed: 0 });

    const lists = await prisma.wafList.findMany({ where: { tenantId: tenant }, orderBy: { name: 'asc' } });
    expect(
      lists.map((list) => [list.name, list.kind, list.usage, list.origin, list.protected, list.entryCount]),
    ).toEqual([
      ['Block-AutoJA4', 'fingerprint_rule', 'block', 'customer_automation', false, 2],
      ['BloquearNaApi', 'ip_set', 'block', 'customer_manual', false, 2],
      ['BloquerAuto', 'ip_set', 'block', 'customer_automation', false, 2],
      ['CloudFront-Voucher-Origins', 'ip_set', 'allow', 'customer_manual', true, 1],
      ['Office-Allowlist', 'ip_set', 'allow', 'customer_manual', false, 2],
    ]);
    const read = await prisma.wafRead.findUniqueOrThrow({ where: { cloudAccountId: row.id } });
    expect(read).toMatchObject({ state: 'ok', deniedAction: null, readAt: START });
    const entries = await prisma.wafListEntry.findMany({ where: { tenantId: tenant } });
    expect(
      entries.every((entry) => entry.firstSeenAt.getTime() === START.getTime() && entry.removedAt === null),
    ).toBe(true);
    const cursor = await prisma.collectorCursor.findUniqueOrThrow({
      where: {
        cloudAccountId_stream_region: { cloudAccountId: row.id, stream: WAF_BLOCKS_STREAM, region: '' },
      },
    });
    expect(cursor.nextRunAt.getTime()).toBe(START.getTime() + 10 * MINUTE);
  });

  it('a diferença entre leituras: o IP que a automação tirou ganha "saiu em", o novo entra com a hora dele', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF, diferença)');
    await account(tenant);
    const scope = customerWaf();
    const { sync, clock } = setup([tenant], { scopes: { 'REGIONAL:us-east-1': scope } });
    await sync.runOnce();
    const auto = scope.ipSets.find((set) => set.name === 'BloquerAuto');
    if (auto === undefined) throw new Error('lista da automação ausente');
    auto.addresses = ['192.0.2.11/32', '192.0.2.12/32'];
    // Antes da hora da conta, nada é lido.
    clock.advance(5 * MINUTE);
    expect(await sync.runOnce()).toMatchObject({ notDue: 1, read: 0 });
    clock.advance(5 * MINUTE);
    expect(await sync.runOnce()).toMatchObject({ read: 1, added: 1, removed: 1 });
    const entries = await prisma.wafListEntry.findMany({
      where: { tenantId: tenant, list: { name: 'BloquerAuto' } },
      orderBy: { value: 'asc' },
    });
    expect(
      entries.map((entry) => [
        entry.value,
        entry.firstSeenAt.toISOString(),
        entry.removedAt?.toISOString() ?? null,
      ]),
    ).toEqual([
      ['192.0.2.10/32', START.toISOString(), new Date(START.getTime() + 10 * MINUTE).toISOString()],
      ['192.0.2.11/32', START.toISOString(), null],
      ['192.0.2.12/32', new Date(START.getTime() + 10 * MINUTE).toISOString(), null],
    ]);
    // O IP que volta ganha outra linha: o histórico da anterior fica.
    auto.addresses = ['192.0.2.10/32', '192.0.2.11/32', '192.0.2.12/32'];
    clock.advance(10 * MINUTE);
    await sync.runOnce();
    const again = await prisma.wafListEntry.findMany({ where: { tenantId: tenant, value: '192.0.2.10/32' } });
    expect(again).toHaveLength(2);
    // A regra de JA4 apagada da Web ACL: os valores dela saem, e a lista fica marcada.
    const [acl] = scope.webAcls;
    if (acl === undefined) throw new Error('Web ACL ausente');
    acl.rules = acl.rules.filter((rule) => rule.Name !== 'Block-AutoJA4');
    clock.advance(10 * MINUTE);
    await sync.runOnce();
    const gone = await prisma.wafList.findFirstOrThrow({
      where: { tenantId: tenant, name: 'Block-AutoJA4' },
    });
    expect(gone.missingSince).not.toBeNull();
    expect(await prisma.wafListEntry.count({ where: { listId: gone.id, removedAt: null } })).toBe(0);
  });

  it('a região que falhou não apaga nada; a pilha anterior ao modelo 5 fica com permission_missing', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF, falhas)');
    const row = await account(tenant);
    const waf: FakeWafAccount = { scopes: { 'REGIONAL:us-east-1': customerWaf() } };
    const { sync, clock } = setup([tenant], waf);
    await sync.runOnce();
    waf.errors = { 'ListWebACLsCommand@us-east-1': awsError('WAFInternalErrorException', 500) };
    clock.advance(10 * MINUTE);
    expect(await sync.runOnce()).toMatchObject({ read: 1, partial: 1 });
    expect(await prisma.wafListEntry.count({ where: { tenantId: tenant, removedAt: null } })).toBe(9);

    waf.errors = {
      GetWebACLCommand: awsError('AccessDeniedException'),
      GetIPSetCommand: awsError('AccessDeniedException'),
    };
    clock.advance(10 * MINUTE);
    expect(await sync.runOnce()).toMatchObject({ permissionMissing: 1 });
    const read = await prisma.wafRead.findUniqueOrThrow({ where: { cloudAccountId: row.id } });
    expect(read).toMatchObject({ state: 'permission_missing', deniedAction: 'wafv2:GetWebACL' });
    // A leitura anterior continua (a da falha em us-east-1 não leu nenhum escopo): nada saiu.
    expect(read.readAt?.getTime()).toBe(START.getTime());
    expect(await prisma.wafListEntry.count({ where: { tenantId: tenant, removedAt: null } })).toBe(9);
  });

  it('a região fora da leitura (aba "Regiões") não é chamada na AWS', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF, região fora)');
    const row = await prisma.cloudAccount.create({
      data: {
        tenantId: tenant,
        provider: 'aws',
        accountId: accountId(),
        regions: ['us-east-1', 'sa-east-1'],
        connection: 'connected',
        ingestFrom: new Date('2026-11-01T00:00:00.000Z'),
      },
    });
    await prisma.awsRegionExclusion.create({
      data: { tenantId: tenant, cloudAccountId: row.id, region: 'sa-east-1', excludedBy: 'teste' },
    });
    const waf: FakeWafAccount = {
      scopes: { 'REGIONAL:us-east-1': customerWaf(), 'REGIONAL:sa-east-1': customerWaf('sa-east-1') },
    };
    const { sync, fake } = setup([tenant], waf);
    await sync.runOnce();
    const regions = new Set(fake.calls.map((call) => call.region));
    expect(regions.has('us-east-1')).toBe(true);
    expect(regions.has('sa-east-1')).toBe(false);
  });

  it('a sessão recusada é falha com recuo, sem apagar a leitura anterior', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF, sessão)');
    const row = await account(tenant);
    const { sync, clock, credentials } = setup([tenant], { scopes: { 'REGIONAL:us-east-1': customerWaf() } });
    await sync.runOnce();
    const { AwsConnectionError } = await import('../src/aws/web-identity.js');
    credentials.failures.set(row.accountId, new AwsConnectionError('trust_denied', false));
    clock.advance(10 * MINUTE);
    expect(await sync.runOnce()).toMatchObject({ failed: 1, failures: { trust_denied: 1 } });
    const read = await prisma.wafRead.findUniqueOrThrow({ where: { cloudAccountId: row.id } });
    expect(read.state).toBe('failed');
    expect(read.readAt?.getTime()).toBe(START.getTime());
    expect(await prisma.wafListEntry.count({ where: { tenantId: tenant, removedAt: null } })).toBe(9);
  });

  it('ipContainment: o bloqueio que vale, a faixa, a liberação e o bloqueio encoberto por uma liberação anterior', async () => {
    const tenant = await createTenant(app, 'Cliente Demo A (WAF, contenção)');
    await account(tenant);
    const scope = customerWaf();
    const auto = scope.ipSets.find((set) => set.name === 'BloquerAuto');
    // Um IP do escritório que a automação pôs na lista: a liberação do escritório vem antes e o libera.
    auto?.addresses.push('198.51.100.11/32');
    const { sync } = setup([tenant], { scopes: { 'REGIONAL:us-east-1': scope } });
    await sync.runOnce();
    const db = prisma.forTenant(tenant);

    const blocked = await ipContainment(db, '192.0.2.10');
    expect(blocked.contained).toBe(true);
    expect(blocked.blocked).toEqual([
      expect.objectContaining({
        listName: 'BloquerAuto',
        origin: 'customer_automation',
        ruleName: 'BloquearAuto',
        webAclName: 'Api-Prod-Acl',
        value: '192.0.2.10/32',
        since: START.toISOString(),
        shadowedBy: null,
      }),
    ]);
    // Dentro de uma faixa da lista manual.
    const ranged = await ipContainment(db, '203.0.113.99');
    expect(ranged).toMatchObject({
      contained: true,
      blocked: [expect.objectContaining({ value: '203.0.113.0/24' })],
    });
    // A liberação do escritório: não contido, e a liberação aparece.
    const office = await ipContainment(db, '198.51.100.10');
    expect(office).toMatchObject({
      contained: false,
      blocked: [],
      allowed: [expect.objectContaining({ listName: 'Office-Allowlist' })],
    });
    const shadowed = await ipContainment(db, '198.51.100.11');
    expect(shadowed.contained).toBe(false);
    expect(shadowed.blocked).toEqual([
      expect.objectContaining({ listName: 'BloquerAuto', shadowedBy: 'Allow-Office' }),
    ]);
    // A lista "não bloquear" usada com NOT numa regra Block: é liberação.
    const cdn = await ipContainment(db, '198.51.100.200');
    expect(cdn.allowed).toEqual([
      expect.objectContaining({ listName: 'CloudFront-Voucher-Origins', ruleName: 'Limite-Por-IP' }),
    ]);
    expect((await ipContainment(db, '198.51.100.99')).contained).toBe(false);
    expect(await ipContainment(db, null)).toMatchObject({ ip: null, contained: false });
    expect(await ipContainment(db, 'não é ip')).toMatchObject({ ip: null, contained: false });
    const many = await ipContainmentMany(db, ['192.0.2.11', '198.51.100.10', '::ffff:192.0.2.10']);
    expect([...many.values()].map((item) => item.contained)).toEqual([true, false, true]);
  });

  it('a tela e o selo: só o cliente da sessão, com os filtros', async () => {
    const tenantA = await createTenant(app, 'Cliente Demo A (WAF, tela)');
    const tenantB = await createTenant(app, 'Cliente Demo B (WAF, tela)');
    const rowA = await account(tenantA);
    await account(tenantB);
    const { sync } = setup([tenantA], { scopes: { 'REGIONAL:us-east-1': customerWaf() } });
    await sync.runOnce();
    const cookieA = await signedIn(tenantA);
    const cookieB = await signedIn(tenantB);
    const server = app.getHttpServer();

    const blocks = entriesSchema.parse(
      (await request(server).get('/v1/waf-blocks').set('Cookie', cookieA).expect(200)).body,
    );
    expect(blocks.total).toBe(6);
    expect(new Set(blocks.items.map((item) => item.listName))).toEqual(
      new Set(['BloquearNaApi', 'BloquerAuto', 'Block-AutoJA4']),
    );
    expect(
      blocks.items.every((item) => item.accountId === rowA.accountId && item.blockedRequests === null),
    ).toBe(true);
    const ja4 = entriesSchema.parse(
      (await request(server).get('/v1/waf-blocks?kind=ja4').set('Cookie', cookieA).expect(200)).body,
    );
    expect(ja4.items.map((item) => item.usedBy)).toEqual([
      ['Api-Prod-Acl/Block-AutoJA4'],
      ['Api-Prod-Acl/Block-AutoJA4'],
    ]);
    const manual = entriesSchema.parse(
      (
        await request(server)
          .get('/v1/waf-blocks?origin=customer_manual&q=203.0')
          .set('Cookie', cookieA)
          .expect(200)
      ).body,
    );
    expect(manual.items.map((item) => item.value)).toEqual(['203.0.113.0/24']);
    const allow = entriesSchema.parse(
      (await request(server).get('/v1/waf-blocks?usage=allow').set('Cookie', cookieA).expect(200)).body,
    );
    expect(allow.total).toBe(3);
    await request(server).get('/v1/waf-blocks?usage=tudo').set('Cookie', cookieA).expect(400);

    const overview = wafBlocksOverviewSchema.parse(
      (await request(server).get('/v1/waf-blocks/overview').set('Cookie', cookieA).expect(200)).body,
    );
    expect(overview.accounts).toEqual([
      expect.objectContaining({ accountId: rowA.accountId, state: 'ok', deniedAction: null }),
    ]);
    expect(overview.accounts[0]?.webAcls[0]?.rules.map((rule) => rule.name)).toContain('BloquearAuto');
    expect(overview.lists).toHaveLength(5);
    expect(overview.lists.every((list) => list.accountId === rowA.accountId)).toBe(true);

    // Uma lista só, pelo id do resumo.
    const auto = overview.lists.find((list) => list.name === 'BloquerAuto');
    expect(auto).toBeDefined();
    const onlyAuto = entriesSchema.parse(
      (
        await request(server)
          .get(`/v1/waf-blocks?listId=${auto?.id ?? ''}`)
          .set('Cookie', cookieA)
          .expect(200)
      ).body,
    );
    expect(onlyAuto.total).toBe(2);
    expect(onlyAuto.items.every((item) => item.listId === auto?.id && item.listName === 'BloquerAuto')).toBe(
      true,
    );
    await request(server).get('/v1/waf-blocks?listId=BloquerAuto').set('Cookie', cookieA).expect(400);

    // O cliente B não vê nada do A: a conta dele ainda não foi lida.
    const empty = entriesSchema.parse(
      (await request(server).get('/v1/waf-blocks').set('Cookie', cookieB).expect(200)).body,
    );
    expect(empty.total).toBe(0);
    // Nem pelo id de uma lista do A.
    const foreign = entriesSchema.parse(
      (
        await request(server)
          .get(`/v1/waf-blocks?listId=${auto?.id ?? ''}`)
          .set('Cookie', cookieB)
          .expect(200)
      ).body,
    );
    expect(foreign.total).toBe(0);
    const overviewB = wafBlocksOverviewSchema.parse(
      (await request(server).get('/v1/waf-blocks/overview').set('Cookie', cookieB).expect(200)).body,
    );
    expect(overviewB.lists).toEqual([]);
    expect(overviewB.accounts.map((item) => item.state)).toEqual(['pending']);

    const alert = await finding(tenantA, '192.0.2.10');
    const badge = ipContainmentSchema.parse(
      (await request(server).get(`/v1/findings/${alert}/containment`).set('Cookie', cookieA).expect(200))
        .body,
    );
    expect(badge).toMatchObject({ ip: '192.0.2.10', contained: true, readAt: START.toISOString() });
    // O alerta do A pelo B: não existe para ele.
    await request(server).get(`/v1/findings/${alert}/containment`).set('Cookie', cookieB).expect(404);
    // O mesmo IP num alerta do B: o WAF do A não conta.
    const alertB = await finding(tenantB, '192.0.2.10');
    const badgeB = ipContainmentSchema.parse(
      (await request(server).get(`/v1/findings/${alertB}/containment`).set('Cookie', cookieB).expect(200))
        .body,
    );
    expect(badgeB).toMatchObject({ contained: false, blocked: [], readAt: null });
    // Sem sessão, nada.
    await request(server).get('/v1/waf-blocks').expect(401);
  });

  /** O grupo do log do WAF da conta, autorizado e lido (`waf-insights`). */
  function wafLogSource(tenantId: string, cloudAccountId: string) {
    const group = `aws-waf-logs-${randomInt(1e6, 9e6)}`;
    return prisma.awsSource.create({
      data: {
        tenantId,
        cloudAccountId,
        kind: 'cloudwatch_log_group',
        region: 'us-east-1',
        resourceId: group,
        name: group,
        details: { destinationType: 'cloudwatch', logGroup: group, category: 'waf' },
        method: 'cloudwatch',
        availability: 'available',
        loggingState: null,
        permission: 'granted',
        origin: 'discovered',
        authorizedAt: START,
        authorizedBy: 'usuario-de-teste',
        collectFrom: START,
        state: 'authorized',
        stateCode: 'awaiting_collector',
      },
      select: { id: true },
    });
  }

  it('o motivo na tela: o último alerta e as barradas, só do cliente da sessão, e sem log do WAF só a lista', async () => {
    const tenantA = await createTenant(app, 'Cliente Demo A (WAF, motivo)');
    const tenantB = await createTenant(app, 'Cliente Demo B (WAF, motivo)');
    const rowA = await account(tenantA);
    const rowB = await account(tenantB);
    // Os dois clientes têm o mesmo IP na lista da automação.
    await setup([tenantA], { scopes: { 'REGIONAL:us-east-1': customerWaf() } }).sync.runOnce();
    await setup([tenantB], { scopes: { 'REGIONAL:us-east-1': customerWaf() } }).sync.runOnce();
    const cookieA = await signedIn(tenantA);
    const cookieB = await signedIn(tenantB);
    const server = app.getHttpServer();
    const entry = async (cookie: string, value: string) => {
      const page = entriesSchema.parse(
        (
          await request(server)
            .get(`/v1/waf-blocks?q=${encodeURIComponent(value.split('/')[0] ?? '')}`)
            .set('Cookie', cookie)
            .expect(200)
        ).body,
      );
      const found = page.items.find((item) => item.value === value);
      expect(found).toBeDefined();
      return found;
    };

    // Sem log do WAF lido na conta: o motivo fica só com a lista (e o alerta, quando há).
    const before = await entry(cookieA, '192.0.2.10/32');
    expect(before).toMatchObject({ blockedRequests: null, blocked: null, lastAlert: null });

    const sourceA = await wafLogSource(tenantA, rowA.id);
    const sourceB = await wafLogSource(tenantB, rowB.id);
    const today = usageDay(new Date());
    const daysAgo = (days: number) => new Date(today.getTime() - days * 24 * 60 * MINUTE);
    const analyzed = (tenantId: string, sourceId: string, windows: number, counted: number) =>
      prisma.analyzedUsageDay.create({
        data: {
          tenantId,
          sourceId,
          day: today,
          bytesScanned: 1_000_000n,
          records: 1_000n,
          queries: windows * 3,
          windows,
          skipped: 0,
          countedWindows: counted,
        },
      });
    await analyzed(tenantA, sourceA.id, 100, 100);
    await analyzed(tenantB, sourceB.id, 100, 40);
    const lastAt = new Date(Date.now() - 2 * 60 * MINUTE);
    await prisma.wafBlockedCount.createMany({
      data: [
        {
          tenantId: tenantA,
          sourceId: sourceA.id,
          day: today,
          value: '192.0.2.10/32',
          rule: 'BloquearAuto',
          requests: 500n,
          lastAt,
        },
        {
          tenantId: tenantA,
          sourceId: sourceA.id,
          day: daysAgo(2),
          value: '192.0.2.10/32',
          rule: 'AWS-Common',
          requests: 7n,
          lastAt: daysAgo(2),
        },
        // Fora do período (7 dias): não soma.
        {
          tenantId: tenantA,
          sourceId: sourceA.id,
          day: daysAgo(7),
          value: '192.0.2.10/32',
          rule: 'BloquearAuto',
          requests: 9999n,
          lastAt: daysAgo(7),
        },
        {
          tenantId: tenantA,
          sourceId: sourceA.id,
          day: today,
          value: '203.0.113.0/24',
          rule: 'BloquearIPs',
          requests: 30n,
          lastAt,
        },
        {
          tenantId: tenantB,
          sourceId: sourceB.id,
          day: today,
          value: '192.0.2.10/32',
          rule: 'BloquearAuto',
          requests: 3n,
          lastAt,
        },
      ],
    });
    const alertA = await finding(tenantA, '192.0.2.10');
    // O alerta do B é o mais recente de todos: o A não o vê.
    const alertB = await prisma.finding.create({
      data: {
        tenantId: tenantB,
        accountId: '222222222222',
        source: 'wazuh',
        sourceEventId: `waf-${randomInt(1e9, 9e9)}`,
        logSource: 'cloudtrail',
        occurredAt: new Date(START.getTime() + 60 * MINUTE),
        severity: 'high',
        ruleId: '100300',
        ruleLevel: 10,
        title: 'Login no console',
        mitreTactics: [],
        mitreTechniques: [],
        sourceIp: '192.0.2.10',
      },
      select: { id: true },
    });

    const seenByA = await entry(cookieA, '192.0.2.10/32');
    expect(seenByA?.lastAlert).toEqual({
      findingId: alertA,
      ruleId: '990405',
      title: 'Força bruta numa rota de login',
      occurredAt: START.toISOString(),
    });
    expect(seenByA?.blockedRequests).toBe(507);
    expect(seenByA?.blocked).toMatchObject({
      requests: 507,
      complete: true,
      lastAt: lastAt.toISOString(),
      rules: [
        { rule: 'BloquearAuto', requests: 500 },
        { rule: 'AWS-Common', requests: 7 },
      ],
    });
    // O IP da lista sem barrada no período: zero, contado inteiro.
    expect((await entry(cookieA, '192.0.2.11/32'))?.blocked).toMatchObject({ requests: 0, rules: [] });
    // A faixa: as barradas dela, sem alerta nem lugar.
    const range = await entry(cookieA, '203.0.113.0/24');
    expect(range).toMatchObject({ blockedRequests: 30, lastAlert: null, location: null });

    // O B: só o alerta e a contagem dele, e a contagem dele é piso (janelas sem contar).
    const seenByB = await entry(cookieB, '192.0.2.10/32');
    expect(seenByB?.lastAlert?.findingId).toBe(alertB.id);
    expect(seenByB?.blocked).toMatchObject({ requests: 3, complete: false });
  });
});
