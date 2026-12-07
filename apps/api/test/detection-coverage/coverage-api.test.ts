import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import { readdirSync } from 'node:fs';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { coverageRequestResultSchema, type DetectionCoverage, detectionCoverageSchema } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../../src/common/prisma/prisma.service.js';
import { DetectionCatalog } from '../../src/detection-coverage/catalog.js';
import { REPO_ROOT } from '../../src/detection-coverage/inventory/repository-rules.js';
import type { Prisma } from '../../src/generated/prisma/client.js';
import { sealEvidence } from '../../src/weblogs/evidence.js';
import { createSignedInUser, createTenant, withCsrf } from '../support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from '../support/create-app.js';
import type { TestSession } from '../support/tenant-isolation.js';

/** O cenário só do Security Hub e o só do GuardDuty no catálogo (as mudanças no catálogo só acrescentam). */
const SECURITY_HUB = 'SC-0022';
const GUARDDUTY = 'SC-0021';
const ROOT_ACCOUNT = 'SC-0001';
const AUTHORIZED = new Date('2026-12-01T12:00:00.000Z');

/**
 * A Cobertura de detecção pela API (UC-3): o catálogo embutido com a situação no cliente da sessão, as sugestões só para
 * quem administra, o "Pedir à Verax" só do administrador do cliente, e nada de um cliente no outro.
 */
describe('cobertura de detecção: a API (UC-3)', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let emptyList: string;
  let verax: TestSession;
  let adminA: TestSession;
  let analystA: TestSession;
  let readerA: TestSession;
  let adminB: TestSession;

  async function sessionFor(
    tenantId: string | null,
    role: 'admin_verax' | 'admin_cliente' | 'analista_cliente' | 'leitura',
  ) {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token };
  }
  const read = async (as: TestSession): Promise<DetectionCoverage> =>
    detectionCoverageSchema.parse(
      (await request(app.getHttpServer()).get('/v1/detection-coverage').set('Cookie', as.cookie).expect(200))
        .body,
    );
  const ask = (as: TestSession, key: unknown) =>
    request(app.getHttpServer())
      .post('/v1/detection-coverage/requests')
      .set('Cookie', as.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', as.csrfToken)
      .send({ key });
  const scenario = (coverage: DetectionCoverage, id: string) =>
    coverage.scenarios.find((item) => item.id === id);

  async function awsSource(
    tenantId: string,
    cloudAccountId: string,
    kind: 'security_hub' | 'guardduty' | 'elb_logs',
    data: Partial<Prisma.AwsSourceUncheckedCreateInput>,
  ): Promise<string> {
    const source = await prisma.awsSource.create({
      data: {
        tenantId,
        cloudAccountId,
        kind,
        region: 'sa-east-1',
        resourceId: kind === 'guardduty' ? 'det1' : 'hub',
        name: kind,
        details: kind === 'guardduty' ? { detectorId: 'det1' } : {},
        method: 'api',
        availability: 'available',
        loggingState: 'enabled',
        permission: 'granted',
        permissionCheckedAt: AUTHORIZED,
        origin: 'discovered',
        authorizedAt: AUTHORIZED,
        authorizedBy: 'usuario-de-teste',
        collectFrom: AUTHORIZED,
        state: 'authorized',
        ...data,
      },
      select: { id: true },
    });
    return source.id;
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (cobertura)');
    tenantB = await createTenant(app, 'Cliente Demo B (cobertura)');
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId: tenantA,
        provider: 'aws',
        // Os testes que rodam juntos não podem repetir a conta (única no banco).
        accountId: String(randomInt(100_000_000_000, 999_999_999_999)),
        regions: ['sa-east-1'],
        connection: 'connected',
      },
    });
    await awsSource(tenantA, account.id, 'security_hub', { state: 'collecting' });
    await awsSource(tenantA, account.id, 'guardduty', { state: 'stalled' });
    await prisma.detectionRule.create({
      data: {
        tenantId: tenantA,
        kind: 'route_rate',
        name: 'Login',
        level: 10,
        mitre: 'T1110',
        mode: 'alert',
        spec: { specVersion: 1, path: '/login' },
      },
    });
    emptyList = (
      await prisma.detectionList.create({
        data: { tenantId: tenantA, name: 'IOCs vazios', kind: 'ip_cidr', purpose: 'ioc' },
      })
    ).id;
    verax = await sessionFor(null, 'admin_verax');
    await request(app.getHttpServer())
      .post('/v1/session/tenant')
      .set('Cookie', verax.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', verax.csrfToken)
      .send({ tenantId: tenantA })
      .expect(200);
    adminA = await sessionFor(tenantA, 'admin_cliente');
    analystA = await sessionFor(tenantA, 'analista_cliente');
    readerA = await sessionFor(tenantA, 'leitura');
    adminB = await sessionFor(tenantB, 'admin_cliente');
    // Sem o build, o catálogo é montado do repositório na primeira leitura (as fingerprints): fora do tempo dos testes.
    expect((await app.get(DetectionCatalog).load()).available).toBe(true);
  }, 180_000);

  afterAll(async () => {
    await app.close();
  });

  it('o catálogo embutido vem inteiro, com o estado efetivo e a situação de cada caso de uso neste cliente', async () => {
    const coverage = await read(verax);
    expect(coverage.catalog.available).toBe(true);
    const files = readdirSync(new URL('detections/catalog/', REPO_ROOT)).filter((name) =>
      name.endsWith('.json'),
    );
    expect(coverage.scenarios.map((item) => `${item.id}.json`).sort()).toEqual(files.sort());
    // O Security Hub coleta: o caso está ativo (roda e alerta), e a homologação vai à parte (ainda em teste).
    expect(scenario(coverage, SECURITY_HUB)).toMatchObject({
      state: 'em_teste',
      situation: 'active',
      sources: [{ source: 'security_hub', state: 'collecting' }],
      perCustomer: false,
    });
    // O GuardDuty parou: precisa de fonte, com o problema dito.
    expect(scenario(coverage, GUARDDUTY)).toMatchObject({
      situation: 'needs_source',
      sources: [{ source: 'guardduty', state: 'problem' }],
    });
    expect(scenario(coverage, ROOT_ACCOUNT)).toMatchObject({
      situation: 'needs_source',
      sources: [{ source: 'cloudtrail', state: 'missing' }],
    });
    // O detector das regras do cliente vai junto das regras exclusivas.
    expect(coverage.scenarios.filter((item) => item.perCustomer).length).toBeGreaterThan(0);
    // A cobertura por tática: as 14, com a regra exclusiva (T1110) em Acesso a credenciais. A técnica coberta é só a do
    // que roda: a do caso que precisa de fonte fica de fora.
    expect(coverage.mitre).toHaveLength(14);
    expect(coverage.mitre.find((tactic) => tactic.tactic === 'Credential Access')?.customRules).toBe(1);
    const running = new Set(
      coverage.scenarios
        .filter((item) => item.situation === 'active' && !item.perCustomer)
        .flatMap((item) => item.mitre.techniques),
    );
    for (const tactic of coverage.mitre) {
      for (const technique of tactic.techniques) {
        expect(running.has(technique) || technique === 'T1110', technique).toBe(true);
      }
    }
    expect(coverage.customRules).toEqual({ total: 1, alerting: 1, observing: 0, disabled: 0 });
  });

  it('as sugestões: a fonte que falta destrava casos, a lista de IOCs vazia, a falta de regra de IOC e, para a Verax, os casos em teste', async () => {
    const suggestions = (await read(verax)).suggestions ?? [];
    const keys = suggestions.map((item) => item.key);
    const cloudtrail = suggestions.find((item) => item.key === 'source:cloudtrail');
    expect(cloudtrail).toMatchObject({ kind: 'enable_source', source: 'cloudtrail', requestedAt: null });
    expect(cloudtrail?.scenarios).toContain(ROOT_ACCOUNT);
    expect(suggestions.find((item) => item.key === 'source:guardduty')?.scenarios).toEqual([GUARDDUTY]);
    // A fonte que já coleta não é sugestão; sem ALB, nenhuma rota.
    expect(keys).not.toContain('source:security_hub');
    expect(keys.filter((key) => key.startsWith('route:'))).toEqual([]);
    expect(suggestions.find((item) => item.key === `ioc-list:${emptyList}`)).toMatchObject({
      kind: 'ioc_list_empty',
      list: { id: emptyList, name: 'IOCs vazios' },
    });
    expect(keys).toContain('ioc-rule');
    expect(suggestions.find((item) => item.key === 'testing')?.scenarios).toContain(SECURITY_HUB);
    // As duas fontes do Cloudflare vêm da mesma conexão: uma sugestão só.
    expect(keys).toContain('source:cloudflare_audit');
    expect(keys).not.toContain('source:cloudflare_waf');
    // O administrador do cliente vê as mesmas, menos a dos casos em teste (é o trabalho da Verax) e as de outro provedor
    // sem conta dele (o cliente só na AWS não recebe "Ligar GCP").
    const customer = (await read(adminA)).suggestions?.map((item) => item.key) ?? [];
    expect(customer).toEqual(
      keys.filter((key) => !['testing', 'source:gcp_audit', 'source:cloudflare_audit'].includes(key)),
    );
  });

  it('quem não administra lê os casos de uso e a cobertura por tática, sem as sugestões nem o resumo das regras', async () => {
    for (const as of [analystA, readerA]) {
      const coverage = await read(as);
      expect(coverage.suggestions).toBeNull();
      expect(coverage.customRules).toBeNull();
      expect(scenario(coverage, SECURITY_HUB)?.situation).toBe('active');
      expect(coverage.mitre).toHaveLength(14);
    }
  });

  it('"Pedir à Verax": só o administrador do cliente, só de uma sugestão que ele vê; fica na trilha e volta como pedido', async () => {
    const response = await ask(adminA, 'ioc-rule').expect(201);
    const result = coverageRequestResultSchema.parse(response.body);
    expect(result.key).toBe('ioc-rule');
    expect(
      await prisma.auditLog.findFirstOrThrow({ where: { requestId: response.headers['x-request-id'] } }),
    ).toMatchObject({
      action: 'detection_coverage.request',
      tenantId: tenantA,
      resourceType: 'tenant',
      resourceId: tenantA,
      outcome: 'success',
      after: { key: 'ioc-rule', requestedAt: result.requestedAt },
    });
    const asked = (coverage: DetectionCoverage) =>
      coverage.suggestions?.find((item) => item.key === 'ioc-rule')?.requestedAt;
    expect(asked(await read(adminA))).not.toBeNull();
    // A Verax vê o pedido na própria sugestão.
    expect(asked(await read(verax))).toBe(asked(await read(adminA)));

    // A sugestão que não existe (a fonte já coleta) não vira pedido; a chave fora do formato, nem chega.
    await ask(adminA, 'source:security_hub').expect(404);
    await ask(adminA, 'qualquer coisa').expect(400);
    // Quem pede é o cliente: a Verax, o analista e quem só lê não pedem.
    await ask(verax, 'ioc-rule').expect(403);
    await ask(analystA, 'ioc-rule').expect(403);
    await ask(readerA, 'ioc-rule').expect(403);
  });

  it('nada de um cliente no outro: B não vê as fontes, as regras nem os pedidos de A', async () => {
    const coverage = await read(adminB);
    expect(scenario(coverage, SECURITY_HUB)).toMatchObject({
      situation: 'needs_source',
      sources: [{ source: 'security_hub', state: 'missing' }],
    });
    expect(coverage.customRules).toEqual({ total: 0, alerting: 0, observing: 0, disabled: 0 });
    const keys = coverage.suggestions?.map((item) => item.key) ?? [];
    expect(keys).not.toContain(`ioc-list:${emptyList}`);
    expect(coverage.suggestions?.find((item) => item.key === 'ioc-rule')?.requestedAt).toBeNull();
    expect(coverage.mitre.find((tactic) => tactic.tactic === 'Credential Access')?.customRules).toBe(0);
    // A lista de A não é sugestão que B possa pedir.
    await ask(adminB, `ioc-list:${emptyList}`).expect(404);
  });

  it('a rota de login sem limite: a declarada e a vista pelo motor do ALB (30 dias), menos a que uma regra cobre', async () => {
    const tenantC = await createTenant(app, 'Cliente Demo C (cobertura)');
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId: tenantC,
        provider: 'aws',
        accountId: String(randomInt(100_000_000_000, 999_999_999_999)),
        regions: ['sa-east-1'],
        connection: 'connected',
      },
    });
    const sourceId = await awsSource(tenantC, account.id, 'elb_logs', {
      resourceId: 'loja',
      name: 'loja',
      details: {},
      method: 's3',
      state: 'collecting',
    });
    for (const path of ['/conta/entrar', '/painel/login']) {
      await prisma.webRoute.create({ data: { tenantId: tenantC, sourceId, path, kind: 'login' } });
    }
    // A rota que não é de login não vira sugestão.
    await prisma.webRoute.create({
      data: { tenantId: tenantC, sourceId, path: '/estatico', kind: 'ignore' },
    });
    // Uma regra de limite ligada cobre /painel/* (a declarada /painel/login sai); a desligada não cobre nada.
    for (const [path, enabled] of [
      ['/painel/*', true],
      ['/conta/entrar', false],
    ] as const) {
      await prisma.detectionRule.create({
        data: {
          tenantId: tenantC,
          kind: 'route_rate',
          name: `Limite ${path}`,
          level: 10,
          mode: 'alert',
          enabled,
          spec: { specVersion: 1, path },
        },
      });
    }
    const now = Date.now();
    const evidence = async (ruleId: string, route: string, daysAgo: number) => {
      const at = new Date(now - daysAgo * 86_400_000);
      const finding = await prisma.finding.create({
        data: {
          tenantId: tenantC,
          accountId: account.accountId,
          source: 'wazuh',
          sourceEventId: `cobertura-${ruleId}-${randomInt(1_000_000_000)}`,
          logSource: 'alb',
          occurredAt: at,
          severity: 'high',
          ruleId,
          ruleLevel: 10,
          title: 'Força bruta no login (teste)',
          mitreTactics: [],
          mitreTechniques: [],
        },
        select: { id: true },
      });
      const iso = at.toISOString();
      await prisma.findingEvidence.create({
        data: {
          findingId: finding.id,
          tenantId: tenantC,
          version: 1,
          data: sealEvidence({
            version: 1,
            ruleId,
            windowFrom: iso,
            windowTo: iso,
            firstSeenAt: iso,
            lastSeenAt: iso,
            client: '198.51.100.7',
            clientClass: 'direct',
            host: 'loja.exemplo.com.br',
            route,
            routeKind: 'login',
            routeSemantics: 'observed',
            counters: {
              requests: 0,
              blocked: 0,
              errors: 0,
              toolRequests: 0,
              probes: 0,
              distinctPaths: 1,
              attempts: 20,
              failures: 20,
              successes: 0,
              clients: 1,
              answered: 0,
            },
            blockedPercent: 0,
            statuses: [{ status: '401', count: 20 }],
            probeFamilies: [],
            routes: [{ path: route, count: 20 }],
            clients: [{ client: '198.51.100.7', requests: 20, count: 20 }],
            userAgents: { families: ['curl'], sample: null },
            samples: [],
            pointers: [],
            truncated: false,
            notes: [],
          }),
          firstSeenAt: at,
          lastSeenAt: at,
        },
      });
    };
    await evidence('990405', '/api/v2/usuarios/{num}/login', 1);
    // Fora da janela de 30 dias, e de uma regra do ALB que não é de login: nenhuma das duas.
    await evidence('990405', '/antiga/login', 40);
    await evidence('990401', '/varredura', 1);
    const adminC = await sessionFor(tenantC, 'admin_cliente');
    const coverage = await read(adminC);
    const routes = (coverage.suggestions ?? []).filter((item) => item.kind === 'route_without_rule');
    expect(routes.map((item) => item.key)).toEqual([
      'route:/conta/entrar',
      'route:/api/v2/usuarios/{num}/login',
    ]);
    expect(routes[1]).toMatchObject({ route: '/api/v2/usuarios/{num}/login', requestedAt: null });
    // O cliente pede a da rota vista pelo motor; a chave tem o caminho mascarado, e a de A não vale em C.
    await ask(adminC, 'route:/api/v2/usuarios/{num}/login').expect(201);
    await ask(adminC, 'route:/antiga/login').expect(404);
    // Ninguém de A vê as rotas de C.
    const keysA = (await read(adminA)).suggestions?.map((item) => item.key) ?? [];
    expect(keysA.filter((key) => key.startsWith('route:'))).toEqual([]);
  });

  it('a equipe da Verax sem cliente escolhido recebe 409 (TENANT_REQUIRED)', async () => {
    const loose = await sessionFor(null, 'admin_verax');
    const response = await request(app.getHttpServer())
      .get('/v1/detection-coverage')
      .set('Cookie', loose.cookie)
      .expect(409);
    expect(response.body).toMatchObject({ code: 'TENANT_REQUIRED' });
  });
});
