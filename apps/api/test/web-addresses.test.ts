import 'reflect-metadata';
import { randomBytes, randomUUID } from 'node:crypto';
import { NotFoundException } from '@nestjs/common';
import { executiveAlb, executiveAlbSchema, WEB_ADDRESSES_PER_HOUR } from '@verax/shared';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import type { RequestAuth } from '../src/common/auth/request-auth.js';
import { requestContext } from '../src/common/context/request-context.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import {
  type AddressHourRow,
  type AddressLine,
  AddressTally,
  PROXY_ADDRESS,
} from '../src/weblogs/addresses.js';
import { WebAddressReportService } from '../src/weblogs/map/address-report.service.js';
import { settleWebLogObject, type WebLogObjectRecord } from '../src/weblogs/store/web-object-ledger.js';
import { WebTrafficStore } from '../src/weblogs/store/web-traffic-store.js';

/**
 * A conta por endereço (os relatórios padrão do balanceador): cada objeto soma uma vez, dois objetos da mesma hora se juntam
 * (intervalos, mapas de bits e rotas), o corte por hora deixa os maiores e os suspeitos, o expurgo tira o que passou de 35
 * dias, e a leitura é do cliente da sessão: o cliente A não vê nada do cliente B.
 */

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const NOW = new Date('2026-12-07T12:00:00.000Z');
const HOUR_START = new Date(NOW.getTime() - 2 * HOUR);

interface Source {
  tenantId: string;
  cloudAccountId: string;
  sourceId: string;
}

describe('conta por endereço do ALB', () => {
  const url = inject('testDatabaseUrl');
  let prisma: PrismaService;
  let store: WebTrafficStore;
  let service: WebAddressReportService;
  let a: Source;
  let b: Source;

  async function newSource(name: string): Promise<Source> {
    const tenant = (await prisma.tenant.create({ data: { name: `Cliente Demo ${name}` } })).id;
    const account = await prisma.cloudAccount.create({
      data: {
        tenantId: tenant,
        provider: 'aws',
        accountId: String(100_000_000_000 + Math.floor(Math.random() * 8e11)),
        regions: ['sa-east-1'],
      },
    });
    const source = await prisma.awsSource.create({
      data: {
        tenantId: tenant,
        cloudAccountId: account.id,
        kind: 'elb_logs',
        region: 'sa-east-1',
        resourceId: `app/loja-${randomBytes(3).toString('hex')}/0123456789abcdef`,
        name: 'loja',
        method: 's3',
        availability: 'available',
        state: 'available',
      },
    });
    return { tenantId: tenant, cloudAccountId: account.id, sourceId: source.id };
  }

  const line = (over: Partial<AddressLine>): AddressLine => ({
    key: '198.51.100.1',
    cls: 'direct',
    country: 0,
    status: 200,
    blocked: false,
    ambiguous: false,
    loginFailure: false,
    probe: false,
    tool: null,
    family: 'chrome',
    userAgent: 'Mozilla/5.0 Chrome/131',
    method: 'GET',
    route: '/',
    timeMs: HOUR_START.getTime() + 10 * MINUTE,
    ...over,
  });

  /** As linhas de um objeto, contadas como o motor conta. */
  function rowsOf(source: Source, lines: readonly AddressLine[]): AddressHourRow[] {
    const tally = new AddressTally();
    for (const item of lines) tally.see(item);
    return tally.rows(source, HOUR_START, () => 'ZZ');
  }

  const objectOf = (source: Source): WebLogObjectRecord => ({
    ...source,
    bucket: 'bucket-de-teste',
    key: `AWSLogs/111111111111/${randomUUID()}.log.gz`,
    status: 'read',
    slotStart: HOUR_START,
    lines: 10,
    bytes: 8_000,
    malformed: 0,
    oversize: 0,
    foreign: 0,
  });

  const settle = (object: WebLogObjectRecord, rows: readonly AddressHourRow[]) =>
    prisma.$transaction((tx) => settleWebLogObject(tx, store, object, [], [], rows));

  const inScope = <T>(tenantId: string, run: () => Promise<T>): Promise<T> => {
    const auth = { role: 'admin_verax', userId: 'demo', scopeTenantId: tenantId } as unknown as RequestAuth;
    return requestContext.run({ auth }, run);
  };

  beforeAll(async () => {
    prisma = new PrismaService({ DATABASE_URL: url });
    store = new WebTrafficStore(prisma);
    service = new WebAddressReportService(prisma);
    a = await newSource('A (endereços)');
    b = await newSource('B (endereços)');

    // Nove endereços de navegação comum, uma varredura e o tráfego por CDN.
    const lines: AddressLine[] = [];
    for (let index = 1; index <= 9; index += 1) {
      for (let request = 0; request < 200; request += 1) {
        lines.push(line({ key: `198.51.100.${index}`, route: `/pagina/${request % 8}` }));
      }
    }
    for (let request = 0; request < 400; request += 1) {
      lines.push(
        line({
          key: '203.0.113.50',
          status: request < 368 ? 404 : 200,
          route: `/varredura/${request % 340}`,
          family: 'other',
          userAgent: 'scanner',
        }),
      );
    }
    for (let request = 0; request < 50; request += 1) {
      lines.push(line({ key: `198.51.100.${200 + (request % 5)}`, cls: 'proxy' }));
    }
    expect(await settle(objectOf(a), rowsOf(a, lines))).toBe(true);
    expect(await settle(objectOf(b), rowsOf(b, [line({ key: '203.0.113.77' })]))).toBe(true);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('o objeto relido não soma de novo', async () => {
    const object = objectOf(a);
    const rows = rowsOf(a, [line({ key: '203.0.113.60' })]);
    expect(await settle(object, rows)).toBe(true);
    expect(await settle(object, rows)).toBe(false);
    const held = await prisma.webAddressHour.findMany({
      where: { tenantId: a.tenantId, address: '203.0.113.60' },
      select: { requests: true },
    });
    expect(held).toEqual([{ requests: 1 }]);
  });

  it('dois objetos da mesma hora se juntam: intervalos, rotas e o mapa de bits', async () => {
    const key = '203.0.113.61';
    await settle(objectOf(a), rowsOf(a, [line({ key, route: '/um', timeMs: HOUR_START.getTime() })]));
    await settle(
      objectOf(a),
      rowsOf(a, [line({ key, route: '/dois', status: 502, timeMs: HOUR_START.getTime() + 55 * MINUTE })]),
    );
    const [held] = await prisma.webAddressHour.findMany({
      where: { tenantId: a.tenantId, address: key },
      select: { requests: true, s5xx: true, slots: true, routes: true },
    });
    expect(held?.requests).toBe(2);
    expect(held?.s5xx).toBe(1);
    expect(held?.slots).toEqual([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expect(held?.routes).toEqual([
      { p: '/dois', n: 1, c: 0, e: 1, b: 0 },
      { p: '/um', n: 1, c: 0, e: 0, b: 0 },
    ]);
    const one = await store.addresses.one(
      a.tenantId,
      { from: HOUR_START, to: NOW, sourceId: a.sourceId },
      key,
    );
    expect(one?.routeOnes).toBe(2);
  });

  it('os principais endereços do cliente da sessão, com a varredura fora do padrão e a CDN à parte', async () => {
    const list = await inScope(a.tenantId, () => service.addresses({ window: '24h' }, NOW));
    expect(list.addresses[0]?.address).toBe('203.0.113.50');
    const scan = list.addresses[0];
    expect(scan?.analysis.state).toBe('outlier');
    expect(scan?.analysis.reasons[0]?.code).toBe('scan');
    expect(scan?.routesDistinct).toBeGreaterThan(250);
    expect(list.addresses.filter((item) => item.address.startsWith('198.51.100.')).length).toBe(9);
    expect(
      list.addresses.every((item) => item.analysis.state !== 'outlier' || item.address === '203.0.113.50'),
    ).toBe(true);
    expect(list.throughProxy?.requests).toBe(50);
    expect(list.addresses.some((item) => item.address === PROXY_ADDRESS)).toBe(false);
    // Nada do cliente B.
    expect(list.addresses.some((item) => item.address === '203.0.113.77')).toBe(false);
  });

  it('o detalhe de um endereço; o de outro cliente não existe na sessão', async () => {
    const detail = await inScope(a.tenantId, () =>
      service.detail({ window: '24h', address: '203.0.113.50' }, NOW),
    );
    expect(detail.summary?.requests).toBe(400);
    expect(detail.timeline).toHaveLength(1);
    expect(detail.timeline[0]?.status.s404).toBe(368);

    const foreign = await inScope(a.tenantId, () =>
      service.detail({ window: '24h', address: '203.0.113.77' }, NOW),
    );
    expect(foreign.summary).toBeNull();
    expect(foreign.timeline).toEqual([]);
    // O balanceador de outro cliente é recusado como inexistente.
    await expect(
      inScope(a.tenantId, () => service.addresses({ window: '24h', source: b.sourceId }, NOW)),
    ).rejects.toBeInstanceOf(NotFoundException);
    const own = await inScope(b.tenantId, () => service.addresses({ window: '24h' }, NOW));
    expect(own.addresses.map((item) => item.address)).toEqual(['203.0.113.77']);
  });

  it('o relatório: rotas e user agents dos endereços guardados', async () => {
    const report = await inScope(a.tenantId, () => service.report({ window: '24h' }, NOW));
    expect(report.routes.length).toBeGreaterThan(0);
    expect(report.agents.map((item) => item.family)).toContain('chrome');
    expect(report.timeline.length).toBe(24);
    const summary = await service.periodSummary(a.tenantId, { from: new Date(NOW.getTime() - DAY), to: NOW });
    expect(summary.outliers.map((item) => item.address)).toEqual(['203.0.113.50']);
    // O recorte do relatório executivo: só endereço, país, contagens e o motivo em uma frase; a CDN só como total.
    const executive = executiveAlbSchema.parse(executiveAlb(summary, NOW));
    expect(executive.outliers).toMatchObject([{ address: '203.0.113.50', outlier: true }]);
    expect(executive.outliers[0]?.reasons.length).toBeGreaterThan(0);
    expect(executive.proxyRequests).toBe(50);
    expect(executive.partial).toBe(false);
    expect(executive.top.some((item) => item.address === '203.0.113.77')).toBe(false);
    // As rotas do período (08/12/2026): as mais pedidas, da maior para a menor; sem nenhuma barrada pelo WAF, a lista das
    // barradas vem vazia.
    expect(summary.routes.length).toBeGreaterThan(0);
    const requests = summary.routes.map((item) => item.requests);
    expect(requests).toEqual([...requests].sort((x, y) => y - x));
    expect(summary.blockedRoutes).toEqual([]);
    expect(executive.routes).toEqual(summary.routes);
    expect(executive.blockedRoutes).toEqual([]);
  });

  it('o corte deixa os maiores por requisições, os suspeitos e a CDN; o expurgo tira o que passou de 35 dias', async () => {
    const source = await newSource('C (corte)');
    const lines: AddressLine[] = [];
    for (let index = 0; index < WEB_ADDRESSES_PER_HOUR + 30; index += 1) {
      for (let request = 0; request <= index + 1; request += 1) {
        lines.push(line({ key: `198.51.${Math.floor(index / 200)}.${index % 200}` }));
      }
    }
    lines.push(line({ key: '203.0.113.99', probe: true, status: 404 }));
    lines.push(line({ key: '198.51.100.250', cls: 'proxy' }));
    await settle(objectOf(source), rowsOf(source, lines));
    await store.addresses.prune(source.tenantId, NOW);
    const kept = await prisma.webAddressHour.findMany({
      where: { tenantId: source.tenantId },
      select: { address: true },
    });
    const addresses = kept.map((row) => row.address);
    expect(addresses).toHaveLength(WEB_ADDRESSES_PER_HOUR + 2);
    expect(addresses).toContain('203.0.113.99');
    expect(addresses).toContain(PROXY_ADDRESS);
    expect(addresses).not.toContain('198.51.0.0');

    expect(await store.addresses.purge(source.tenantId, new Date(HOUR_START.getTime() + HOUR))).toBe(
      WEB_ADDRESSES_PER_HOUR + 2,
    );
    expect(await prisma.webAddressHour.count({ where: { tenantId: source.tenantId } })).toBe(0);
  });
});
