import { randomInt } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AlertEventBackfill } from '../src/alerts/alert-event-backfill.js';
import { alertEventExcerpt } from '../src/alerts/alert-event.js';
import type { AlertSearchClient } from '../src/alerts/alert-sync.js';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { AlertSearch } from '../src/indexer/alert-queries.js';
import type { AlertHit } from '../src/indexer/indexer.client.js';
import { fimAlert } from './alerts/agent-fixtures.js';
import { cloudTrailAlert } from './alerts/fixtures.js';
import { insertFinding } from './support/cases.js';
import { customer } from './support/case-notices.js';
import { createOwnDatabase, type OwnDatabase } from './support/own-database.js';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Indexer falso que responde ao `terms` de ids do preenchimento, com os documentos que ainda tem. */
class IdIndexer implements AlertSearchClient {
  requests: AlertSearch[] = [];
  constructor(readonly documents: Map<string, Record<string, unknown>>) {}

  search(request: AlertSearch): Promise<AlertHit[]> {
    this.requests.push(request);
    const body = request.body as { query: { bool: { filter: { terms: { id: string[] } }[] } } };
    const ids = body.query.bool.filter[0]?.terms.id ?? [];
    return Promise.resolve(
      ids.flatMap((id) => {
        const source = this.documents.get(id);
        return source === undefined ? [] : [{ index: 'wazuh-alerts-4.x-2026.11.20', id, sort: [], source }];
      }),
    );
  }
}

const alertId = () => `1793527200.${randomInt(100_000, 999_999)}`;

// O banco é só deste arquivo: o preenchimento lê os achados de todos os clientes, como no nó.
describe('preenchimento do evento do alerta dos achados de antes (sem cópia de log bruto, 04/12/2026)', () => {
  let database: OwnDatabase;
  let prisma: PrismaService;
  let tenantId: string;

  beforeAll(async () => {
    database = await createOwnDatabase('evento_alerta');
    prisma = new PrismaService({ DATABASE_URL: database.url });
    tenantId = await customer(prisma);
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    await database?.drop();
  });

  beforeEach(async () => {
    await prisma.finding.deleteMany({});
  });

  /** Um achado de antes do `alertEvent`, com o id do alerta, e o documento dele no indexer. */
  async function previous(
    document: Record<string, unknown>,
    overrides: Parameters<typeof insertFinding>[2] = {},
  ) {
    const rawEventId = alertId();
    const findingId = await insertFinding(prisma, tenantId, {
      rawEventId,
      occurredAt: new Date(Date.now() - 2 * DAY_MS),
      ...overrides,
    });
    return { findingId, rawEventId, document: { ...document, id: rawEventId } };
  }

  const eventOf = async (id: string) =>
    (await prisma.finding.findUniqueOrThrow({ where: { id }, select: { alertEvent: true } })).alertEvent;

  it('grava no achado o mesmo evento enxuto da chegada, sem o log inteiro, e sem mexer no updatedAt', async () => {
    const trail = await previous(cloudTrailAlert({ account: '111111111111' }));
    const fim = await previous(fimAlert());
    const before = await prisma.finding.findMany({
      select: { id: true, updatedAt: true },
      orderBy: { id: 'asc' },
    });
    const indexer = new IdIndexer(
      new Map([
        [trail.rawEventId, trail.document],
        [fim.rawEventId, fim.document],
      ]),
    );

    const report = await new AlertEventBackfill(prisma, indexer).runOnce();

    expect(report).toEqual({ filled: 2, missing: 0, done: true });
    // Uma consulta só, pelos dois ids.
    expect(indexer.requests).toHaveLength(1);
    expect(await eventOf(trail.findingId)).toEqual(alertEventExcerpt(trail.document));
    const stored = await eventOf(fim.findingId);
    expect(stored).toEqual(alertEventExcerpt(fim.document));
    expect(JSON.stringify(stored)).toContain('/etc/sudoers');
    for (const id of [trail.findingId, fim.findingId]) {
      expect(JSON.stringify(await eventOf(id))).not.toContain('full_log');
    }
    const after = await prisma.finding.findMany({
      select: { id: true, updatedAt: true },
      orderBy: { id: 'asc' },
    });
    expect(after).toEqual(before);
  });

  it('não toca no achado que já tem o evento, no de outra origem, no sem id do alerta nem no de fora da janela', async () => {
    const kept = { rule: { id: '80254', level: 5 }, _excerpt: { version: 1, omitted: 0 } };
    const withEvent = await previous(cloudTrailAlert(), { alertEvent: kept });
    const gcp = await previous(cloudTrailAlert(), { source: 'gcp' });
    const old = await previous(cloudTrailAlert(), { occurredAt: new Date(Date.now() - 40 * DAY_MS) });
    const noId = await insertFinding(prisma, tenantId, { rawEventId: null });
    const indexer = new IdIndexer(
      new Map([withEvent, gcp, old].map((item) => [item.rawEventId, item.document] as const)),
    );

    const report = await new AlertEventBackfill(prisma, indexer).runOnce();

    expect(report).toEqual({ filled: 0, missing: 0, done: true });
    expect(indexer.requests).toHaveLength(0);
    expect(await eventOf(withEvent.findingId)).toEqual(kept);
    for (const id of [gcp.findingId, old.findingId, noId]) expect(await eventOf(id)).toBeNull();
  });

  it('o alerta que o índice já não tem fica sem evento, e a passada termina; a seguinte nem consulta', async () => {
    const gone = await previous(cloudTrailAlert());
    const indexer = new IdIndexer(new Map());
    const backfill = new AlertEventBackfill(prisma, indexer);

    expect(await backfill.runOnce()).toEqual({ filled: 0, missing: 1, done: true });
    expect(await eventOf(gone.findingId)).toBeNull();
    expect(await backfill.runOnce()).toEqual({ filled: 0, missing: 0, done: true });
    expect(indexer.requests).toHaveLength(1);
  });

  it('em lotes: a execução seguinte continua de onde a anterior parou', async () => {
    const items = await Promise.all(Array.from({ length: 5 }, () => previous(cloudTrailAlert())));
    const indexer = new IdIndexer(new Map(items.map((item) => [item.rawEventId, item.document] as const)));
    const backfill = new AlertEventBackfill(prisma, indexer, { batch: 2, maxBatches: 1 });

    expect(await backfill.runOnce()).toEqual({ filled: 2, missing: 0, done: false });
    expect(await backfill.runOnce()).toEqual({ filled: 2, missing: 0, done: false });
    expect(await backfill.runOnce()).toEqual({ filled: 1, missing: 0, done: true });
    for (const item of items) expect(await eventOf(item.findingId)).not.toBeNull();
  });

  it('idempotente: o achado que ganhou o evento no meio (a chegada, outra réplica) não é sobrescrito', async () => {
    const item = await previous(cloudTrailAlert());
    const indexer = new IdIndexer(new Map([[item.rawEventId, item.document]]));
    const backfill = new AlertEventBackfill(prisma, indexer);
    const meanwhile = { rule: { id: '1', level: 5 }, _excerpt: { version: 1, omitted: 0 } };
    const search = indexer.search.bind(indexer);
    indexer.search = async (request) => {
      await prisma.finding.update({ where: { id: item.findingId }, data: { alertEvent: meanwhile } });
      return search(request);
    };

    expect(await backfill.runOnce()).toEqual({ filled: 0, missing: 0, done: true });
    expect(await eventOf(item.findingId)).toEqual(meanwhile);
  });

  it('a parada do worker interrompe entre os lotes', async () => {
    await previous(cloudTrailAlert());
    const controller = new AbortController();
    controller.abort(new DOMException('o worker está parando', 'AbortError'));
    await expect(
      new AlertEventBackfill(prisma, new IdIndexer(new Map())).runOnce(controller.signal),
    ).rejects.toThrow('o worker está parando');
  });
});
