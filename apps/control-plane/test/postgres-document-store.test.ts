import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AccessStore } from '../src/access/access-store.js';
import { AuditService } from '../src/audit/audit.service.js';
import { CheckoutStore } from '../src/checkout/checkout-store.js';
import {
  decodeValue,
  DOCUMENTS_TABLE,
  encodeValue,
  PostgresDocumentStore,
} from '../src/firestore/postgres-document-store.js';
import { LegalTextStore } from '../src/legal/legal-store.js';
import { CostModelStore, PricingTableStore } from '../src/pricing/pricing-store.js';
import { QuoteStore } from '../src/pricing/quote-store.js';
import { TenantStore } from '../src/tenants/tenant-store.js';
import { StripeEventStore } from '../src/webhook/stripe-event-store.js';
import { describeAccessStoreContract } from './support/access-store-contract.js';
import { describeCheckoutStoreContract } from './support/checkout-store-contract.js';
import { describeDirectTenantContract } from './support/direct-tenant-contract.js';
import { describeDocumentStoreContract } from './support/document-store-contract.js';
import { FakeClock } from './support/fake-clock.js';
import { describeLegalStoreContract } from './support/legal-store-contract.js';
import { describePricingStoreContract } from './support/pricing-store-contract.js';
import { describeStripeEventStoreContract } from './support/stripe-event-store-contract.js';
import { describeTenantStoreContract } from './support/tenant-store-contract.js';

/**
 * Os contratos do `DocumentStore` e dos repositórios (os mesmos do dublê e do emulador do Firestore) contra um
 * PostgreSQL real: o banco do plano de controle na AWS (`CP_PLATFORM=aws`). Usa `TEST_DATABASE_URL` (no CI, o
 * Postgres do job "Testes", o mesmo do apps/api) num schema só deste arquivo, para não esbarrar nas tabelas da API.
 * Sem a variável, os testes são pulados na máquina de desenvolvimento, nunca no CI.
 */
const url = process.env['TEST_DATABASE_URL'];
if (url === undefined && process.env['CI']) {
  throw new Error('TEST_DATABASE_URL não definida no CI: o job de testes sobe o Postgres de serviço');
}

const SCHEMA = 'cp_documents_test';

describe('codificação do JSON do Postgres', () => {
  it('Date vira {$date} e volta; chave com $ não se confunde com data', () => {
    const value = {
      at: new Date('2026-12-02T10:00:00.000Z'),
      $date: 'não é data',
      nested: { $$x: 1, list: [new Date(0), { $date: 'texto' }] },
    };
    const encoded = encodeValue(value);
    expect(JSON.parse(JSON.stringify(encoded))).toEqual({
      at: { $date: '2026-12-02T10:00:00.000Z' },
      $$date: 'não é data',
      nested: { $$$x: 1, list: [{ $date: '1970-01-01T00:00:00.000Z' }, { $$date: 'texto' }] },
    });
    expect(decodeValue(JSON.parse(JSON.stringify(encoded)))).toEqual(value);
  });
});

describe.skipIf(url === undefined)('PostgreSQL (plano de controle na AWS)', () => {
  let pool: pg.Pool;
  let documents: PostgresDocumentStore;

  beforeAll(async () => {
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await admin.query(`CREATE SCHEMA ${SCHEMA}`);
    await admin.end();
    pool = new pg.Pool({ connectionString: url, max: 5, options: `-c search_path=${SCHEMA}` });
    documents = new PostgresDocumentStore(pool);
    await documents.ensureSchema();
    // Idempotente: a segunda partida não falha.
    await documents.ensureSchema();
  });

  afterAll(async () => {
    await pool?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await documents?.close();
  });

  async function fresh(): Promise<PostgresDocumentStore> {
    await pool.query(`TRUNCATE ${DOCUMENTS_TABLE}`);
    return documents;
  }

  function services(store: PostgresDocumentStore) {
    const clock = new FakeClock();
    return { documents: store, clock, audit: new AuditService(store, clock) };
  }

  describeDocumentStoreContract('postgres', fresh);

  describeTenantStoreContract('postgres', async () => {
    const base = services(await fresh());
    return { ...base, store: new TenantStore(base.documents, base.clock, base.audit) };
  });

  describeStripeEventStoreContract('postgres', async () => {
    const base = services(await fresh());
    return {
      documents: base.documents,
      clock: base.clock,
      store: new StripeEventStore(base.documents, base.clock),
      tenants: new TenantStore(base.documents, base.clock, base.audit),
      checkouts: new CheckoutStore(base.documents, base.clock, base.audit),
    };
  });

  describeCheckoutStoreContract('postgres', async () => {
    const base = services(await fresh());
    return {
      ...base,
      store: new CheckoutStore(base.documents, base.clock, base.audit),
      tenants: new TenantStore(base.documents, base.clock, base.audit),
    };
  });

  describePricingStoreContract('postgres', async () => {
    const base = services(await fresh());
    return {
      ...base,
      tables: new PricingTableStore(base.documents, base.clock, base.audit),
      costs: new CostModelStore(base.documents, base.clock, base.audit),
      quotes: new QuoteStore(base.documents, base.clock),
    };
  });

  describeLegalStoreContract('postgres', async () => {
    const base = services(await fresh());
    return { ...base, store: new LegalTextStore(base.documents, base.clock, base.audit) };
  });

  describeAccessStoreContract('postgres', async () => {
    const base = services(await fresh());
    return {
      ...base,
      tenants: new TenantStore(base.documents, base.clock, base.audit),
      access: new AccessStore(base.documents, base.clock, base.audit),
    };
  });

  describeDirectTenantContract('postgres', async () => ({
    documents: await fresh(),
    clock: new FakeClock(),
  }));
});
