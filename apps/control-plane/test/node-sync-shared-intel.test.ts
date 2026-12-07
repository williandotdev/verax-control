import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  type NodeSyncRequest,
  nodeSyncResponseSchema,
  type SharedIntelList,
  sharedIntelListSchema,
  type SharedIntelReported,
  type SharedIntelSignedList,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/audit.service.js';
import { DEFAULT_NODE_SYNC_AUDIENCE } from '../src/common/config/env.schema.js';
import { enrollmentHash, newEnrollmentSecret } from '../src/enrollment/enrollment.js';
import { COLLECTIONS } from '../src/firestore/collections.js';
import { MemoryDocumentStore } from '../src/firestore/memory-document-store.js';
import { SHARED_INTEL_REFRESH_MS } from '../src/shared-intel/shared-intel-publisher.js';
import {
  NODE_SYNC_SHARED_INTEL_DOC,
  SHARED_INTEL_CURRENT_DOC,
} from '../src/shared-intel/shared-intel.schema.js';
import { TenantStore } from '../src/tenants/tenant-store.js';
import type { TenantRecord } from '../src/tenants/tenant.schema.js';
import { TestGoogleIdentity } from './support/access-fakes.js';
import { tenantIn } from './support/access-store-contract.js';
import { createApp } from './support/create-app.js';
import { FakeClock, MINUTE_MS } from './support/fake-clock.js';
import { LogCapture } from './support/log-capture.js';
import { fakeNodeIdentity, nodeSyncRequest } from './support/node-sync-fixtures.js';
import { demoTenant } from './support/tenant-store-contract.js';

/**
 * A inteligência compartilhada pela sincronização do nó (`POST /internal/node-sync/managed` e `/customer`, como o
 * cp-public repassa), sobre o Firestore em memória: desligada, o nó não manda nada, não recebe lista e o que havia é
 * apagado; ligada, o plano de controle guarda o que cada nó gerenciado mandou sob o cliente (o da VM do cliente só
 * recebe), publica a lista assinada (quantos clientes, sem dizer quais), tira os IPs de saída dos nós (são da Verax) e as
 * faixas reservadas, e só manda a lista ao nó que não tem esta versão.
 *
 * Dados fictícios: IPs das faixas de documentação (RFC 5737); o IP de saída dos nós de teste é 203.0.113.10.
 */

const WORKER_URL = 'https://cp-worker-123456789012.southamerica-east1.run.app';
const INVOKER = 'cp-invoker@projeto-exemplo.iam.gserviceaccount.com';
const PUBLIC_SA = 'cp-public@projeto-exemplo.iam.gserviceaccount.com';
const OWNER = 'responsavel@exemplo.example';
const NODES = 'projeto-dos-nos-demo';
const START = new Date(Date.now() - 24 * 60 * MINUTE_MS);
/**
 * Um destino de log só para os dois apps do arquivo: o nestjs-pino guarda o logger do primeiro app do processo, e o
 * segundo escreve no destino dele (`createApp`).
 */
const CAPTURE = new LogCapture();

const indicator = (value: string, overrides: Partial<SharedIntelReported> = {}): SharedIntelReported => ({
  kind: 'ip',
  value,
  tools: [],
  firstSeen: '2026-12-01',
  lastSeen: START.toISOString().slice(0, 10),
  ...overrides,
});

interface VmNode {
  kind: 'vm';
  tenant: TenantRecord;
  nodeKey: string;
  sequence: number;
  identity: ReturnType<typeof fakeNodeIdentity>;
}

interface ManagedNode {
  kind: 'managed';
  tenant: TenantRecord;
  sub: string;
  instance: string;
  sequence: number;
  identity: ReturnType<typeof fakeNodeIdentity>;
}

async function workerWith(env: Record<string, string>): Promise<{
  app: NestExpressApplication;
  documents: MemoryDocumentStore;
  clock: FakeClock;
  capture: LogCapture;
  node: () => Promise<VmNode>;
  managed: () => Promise<ManagedNode>;
  sync: (node: VmNode | ManagedNode, sharedIntel: NodeSyncRequest['sharedIntel']) => request.Test;
}> {
  const clock = new FakeClock(START);
  const documents = new MemoryDocumentStore();
  const google = new TestGoogleIdentity();
  const tenants = new TenantStore(documents, clock, new AuditService(documents, clock));
  const capture = CAPTURE;
  const app = await createApp({
    role: 'worker',
    clock,
    documentStore: documents,
    idTokenKeys: google,
    capture,
    env: {
      WORKER_URL,
      WORKER_SA_EMAIL: INVOKER,
      SCHEDULER_SA_EMAIL: INVOKER,
      OWNER_PRINCIPALS: OWNER,
      PUBLIC_SA_EMAIL: PUBLIC_SA,
      ...env,
    },
  });
  await app.listen(0, '127.0.0.1');
  let slugs = 0;
  const node = async (): Promise<VmNode> => {
    slugs += 1;
    const seed = demoTenant(`intel-${slugs}`);
    const created = await tenants.create(
      {
        ...seed,
        consent: undefined,
        stripe: undefined,
        billing: { mode: 'contract' },
        hosting: 'customer',
        configuration: { ...seed.configuration, mode: 'self_hosted' },
      },
      { reason: 'teste', audit: { actor: 'system' }, initialState: 'waiting_customer_install' },
    );
    const nodeKey = newEnrollmentSecret();
    const now = clock.now();
    const tenant = (
      await tenants.change(created.id, () => ({
        to: 'provisioning',
        reason: 'teste',
        audit: { actor: 'system' },
        mutate: (t) => ({
          ...t,
          enrollment: {
            codeHash: enrollmentHash(newEnrollmentSecret()),
            codeExpiresAt: new Date(now.getTime() + 60 * MINUTE_MS),
            codeCreatedAt: now,
            codeCreatedBy: `owner:${OWNER}`,
            claimedAt: now,
            nodeKeyHash: enrollmentHash(nodeKey),
          },
        }),
      }))
    ).tenant;
    return { kind: 'vm', tenant, nodeKey, sequence: 0, identity: fakeNodeIdentity() };
  };
  /** O nó gerenciado de um cliente (a identidade da GCP): o único que contribui. */
  const managed = async (): Promise<ManagedNode> => {
    slugs += 1;
    const sub = `4${String(slugs).padStart(20, '0')}`;
    const instance = `vx-intel-${slugs}`;
    const created = await tenantIn(tenants, `intel-ger-${slugs}`, 'active');
    const { tenant } = await tenants.change(created.id, () => ({
      reason: 'teste',
      audit: { actor: 'system' },
      mutate: (t) => ({
        ...t,
        resources: { nodesProject: NODES, instanceName: instance, serviceAccountUniqueId: sub },
      }),
    }));
    return { kind: 'managed', tenant, sub, instance, sequence: 0, identity: fakeNodeIdentity() };
  };
  const sync = (target: VmNode | ManagedNode, sharedIntel: NodeSyncRequest['sharedIntel']): request.Test => {
    target.sequence += 1;
    // Cada chamada do mesmo nó depois do intervalo mínimo (20 s).
    clock.advance(MINUTE_MS);
    const body = {
      ...nodeSyncRequest({
        sequence: target.sequence,
        sentAt: clock.now(),
        platform: target.kind === 'vm' ? 'vm' : 'gcp',
        identity: target.identity,
        ...(target.kind === 'managed' && { serviceAccountId: target.sub }),
        capabilities: ['log_sources', 'users', 'shared_intel'],
      }),
      sharedIntel,
    };
    const caller = `Bearer ${google.token({ email: PUBLIC_SA, aud: WORKER_URL })}`;
    if (target.kind === 'vm') {
      return request(app.getHttpServer())
        .post('/internal/node-sync/customer')
        .set('Authorization', caller)
        .send({ nodeKey: target.nodeKey, request: body });
    }
    const token = google.token({
      email: `${target.instance}@${NODES}.iam.gserviceaccount.com`,
      aud: DEFAULT_NODE_SYNC_AUDIENCE,
      payload: {
        sub: target.sub,
        google: {
          compute_engine: { project_id: NODES, instance_name: target.instance, zone: 'southamerica-east1-b' },
        },
      },
    });
    return request(app.getHttpServer())
      .post('/internal/node-sync/managed')
      .set('Authorization', caller)
      .send({ token, request: body });
  };
  return { app, documents, clock, capture, node, managed, sync };
}

function opened(
  signed: SharedIntelSignedList,
  publicKey: ReturnType<typeof createPublicKey>,
): SharedIntelList {
  expect(
    verify(null, Buffer.from(signed.payload, 'ascii'), publicKey, Buffer.from(signed.signature, 'base64url')),
  ).toBe(true);
  return sharedIntelListSchema.parse(JSON.parse(Buffer.from(signed.payload, 'base64url').toString('utf8')));
}

describe('cp-worker: inteligência compartilhada desligada (o padrão)', () => {
  let worker: Awaited<ReturnType<typeof workerWith>>;

  beforeAll(async () => {
    worker = await workerWith({});
  });

  afterAll(async () => {
    await worker.app.close();
  });

  it('apaga o que havia (a lista publicada e as contribuições), não pede, não guarda e não manda lista', async () => {
    const node = await worker.managed();
    const other = await worker.managed();
    // O que ficou de quando estava ligada.
    await worker.documents.runTransaction((tx) => {
      tx.set(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC, { version: 'qualquer' });
      tx.set(COLLECTIONS.nodeSync(other.tenant.id), NODE_SYNC_SHARED_INTEL_DOC, { indicators: [] });
      return Promise.resolve();
    });
    const response = await worker
      .sync(node, { listVersion: '01JF0000000000000000000001', indicators: [indicator('203.0.113.7/32')] })
      .expect(200);
    expect(nodeSyncResponseSchema.parse(response.body).sharedIntel).toEqual({
      enabled: false,
      contribute: false,
      list: null,
    });
    expect(await worker.documents.get(COLLECTIONS.nodeSync(node.tenant.id), NODE_SYNC_SHARED_INTEL_DOC)).toBe(
      undefined,
    );
    expect(await worker.documents.get(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC)).toBeUndefined();
    expect(
      await worker.documents.get(COLLECTIONS.nodeSync(other.tenant.id), NODE_SYNC_SHARED_INTEL_DOC),
    ).toBeUndefined();
    expect(worker.capture.entries().some((line) => line.event === 'shared_intel_retired')).toBe(true);
  });

  it('a capacidade sem a seção é pedido fora do contrato (400)', async () => {
    const node = await worker.node();
    await worker.sync(node, undefined).expect(400);
  });
});

describe('cp-worker: inteligência compartilhada ligada', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  let worker: Awaited<ReturnType<typeof workerWith>>;

  beforeAll(async () => {
    worker = await workerWith({ SHARED_INTEL_ENABLED: 'true', SHARED_INTEL_SIGNING_KEY: pem });
  });

  afterAll(async () => {
    await worker.app.close();
  });

  it('junta os clientes, tira o IP de saída dos nós e as faixas reservadas, e manda a lista só a quem não a tem', async () => {
    const a = await worker.managed();
    const b = await worker.managed();

    // A primeira chamada: o pedido de contribuir e a primeira lista (vazia).
    const first = nodeSyncResponseSchema.parse(
      (await worker.sync(a, { listVersion: null, indicators: [] }).expect(200)).body,
    ).sharedIntel;
    expect(first?.enabled).toBe(true);
    expect(first?.contribute).toBe(true);
    if (!first?.list) throw new Error('sem lista');
    const empty = opened(first.list, publicKey);
    expect(empty.entries).toEqual([]);

    // Os dois clientes mandam o mesmo endereço; o A manda também o IP de saída de um nó e uma faixa privada.
    await worker
      .sync(a, {
        listVersion: empty.version,
        indicators: [
          indicator('203.0.113.7/32', { tools: ['nuclei'] }),
          indicator('203.0.113.10/32'),
          indicator('10.0.0.7/32'),
        ],
      })
      .expect(200);
    await worker
      .sync(b, {
        listVersion: empty.version,
        indicators: [indicator('203.0.113.7/32', { tools: ['sqlmap'] })],
      })
      .expect(200);
    const stored = await worker.documents.get(COLLECTIONS.nodeSync(a.tenant.id), NODE_SYNC_SHARED_INTEL_DOC);
    expect((stored as { indicators: unknown[] }).indicators).toHaveLength(3);
    // No log, por cliente, quantos são novos (para notar um nó inundando a lista).
    expect(
      worker.capture
        .entries()
        .find(
          (line) => line.event === 'node_sync' && line.tenantId === a.tenant.id && line.sharedIntelNew === 3,
        ),
    ).toMatchObject({ sharedIntelIndicators: 3, sharedIntelAccepted: true });

    // Passada a hora, a lista é refeita.
    worker.clock.advance(SHARED_INTEL_REFRESH_MS);
    const refreshed = nodeSyncResponseSchema.parse(
      (
        await worker
          .sync(b, { listVersion: empty.version, indicators: [indicator('203.0.113.7/32')] })
          .expect(200)
      ).body,
    ).sharedIntel;
    if (!refreshed?.list) throw new Error('sem lista nova');
    const list = opened(refreshed.list, publicKey);
    expect(list.version > empty.version).toBe(true);
    expect(list.entries).toEqual([
      expect.objectContaining({
        kind: 'ip',
        value: '203.0.113.7/32',
        customers: 2,
        tools: ['nuclei', 'sqlmap'],
      }),
    ]);
    // Nenhum id de cliente, slug ou conta no conteúdo assinado.
    const text = Buffer.from(refreshed.list.payload, 'base64url').toString('utf8');
    expect(text).not.toContain(a.tenant.id);
    expect(text).not.toContain(b.tenant.id);
    expect(text).not.toContain(a.identity.tenantId);

    // Quem já tem esta versão não a recebe de novo.
    const same = nodeSyncResponseSchema.parse(
      (await worker.sync(a, { listVersion: list.version, indicators: [] }).expect(200)).body,
    ).sharedIntel;
    expect(same).toEqual({ enabled: true, contribute: true, list: null });
  });

  it('o nó na VM do cliente recebe a lista, mas o que ele manda é descartado', async () => {
    const vm = await worker.node();
    const response = nodeSyncResponseSchema.parse(
      (await worker.sync(vm, { listVersion: null, indicators: [indicator('198.51.100.77/32')] }).expect(200))
        .body,
    ).sharedIntel;
    expect(response?.enabled).toBe(true);
    expect(response?.contribute).toBe(false);
    expect(response?.list).not.toBeNull();
    expect(
      await worker.documents.get(COLLECTIONS.nodeSync(vm.tenant.id), NODE_SYNC_SHARED_INTEL_DOC),
    ).toBeUndefined();
    // Nem numa lista refeita o endereço dele aparece.
    worker.clock.advance(SHARED_INTEL_REFRESH_MS);
    const refreshed = nodeSyncResponseSchema.parse(
      (await worker.sync(vm, { listVersion: null, indicators: [indicator('198.51.100.77/32')] }).expect(200))
        .body,
    ).sharedIntel;
    if (!refreshed?.list) throw new Error('sem lista');
    expect(opened(refreshed.list, publicKey).entries.map((entry) => entry.value)).not.toContain(
      '198.51.100.77/32',
    );
  });

  it('a lista publicada com outra configuração é refeita na hora (a retirada de emergência)', async () => {
    const node = await worker.managed();
    const first = nodeSyncResponseSchema.parse(
      (await worker.sync(node, { listVersion: null, indicators: [] }).expect(200)).body,
    ).sharedIntel;
    if (!first?.list) throw new Error('sem lista');
    const version = opened(first.list, publicKey).version;
    // A lista em vigor saiu com outra configuração (outras faixas excluídas, antes do deploy).
    const current = (await worker.documents.get(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC)) as Record<
      string,
      unknown
    >;
    await worker.documents.runTransaction((tx) => {
      tx.set(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC, { ...current, configHash: 'outra' });
      return Promise.resolve();
    });
    const again = nodeSyncResponseSchema.parse(
      (await worker.sync(node, { listVersion: version, indicators: [] }).expect(200)).body,
    ).sharedIntel;
    if (!again?.list) throw new Error('a lista não foi refeita');
    expect(opened(again.list, publicKey).version > version).toBe(true);
  });
});
