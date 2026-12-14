import type { NestExpressApplication } from '@nestjs/platform-express';
import { type NodeSyncAwsIdentity, nodeSyncAwsAmzDate, nodeSyncResponseSchema } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/audit.service.js';
import { DEFAULT_NODE_SYNC_AUDIENCE } from '../src/common/config/env.schema.js';
import { COLLECTIONS } from '../src/firestore/collections.js';
import { MemoryDocumentStore } from '../src/firestore/memory-document-store.js';
import { NODE_SYNC_STATE_DOC, nodeSyncStateSchema } from '../src/node-sync/node-sync.schema.js';
import { TenantStore } from '../src/tenants/tenant-store.js';
import type { TenantRecord } from '../src/tenants/tenant.schema.js';
import { TestGoogleIdentity } from './support/access-fakes.js';
import { type DemoState, tenantIn } from './support/access-store-contract.js';
import { createApp } from './support/create-app.js';
import { FakeClock, MINUTE_MS } from './support/fake-clock.js';
import { LogCapture } from './support/log-capture.js';
import { nodeSyncRequest } from './support/node-sync-fixtures.js';

const WORKER_URL = 'https://cp-worker-123456789012.southamerica-east1.run.app';
const INVOKER = 'cp-invoker@projeto-exemplo.iam.gserviceaccount.com';
const PUBLIC_SA = 'cp-public@projeto-exemplo.iam.gserviceaccount.com';
const OWNER = 'responsavel@exemplo.example';
/** A conta dos nós de exemplo (não é de ninguém). */
const NODES_ACCOUNT = '111122223333';
const START = new Date(Date.now() - 24 * 60 * MINUTE_MS);
// Valores de exemplo, no formato (não são credenciais).
const SESSION_TOKEN = 'IQoJb3JpZ2luX2VjEXEMPLOsessaoDoNo+token/AB==';
const SIGNATURE = 'c'.repeat(64);

/** O STS de mentira: o que o cp-worker mandou e o que responder (quem assinou, um erro ou a rede fora). */
class FakeSts {
  calls: { url: string; headers: Record<string, string>; body: string }[] = [];
  answer: { slug: string } | { status: number; code: string } | 'down' = { slug: 'x' };

  readonly fetch = ((url: string | URL | Request, init?: RequestInit) => {
    this.calls.push({
      url: typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
      headers: { ...(init?.headers as Record<string, string>) },
      body: typeof init?.body === 'string' ? init.body : '',
    });
    const answer = this.answer;
    if (answer === 'down') return Promise.reject(new Error('rede'));
    if ('status' in answer) {
      return Promise.resolve(
        new Response(`<ErrorResponse><Error><Code>${answer.code}</Code></Error></ErrorResponse>`, {
          status: answer.status,
        }),
      );
    }
    const instance = 'i-0123456789abcdef0';
    return Promise.resolve(
      new Response(
        '<GetCallerIdentityResponse><GetCallerIdentityResult>' +
          `<Arn>arn:aws:sts::${NODES_ACCOUNT}:assumed-role/verax-node-${answer.slug}/${instance}</Arn>` +
          `<UserId>AROAEXEMPLO000000000:${instance}</UserId>` +
          `<Account>${NODES_ACCOUNT}</Account>` +
          '</GetCallerIdentityResult></GetCallerIdentityResponse>',
        { status: 200 },
      ),
    );
  }) as typeof fetch;
}

/**
 * A sincronização do nó na AWS pelo cp-worker (`POST /internal/node-sync/aws`, como o cp-public repassa): a assinatura
 * conferida no STS (um dublê), o cliente pelo slug do papel `verax-node-<slug>`, o corpo de um nó na AWS, e as recusas.
 */
describe('cp-worker: sincronização do nó na AWS', () => {
  const capture = new LogCapture();
  const clock = new FakeClock(START);
  const documents = new MemoryDocumentStore();
  const google = new TestGoogleIdentity();
  const audit = new AuditService(documents, clock);
  const tenants = new TenantStore(documents, clock, audit);
  const sts = new FakeSts();
  let app: NestExpressApplication;
  let slugs = 0;
  let sequence = 0;

  beforeAll(async () => {
    app = await createApp({
      role: 'worker',
      clock,
      documentStore: documents,
      idTokenKeys: google,
      capture,
      awsStsFetch: sts.fetch,
      env: {
        LOG_LEVEL: 'debug',
        WORKER_URL,
        WORKER_SA_EMAIL: INVOKER,
        SCHEDULER_SA_EMAIL: INVOKER,
        OWNER_PRINCIPALS: OWNER,
        PUBLIC_SA_EMAIL: PUBLIC_SA,
        NODE_SYNC_AWS_ACCOUNT_ID: NODES_ACCOUNT,
      },
    });
    await app.listen(0, '127.0.0.1');
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    clock.advance(MINUTE_MS);
    sts.calls = [];
  });

  async function awsTenant(state: DemoState = 'active'): Promise<TenantRecord> {
    slugs += 1;
    const tenant = await tenantIn(tenants, `aws-sync-${slugs}`, state);
    sts.answer = { slug: tenant.slug };
    return tenant;
  }

  function identity(): NodeSyncAwsIdentity {
    return {
      accessKeyId: 'ASIAEXEMPLO0000000000',
      amzDate: nodeSyncAwsAmzDate(clock.now()),
      signature: SIGNATURE,
      sessionToken: SESSION_TOKEN,
    };
  }

  function sync(options: Partial<Parameters<typeof nodeSyncRequest>[0]> = {}): request.Test {
    sequence += 1;
    return request(app.getHttpServer())
      .post('/internal/node-sync/aws')
      .set('Authorization', `Bearer ${google.token({ email: PUBLIC_SA, aud: WORKER_URL })}`)
      .send({
        identity: identity(),
        request: nodeSyncRequest({ sequence, sentAt: clock.now(), platform: 'aws', ...options }),
      });
  }

  it('o nó na AWS conferido no STS sincroniza como o cliente do slug do papel', async () => {
    const tenant = await awsTenant();
    const response = await sync();
    expect(response.status).toBe(200);
    expect(nodeSyncResponseSchema.parse(response.body).protocol).toBe(1);
    // A chamada ao STS: o endereço fixo e o audience da rota, assinado pelo nó.
    expect(sts.calls).toHaveLength(1);
    expect(sts.calls[0]?.url).toBe('https://sts.us-east-1.amazonaws.com/');
    expect(sts.calls[0]?.headers['x-verax-node-sync-audience']).toBe(DEFAULT_NODE_SYNC_AUDIENCE);
    expect(sts.calls[0]?.body).toBe('Action=GetCallerIdentity&Version=2011-06-15');
    const state = nodeSyncStateSchema.parse(
      await documents.get(COLLECTIONS.nodeSync(tenant.id), NODE_SYNC_STATE_DOC),
    );
    expect(state).toMatchObject({ authKind: 'aws_identity', platform: 'aws', serviceAccountId: null });
    // O token da sessão e a assinatura nunca vão a log.
    expect(capture.text).not.toContain(SESSION_TOKEN);
    expect(capture.text).not.toContain(SIGNATURE);
  });

  it('o STS recusando a assinatura é 401, sem tocar no estado', async () => {
    const tenant = await awsTenant();
    sts.answer = { status: 403, code: 'SignatureDoesNotMatch' };
    const response = await sync();
    expect(response.status).toBe(401);
    expect(await documents.get(COLLECTIONS.nodeSync(tenant.id), NODE_SYNC_STATE_DOC)).toBeUndefined();
    expect(capture.text).toContain('aws_refused_SignatureDoesNotMatch');
  });

  it('o STS fora do ar é 503 (o nó tenta de novo), não 401', async () => {
    await awsTenant();
    sts.answer = 'down';
    expect((await sync()).status).toBe(503);
    expect(capture.text).toContain('node_sync_aws_unavailable');
  });

  it('o papel de um slug sem cliente é 404', async () => {
    await awsTenant();
    sts.answer = { slug: 'sem-cliente' };
    expect((await sync()).status).toBe(404);
  });

  it('o corpo de outra plataforma, com a identidade da AWS, é 401', async () => {
    await awsTenant();
    expect((await sync({ platform: 'gcp' })).status).toBe(401);
    expect((await sync({ platform: 'aws', serviceAccountId: '100000000000000000001' })).status).toBe(401);
  });

  it('o cliente fora dos estados com nó é 404', async () => {
    await awsTenant('canceled');
    expect((await sync()).status).toBe(404);
  });

  it('a identidade fora do formato nem chega ao STS', async () => {
    await awsTenant();
    sequence += 1;
    const response = await request(app.getHttpServer())
      .post('/internal/node-sync/aws')
      .set('Authorization', `Bearer ${google.token({ email: PUBLIC_SA, aud: WORKER_URL })}`)
      .send({
        identity: { ...identity(), accessKeyId: 'AKIAEXEMPLO0000000000' },
        request: nodeSyncRequest({ sequence, sentAt: clock.now(), platform: 'aws' }),
      });
    expect(response.status).toBe(400);
    expect(sts.calls).toHaveLength(0);
  });
});
