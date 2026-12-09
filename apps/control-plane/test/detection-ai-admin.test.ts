import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { openAiKey } from '@verax/vault-envelope';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/audit.service.js';
import { AI_KEY_VAULT_VERSION } from '../src/detection-ai/ai-key-vault.js';
import { AI_KEY_DOC, aiKeyDocSchema, NODE_AI_SETTINGS_DOC } from '../src/detection-ai/detection-ai.schema.js';
import { COLLECTIONS } from '../src/firestore/collections.js';
import { TenantStore } from '../src/tenants/tenant-store.js';
import type { TenantRecord } from '../src/tenants/tenant.schema.js';
import { MemoryAdminSecrets, seedOwnerSession } from './support/admin-auth.js';
import { createApp } from './support/create-app.js';
import { FakeClock, MINUTE_MS } from './support/fake-clock.js';
import { LogCapture } from './support/log-capture.js';
import { RecordingDocumentStore } from './support/recording-document-store.js';
import { demoTenant } from './support/tenant-store-contract.js';

const OWNER = 'responsavel@verax.example';

function apiKey(): string {
  return `sk-ant-api99-${randomBytes(40).toString('base64url')}`;
}

describe('cp-admin: chave da IA e a IA por cliente', () => {
  const clock = new FakeClock(new Date('2026-12-09T12:00:00.000Z'));
  const documents = new RecordingDocumentStore();
  const audit = new AuditService(documents, clock);
  const tenants = new TenantStore(documents, clock, audit);
  const capture = new LogCapture();
  const vault = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const publicPem = vault.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  let app: NestExpressApplication;
  let cookie = '';
  let slugs = 0;

  beforeAll(async () => {
    app = await createApp({
      role: 'admin',
      nodeEnv: 'production',
      trustProxyHops: 1,
      capture,
      documentStore: documents,
      clock,
      adminSecrets: new MemoryAdminSecrets(),
      env: {
        ADMIN_SECRETS_PROJECT_ID: 'projeto-exemplo',
        OWNER_PRINCIPALS: OWNER,
        // Numa linha só, como no SSM: as quebras como `\n`.
        AI_KEY_VAULT_PUBLIC_KEY: publicPem.trim().replaceAll('\n', '\\n'),
      },
    });
    await app.listen(0, '127.0.0.1');
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(async () => {
    clock.advance(2 * 60 * MINUTE_MS);
    cookie = await seedOwnerSession(documents, clock, OWNER);
  });

  function send(method: 'put' | 'delete', path: string, body?: unknown): request.Test {
    const http = request(app.getHttpServer());
    const call = (method === 'put' ? http.put(path) : http.delete(path)).set('Cookie', cookie);
    return body === undefined
      ? call
      : call.set('Content-Type', 'application/json').send(JSON.stringify(body));
  }

  function get(path: string): request.Test {
    return request(app.getHttpServer()).get(path).set('Cookie', cookie);
  }

  async function auditActions(): Promise<{ action: string; details?: Record<string, unknown> }[]> {
    const rows = await documents.query(COLLECTIONS.auditLog);
    return rows.map((row) => row.data as { action: string; details?: Record<string, unknown> });
  }

  async function customer(): Promise<TenantRecord> {
    slugs += 1;
    const seed = demoTenant(`ia-console-${slugs}`);
    return tenants.create(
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
  }

  it('cadastra a chave cifrada, mostra só o final, audita sem a chave e nunca a registra em log', async () => {
    expect((await get('/v1/admin/ai')).body).toMatchObject({
      model: 'claude-opus-5-5',
      vaultReady: true,
      key: null,
    });
    const key = apiKey();
    const saved = await send('put', '/v1/admin/ai/key', { apiKey: key });
    expect(saved.status).toBe(200);
    expect(saved.body).toMatchObject({ key: { hint: key.slice(-4), updatedBy: `owner:${OWNER}` } });
    expect(JSON.stringify(saved.body)).not.toContain(key.slice(0, -4));
    const stored = aiKeyDocSchema.parse(await documents.get(COLLECTIONS.aiSettings, AI_KEY_DOC));
    expect(stored.envelope).not.toContain(key);
    // Só o cp-worker (com a privada) abre.
    const keys = {
      privateKey: (version: number) => (version === AI_KEY_VAULT_VERSION ? vault.privateKey : undefined),
    };
    expect(openAiKey(keys, stored.envelope)).toBe(key);
    const replaced = await send('put', '/v1/admin/ai/key', { apiKey: apiKey() });
    expect(replaced.status).toBe(200);
    expect((await send('delete', '/v1/admin/ai/key', {})).status).toBe(204);
    expect((await get('/v1/admin/ai')).body).toMatchObject({ key: null });
    const actions = (await auditActions()).filter((entry) => entry.action.startsWith('ai.'));
    expect(actions.map((entry) => entry.action)).toEqual(['ai.key_set', 'ai.key_replaced', 'ai.key_removed']);
    expect(JSON.stringify(actions)).not.toContain(key);
    expect(capture.text).not.toContain(key);
  });

  it('recusa o que não parece uma chave, sem ecoar o valor', async () => {
    const response = await send('put', '/v1/admin/ai/key', { apiKey: 'senha-errada-123' });
    expect(response.status).toBe(400);
    expect(JSON.stringify(response.body)).not.toContain('senha-errada-123');
  });

  it('liga a IA para um cliente com o limite do mês, audita, e começa desligada', async () => {
    const tenant = await customer();
    const before = await get(`/v1/admin/tenants/${tenant.id}/ai`);
    expect(before.body).toMatchObject({
      enabled: false,
      monthlyLimitUsd: 20,
      spentUsd: 0,
      limitReached: false,
    });
    const on = await send('put', `/v1/admin/tenants/${tenant.id}/ai`, {
      enabled: true,
      monthlyLimitUsd: 35.5,
    });
    expect(on.status).toBe(200);
    expect(on.body).toMatchObject({ enabled: true, monthlyLimitUsd: 35.5, month: '2026-12' });
    expect(await documents.get(COLLECTIONS.nodeAi(tenant.id), NODE_AI_SETTINGS_DOC)).toMatchObject({
      enabled: true,
      monthlyLimitUsd: 35.5,
    });
    const entry = (await auditActions()).find(
      (row) =>
        row.action === 'tenant.console_request' && row.details?.['operation'] === 'detection_ai_settings',
    );
    expect(entry?.details).toMatchObject({ enabled: true, monthlyLimitUsd: 35.5, previousEnabled: false });
    for (const body of [
      { enabled: true, monthlyLimitUsd: 0 },
      { enabled: true, monthlyLimitUsd: 10.555 },
      { enabled: 'sim', monthlyLimitUsd: 10 },
      { enabled: true, monthlyLimitUsd: 10, extra: 1 },
    ]) {
      expect((await send('put', `/v1/admin/tenants/${tenant.id}/ai`, body)).status).toBe(400);
    }
    expect((await get('/v1/admin/tenants/01ARZ3NDEKTSV4RRFFQ69G5FAV/ai')).status).toBe(404);
  });

  it('sem sessão do responsável, nada responde', async () => {
    expect((await request(app.getHttpServer()).get('/v1/admin/ai')).status).toBe(401);
    expect(
      (await request(app.getHttpServer()).put('/v1/admin/ai/key').send({ apiKey: apiKey() })).status,
    ).toBe(401);
  });
});
