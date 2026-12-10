import { AWS_READER_AUDIENCE, cloudAccountSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { toStoredState } from '../common/audit/audit.service.js';
import { loadConfig } from '../common/config/load-config.js';
import { REDACTED, sanitize } from '../common/logger/sanitize.js';
import { type AccountRow, awsNodeIdentityOf, type NodeFacts, toAccount } from './cloud-account-data.js';

// Valores fictícios: conta de documentação, IP de documentação (RFC 5737) e um nó de exemplo.
const ROLE = 'arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a';
const EXTERNAL_ID = 'verax-cliente-demo-a-0001';
const SERVICE_ACCOUNT = '123456789012345678901';
const EGRESS = '203.0.113.10/32';

const CREATED = new Date('2026-12-01T00:00:00.000Z');

function row(overrides: Partial<AccountRow> = {}): AccountRow {
  return {
    id: '018f2c1e-0000-7000-8000-0000000c0d01',
    tenantId: '018f2c1e-0000-7000-8000-0000000c0d02',
    provider: 'aws',
    accountId: '222222222222',
    regions: ['sa-east-1'],
    cloudtrailBucket: null,
    guarddutyBucket: null,
    wafBucket: null,
    pubsubSubscription: null,
    sinkWriterIdentity: null,
    zones: [],
    lastEventAt: null,
    connection: 'waiting',
    connectionError: null,
    collectionError: null,
    lastCollectedAt: null,
    checkRequestedAt: null,
    ingestFrom: null,
    status: 'active',
    origin: 'panel',
    controlPlaneRevision: null,
    createdAt: CREATED,
    updatedAt: CREATED,
    credential: null,
    ...overrides,
  };
}

/** O nó na GCP, como hoje: a conta de serviço do Google e o audience. */
const gcpNode: NodeFacts = {
  egressIps: [EGRESS],
  serviceAccountId: SERVICE_ACCOUNT,
  audience: AWS_READER_AUDIENCE,
};
/** O nó na AWS: sem a conta de serviço, com o papel da instância e o ExternalId. */
const awsNode: NodeFacts = {
  egressIps: [EGRESS],
  serviceAccountId: null,
  audience: AWS_READER_AUDIENCE,
  awsNode: { roleArn: ROLE, externalId: EXTERNAL_ID },
};

describe('a conta como a API a devolve: a identidade do nó para a pilha', () => {
  it('nó na AWS: a conta AWS leva o papel do nó e o ExternalId, no formato do contrato', () => {
    const account = toAccount(row(), awsNode);
    expect(account).toMatchObject({
      nodeServiceAccountId: null,
      nodeRoleArn: ROLE,
      externalId: EXTERNAL_ID,
      egressIps: [EGRESS],
      webIdentityAudience: AWS_READER_AUDIENCE,
    });
    expect(cloudAccountSchema.parse(account)).toMatchObject({ nodeRoleArn: ROLE, externalId: EXTERNAL_ID });
  });

  it('nó na GCP (e o nó de antes): os campos nem vêm, como antes', () => {
    const account = toAccount(row(), gcpNode);
    expect(account).toMatchObject({ nodeServiceAccountId: SERVICE_ACCOUNT });
    expect(account).not.toHaveProperty('nodeRoleArn');
    expect(account).not.toHaveProperty('externalId');
    expect(JSON.stringify(account)).not.toMatch(/externalId/i);
    expect(toAccount(row(), { ...gcpNode, awsNode: null })).not.toHaveProperty('externalId');
  });

  it('só a conta AWS leva a identidade do nó: GCP e Cloudflare, no nó na AWS, ficam sem ela', () => {
    for (const provider of ['gcp', 'cloudflare'] as const) {
      const account = toAccount(row({ provider, accountId: 'vx-projeto-demo', regions: [] }), awsNode);
      expect(account, provider).not.toHaveProperty('nodeRoleArn');
      expect(JSON.stringify(account), provider).not.toContain(EXTERNAL_ID);
    }
  });

  it('o ExternalId nunca vai para a trilha nem para o log: a chave é ocultada pela limpeza de sempre', () => {
    const account = toAccount(row(), awsNode);
    const stored = JSON.stringify(toStoredState({ before: null, after: account }));
    expect(stored).not.toContain(EXTERNAL_ID);
    expect(stored).toContain(`"externalId":"${REDACTED}"`);
    // O papel do nó não é segredo e fica, como a conta de serviço do Google.
    expect(stored).toContain(ROLE);
    expect(JSON.stringify(sanitize({ account }))).not.toContain(EXTERNAL_ID);
  });
});

describe('a identidade do nó na AWS, da configuração', () => {
  // O ambiente mínimo de `load-config.test.ts`.
  const base = {
    NODE_ENV: 'development',
    WEB_ORIGIN: 'http://localhost:5173',
    API_ORIGIN: 'http://localhost:3000',
    BETTER_AUTH_SECRET: 'x'.repeat(43),
    CSRF_SECRET: 'y'.repeat(43),
    MAIL_FROM: 'nao-responda@verax.example',
    DATABASE_URL: 'postgresql://verax:secret@localhost:5432/verax',
  };

  it('no nó na AWS, o papel da instância e o ExternalId; fora dele, nenhum', () => {
    expect(
      awsNodeIdentityOf(
        loadConfig({
          ...base,
          NODE_PLATFORM: 'aws',
          AWS_NODE_ROLE_ARN: ROLE,
          AWS_READER_EXTERNAL_ID: EXTERNAL_ID,
        }),
      ),
    ).toEqual({ roleArn: ROLE, externalId: EXTERNAL_ID });
    expect(awsNodeIdentityOf(loadConfig(base))).toBeNull();
    expect(awsNodeIdentityOf(loadConfig({ ...base, NODE_PLATFORM: 'vm' }))).toBeNull();
    expect(awsNodeIdentityOf(loadConfig({ ...base, NODE_SA_UNIQUE_ID: SERVICE_ACCOUNT }))).toBeNull();
  });

  it('nunca na célula, nem com um dos dois faltando (a configuração já recusa os dois casos)', () => {
    const aws = {
      NODE_PLATFORM: 'aws' as const,
      AWS_NODE_ROLE_ARN: ROLE,
      AWS_READER_EXTERNAL_ID: EXTERNAL_ID,
    };
    expect(awsNodeIdentityOf({ ...aws, cell: { domain: 'exemplo.com.br', staffSlug: 'verax' } })).toBeNull();
    expect(awsNodeIdentityOf({ ...aws, cell: null, AWS_READER_EXTERNAL_ID: undefined })).toBeNull();
    expect(awsNodeIdentityOf({ ...aws, cell: null, AWS_NODE_ROLE_ARN: undefined })).toBeNull();
    expect(awsNodeIdentityOf({ ...aws, cell: null })).toEqual({ roleArn: ROLE, externalId: EXTERNAL_ID });
  });
});
