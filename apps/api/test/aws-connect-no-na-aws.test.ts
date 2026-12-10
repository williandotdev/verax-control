import 'reflect-metadata';
import { randomInt } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { awsOnboardingSchema, cloudAccountSchema, paginatedSchema, type Role } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { createSignedInUser, createTenant, withCsrf } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';
import { LogCapture } from './support/log-capture.js';
import type { TestSession } from './support/tenant-isolation.js';

// Valores fictícios: a conta de documentação no papel do nó, um ExternalId de exemplo e o IP de documentação (RFC 5737).
const ROLE = 'arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a';
const EXTERNAL_ID = 'verax-cliente-demo-a-0001';
const EGRESS = '203.0.113.10/32';
const accountId = () => String(randomInt(100_000_000_000, 999_999_999_999));

/**
 * A conta AWS no nó na AWS (`NODE_PLATFORM=aws`, modelo 4 do papel): a pilha do cliente confia no papel da instância
 * do nó com o ExternalId dele, no lugar da conta de serviço do Google. A API leva os dois valores ao painel (o arquivo
 * da pilha, o comando da CLI e o "Conectar"); o ExternalId só sai na resposta a quem lê as contas do próprio cliente,
 * nunca no log nem na trilha.
 */
describe('Conectar AWS no nó na AWS: o papel do nó e o ExternalId para a pilha', () => {
  const capture = new LogCapture();
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  const sessions = new Map<string, TestSession>();

  async function sessionFor(tenantId: string | null, role: Role): Promise<TestSession> {
    const user = await createSignedInUser(app, { role, ...(tenantId !== null && { tenantId }) });
    const { cookie, token } = await withCsrf(app, user.cookie);
    return { cookie, csrfToken: token };
  }
  const session = (name: string) => sessions.get(name) as TestSession;
  const get = (who: TestSession, path: string) =>
    request(app.getHttpServer()).get(path).set('Cookie', who.cookie);
  const write = (who: TestSession, method: 'post' | 'patch', path: string) => {
    const agent = request(app.getHttpServer());
    return agent[method](path)
      .set('Cookie', who.cookie)
      .set('Origin', TEST_WEB_ORIGIN)
      .set('X-CSRF-Token', who.csrfToken);
  };

  async function awsAccount(who: TestSession) {
    const created = await write(who, 'post', '/v1/cloud-accounts')
      .send({ provider: 'aws', accountId: accountId(), regions: ['sa-east-1'] })
      .expect(201);
    return { response: created, account: cloudAccountSchema.parse(created.body) };
  }

  beforeAll(async () => {
    app = await createApp({
      capture,
      nodeEgressIps: EGRESS,
      awsNode: { roleArn: ROLE, externalId: EXTERNAL_ID },
    });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A (nó na AWS)');
    tenantB = await createTenant(app, 'Cliente Demo B (nó na AWS)');
    sessions.set('adminA', await sessionFor(tenantA, 'admin_cliente'));
    sessions.set('leituraA', await sessionFor(tenantA, 'leitura'));
    sessions.set('adminB', await sessionFor(tenantB, 'admin_cliente'));
  });

  afterAll(async () => {
    await app.close();
  });

  it('a conta AWS leva o papel do nó, o ExternalId e o IP de saída, sem a conta de serviço do Google', async () => {
    const { account } = await awsAccount(session('adminA'));
    expect(account).toMatchObject({
      readerRoleArn: `arn:aws:iam::${account.accountId}:role/verax/verax-control-reader`,
      nodeServiceAccountId: null,
      nodeRoleArn: ROLE,
      externalId: EXTERNAL_ID,
      egressIps: [EGRESS],
    });
    // A lista, a leitura da conta, a alteração e o "Verificar" devolvem os mesmos valores. Quem só lê, no mesmo
    // cliente, vê o mesmo: o ExternalId não é segredo (é o padrão da AWS para o acesso entre contas).
    const listed = paginatedSchema(cloudAccountSchema)
      .parse((await get(session('adminA'), '/v1/cloud-accounts?pageSize=100').expect(200)).body)
      .items.find((item) => item.id === account.id);
    const seen = [
      listed,
      (await get(session('adminA'), `/v1/cloud-accounts/${account.id}`).expect(200)).body,
      (await get(session('leituraA'), `/v1/cloud-accounts/${account.id}`).expect(200)).body,
      (
        await write(session('adminA'), 'patch', `/v1/cloud-accounts/${account.id}`)
          .send({ regions: ['sa-east-1', 'us-east-1'] })
          .expect(200)
      ).body,
      (await write(session('adminA'), 'post', `/v1/cloud-accounts/${account.id}/aws/verify`).expect(202))
        .body,
    ];
    for (const body of seen) {
      expect(cloudAccountSchema.parse(body)).toMatchObject({ nodeRoleArn: ROLE, externalId: EXTERNAL_ID });
    }
  });

  it('o "Conectar com AWS" da conta nova segue com a mesma conta: o painel monta o arquivo com os dois valores', async () => {
    const { account } = await awsAccount(session('adminA'));
    const connected = awsOnboardingSchema.parse(
      (
        await write(session('adminA'), 'post', `/v1/cloud-accounts/${account.id}/aws/connect`)
          .send({ capabilities: ['service-logs', 'findings', 'log-groups', 'runtime'] })
          .expect(202)
      ).body,
    );
    expect(connected).toMatchObject({ state: 'awaiting_authorization', credentialMode: 'role' });
    const read = cloudAccountSchema.parse(
      (await get(session('adminA'), `/v1/cloud-accounts/${account.id}`).expect(200)).body,
    );
    expect(read).toMatchObject({ nodeRoleArn: ROLE, externalId: EXTERNAL_ID, egressIps: [EGRESS] });
  });

  it('o ExternalId é o do nó, nunca o que sobrou na coluna do conector antigo', async () => {
    const { account } = await awsAccount(session('adminA'));
    const leftover = 'externo-de-antes-0123456789abcdefghijklmnopqrstu';
    await prisma.cloudAccount.update({ where: { id: account.id }, data: { externalId: leftover } });
    const read = await get(session('adminA'), `/v1/cloud-accounts/${account.id}`).expect(200);
    expect(read.text).not.toContain(leftover);
    expect(cloudAccountSchema.parse(read.body).externalId).toBe(EXTERNAL_ID);
  });

  it('a conta de outro cliente não aparece: nem na lista, nem pelo ID (404), e a resposta não leva o ExternalId', async () => {
    const { account } = await awsAccount(session('adminA'));
    const listed = await get(session('adminB'), '/v1/cloud-accounts?pageSize=100').expect(200);
    expect(listed.text).not.toContain(account.id);
    expect(listed.text).not.toContain(EXTERNAL_ID);
    const other = await get(session('adminB'), `/v1/cloud-accounts/${account.id}`).expect(404);
    expect(other.text).not.toContain(EXTERNAL_ID);
    expect(other.text).not.toContain(ROLE);
  });

  it('GCP e Cloudflare, no mesmo nó, ficam sem a identidade do nó na AWS', async () => {
    const gcp = cloudAccountSchema.parse(
      (
        await write(session('adminA'), 'post', '/v1/cloud-accounts')
          .send({ provider: 'gcp', accountId: `vx-${randomInt(1_000_000, 9_999_999)}-aws` })
          .expect(201)
      ).body,
    );
    expect(gcp).not.toHaveProperty('nodeRoleArn');
    expect(gcp).not.toHaveProperty('externalId');
  });

  it('nunca no log nem na trilha: a chave externalId é ocultada, e o papel do nó fica', async () => {
    const { account, response } = await awsAccount(session('adminA'));
    await write(session('adminA'), 'patch', `/v1/cloud-accounts/${account.id}`)
      .send({ regions: ['us-east-1'] })
      .expect(200);
    const created = await prisma.auditLog.findFirstOrThrow({
      where: { requestId: response.headers['x-request-id'] as string },
    });
    expect(created).toMatchObject({
      action: 'cloud_account.create',
      tenantId: tenantA,
      after: { nodeRoleArn: ROLE, externalId: '[REDACTED]' },
    });
    const trail = await prisma.auditLog.findMany({ where: { resourceId: account.id } });
    expect(trail.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(trail)).not.toContain(EXTERNAL_ID);
    expect(capture.text).not.toContain(EXTERNAL_ID);
  });
});
