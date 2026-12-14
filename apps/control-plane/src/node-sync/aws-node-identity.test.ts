import { NODE_SYNC_AWS_STS_BODY, type NodeSyncAwsIdentity, nodeSyncAwsAuthorization } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { FakeClock } from '../../test/support/fake-clock.js';
import {
  AwsNodeIdentityUnavailableError,
  AwsNodeIdentityVerifier,
  awsNodeIdentityOf,
  plausibleAwsNodeIdentity,
} from './aws-node-identity.js';

// Contas e ids de exemplo (não são de ninguém).
const NODES_ACCOUNT = '111122223333';
const OTHER_ACCOUNT = '444455556666';
const AUDIENCE = 'https://conta.exemplo.com.br/v1/node-sync';
const NOW = new Date('2026-12-14T12:00:00.000Z');
const IDENTITY: NodeSyncAwsIdentity = {
  accessKeyId: 'ASIAEXEMPLO0000000000',
  amzDate: '20261214T120000Z',
  signature: 'b'.repeat(64),
  sessionToken: 'IQoJb3JpZ2luX2VjEXEMPLO+token/ABC==',
};

function callerXml({
  arn = `arn:aws:sts::${NODES_ACCOUNT}:assumed-role/verax-node-cliente-demo/i-0123456789abcdef0`,
  userId = 'AROAEXEMPLO000000000:i-0123456789abcdef0',
  account = NODES_ACCOUNT,
} = {}): string {
  return [
    '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">',
    '<GetCallerIdentityResult>',
    `<Arn>${arn}</Arn>`,
    `<UserId>${userId}</UserId>`,
    `<Account>${account}</Account>`,
    '</GetCallerIdentityResult>',
    '<ResponseMetadata><RequestId>00000000-0000-0000-0000-000000000000</RequestId></ResponseMetadata>',
    '</GetCallerIdentityResponse>',
  ].join('');
}

function errorXml(code: string, status: number): Response {
  return new Response(
    `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>m</Message></Error></ErrorResponse>`,
    { status },
  );
}

interface Sent {
  url: string;
  init: RequestInit;
}

function urlOf(url: string | URL | Request): string {
  return typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
}

function stsReturning(answer: () => Response | Promise<Response>): { fetch: typeof fetch; sent: Sent[] } {
  const sent: Sent[] = [];
  const fetchFn = ((url: string | URL | Request, init?: RequestInit) => {
    sent.push({ url: urlOf(url), init: init ?? {} });
    return Promise.resolve(answer());
  }) as typeof fetch;
  return { fetch: fetchFn, sent };
}

/** `null`: sem a conta dos nós configurada. */
function verifier(fetchFn: typeof fetch, accountId: string | null = NODES_ACCOUNT): AwsNodeIdentityVerifier {
  return new AwsNodeIdentityVerifier(new FakeClock(NOW), AUDIENCE, accountId ?? undefined, fetchFn);
}

describe('identidade do nó na AWS no cp-worker', () => {
  it('monta a chamada com os valores fixos e o audience da rota, e aceita a sessão de instância de um nó', async () => {
    const sts = stsReturning(() => new Response(callerXml(), { status: 200 }));
    const result = await verifier(sts.fetch).verify(IDENTITY);
    expect(result).toEqual({
      ok: true,
      identity: {
        accountId: NODES_ACCOUNT,
        slug: 'cliente-demo',
        instanceId: 'i-0123456789abcdef0',
        roleId: 'AROAEXEMPLO000000000',
      },
    });
    expect(sts.sent).toHaveLength(1);
    const [call] = sts.sent;
    expect(call?.url).toBe('https://sts.us-east-1.amazonaws.com/');
    expect(call?.init.method).toBe('POST');
    expect(call?.init.body).toBe(NODE_SYNC_AWS_STS_BODY);
    expect(call?.init.redirect).toBe('error');
    expect(call?.init.headers).toEqual({
      'content-type': 'application/x-www-form-urlencoded; charset=utf-8',
      'x-amz-date': IDENTITY.amzDate,
      'x-amz-security-token': IDENTITY.sessionToken,
      'x-verax-node-sync-audience': AUDIENCE,
      authorization: nodeSyncAwsAuthorization(IDENTITY),
    });
  });

  it('sem a conta dos nós configurada, nenhum nó passa e nada vai ao STS (503)', async () => {
    const sts = stsReturning(() => new Response(callerXml(), { status: 200 }));
    await expect(verifier(sts.fetch, null).verify(IDENTITY)).rejects.toMatchObject({
      reason: 'disabled',
    });
    expect(sts.sent).toHaveLength(0);
  });

  it('assinatura velha ou fora do formato não vai ao STS', async () => {
    const sts = stsReturning(() => new Response(callerXml(), { status: 200 }));
    expect(await verifier(sts.fetch).verify({ ...IDENTITY, amzDate: '20261214T115400Z' })).toEqual({
      ok: false,
      reason: 'date',
    });
    expect(await verifier(sts.fetch).verify({ ...IDENTITY, accessKeyId: 'AKIAEXEMPLO0000000000' })).toEqual({
      ok: false,
      reason: 'malformed',
    });
    expect(sts.sent).toHaveLength(0);
  });

  it('a recusa do STS é 401 com o código dele', async () => {
    const sts = stsReturning(() => errorXml('SignatureDoesNotMatch', 403));
    expect(await verifier(sts.fetch).verify(IDENTITY)).toEqual({
      ok: false,
      reason: 'refused',
      code: 'SignatureDoesNotMatch',
    });
  });

  it.each([
    ['limite de chamadas', () => errorXml('Throttling', 400)],
    ['erro do STS', () => new Response('', { status: 503 })],
    ['rede', () => Promise.reject(new Error('rede'))],
  ])('%s é indisponível (503), não recusa', async (_label, answer) => {
    const sts = stsReturning(answer);
    const error = await verifier(sts.fetch)
      .verify(IDENTITY)
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AwsNodeIdentityUnavailableError);
    expect(error).toMatchObject({ reason: 'sts_unavailable' });
  });

  it.each([
    [
      'outra conta',
      callerXml({
        account: OTHER_ACCOUNT,
        arn: `arn:aws:sts::${OTHER_ACCOUNT}:assumed-role/verax-node-cliente-demo/i-0123456789abcdef0`,
      }),
      'account',
    ],
    [
      'outro papel da conta',
      callerXml({
        arn: `arn:aws:sts::${NODES_ACCOUNT}:assumed-role/verax-fleet-operator/i-0123456789abcdef0`,
      }),
      'role',
    ],
    [
      'sessão que não é de instância',
      callerXml({
        arn: `arn:aws:sts::${NODES_ACCOUNT}:assumed-role/verax-node-cliente-demo/alguem`,
        userId: 'AROAEXEMPLO000000000:alguem',
      }),
      'role',
    ],
    ['usuário IAM', callerXml({ arn: `arn:aws:iam::${NODES_ACCOUNT}:user/verax-node-cliente-demo` }), 'role'],
    [
      'instância diferente no UserId',
      callerXml({ userId: 'AROAEXEMPLO000000000:i-0fedcba9876543210' }),
      'role',
    ],
    [
      'slug fora da regra',
      callerXml({ arn: `arn:aws:sts::${NODES_ACCOUNT}:assumed-role/verax-node-ab--cd/i-0123456789abcdef0` }),
      'role',
    ],
    ['etiqueta repetida', callerXml() + callerXml(), 'response'],
    ['corpo vazio', '', 'response'],
  ])('recusa %s', (_label, xml, reason) => {
    expect(awsNodeIdentityOf(xml, NODES_ACCOUNT)).toEqual({ ok: false, reason });
  });

  it('o cp-public só olha o formato e a data', () => {
    expect(plausibleAwsNodeIdentity(IDENTITY, NOW)).toBe(true);
    expect(plausibleAwsNodeIdentity(IDENTITY, new Date(NOW.getTime() + 5 * 60_000))).toBe(true);
    expect(plausibleAwsNodeIdentity(IDENTITY, new Date(NOW.getTime() + 5 * 60_000 + 1000))).toBe(false);
    expect(plausibleAwsNodeIdentity({ ...IDENTITY, signature: 'x' }, NOW)).toBe(false);
  });
});
