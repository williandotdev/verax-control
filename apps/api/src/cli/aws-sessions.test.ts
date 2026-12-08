import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import type { STSClient } from '@aws-sdk/client-sts';
import { describe, expect, it } from 'vitest';
import { AssumeRoleCredentials } from '../aws/assume-role-credentials.js';
import { parsePrivateKeys, parsePublicKey } from '../credentials/credential-keys.js';
import { AwsAccessKey, credentialBinding, seal } from '../credentials/credential-vault.js';
import type { Prisma } from '../generated/prisma/client.js';
import {
  awsAssumedRoleSessions,
  awsSessions,
  sessionExpiration,
  type SessionSts,
  WAZUH_SESSION_CLOCK_SKEW_SECONDS,
  WAZUH_SESSION_NAME,
  WAZUH_SESSION_SECONDS,
} from './aws-sessions.js';

// Chaves geradas na hora, no formato da AWS: nenhuma credencial real no repositório. Contas de documentação.
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const keyId = (prefix: string) =>
  `${prefix}${Array.from(randomBytes(16), (byte) => BASE32.charAt(byte % 32)).join('')}`;
const secret = () => randomBytes(30).toString('base64');
/** O relógio dos testes e a validade de uma sessão que o STS acabou de emitir (1 hora). */
const NOW = new Date('2026-12-04T12:00:00.000Z');
const now = () => NOW;
const inSeconds = (seconds: number) => new Date(NOW.getTime() + seconds * 1000);

const pair = generateKeyPairSync('rsa', { modulusLength: 3072 });
const publicKey = parsePublicKey(
  Buffer.from(pair.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64'),
  1,
);
const keyring = parsePrivateKeys(
  `1:${Buffer.from(pair.privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64')}`,
  1,
);

interface Account {
  id: string;
  tenantId: string;
  accountId: string;
  credential: { kind: string; ciphertext: string } | null;
}

function account(accountId: string, key?: AwsAccessKey): Account {
  const row = { id: randomUUID(), tenantId: randomUUID(), accountId };
  return {
    ...row,
    credential:
      key === undefined
        ? null
        : {
            kind: 'aws_access_key',
            ciphertext: seal(publicKey, credentialBinding({ ...row, provider: 'aws' }, 'aws_access_key'), key)
              .ciphertext,
          },
  };
}

/** O banco falso: a lista do manager e a busca da credencial de cada conta. */
function fakeDb(accounts: Account[]): Prisma.TransactionClient {
  return {
    cloudAccount: {
      findMany: () => Promise.resolve(accounts.map(({ credential: _credential, ...row }) => row)),
      findUnique: ({ where }: { where: { id: string } }) =>
        Promise.resolve(accounts.find((candidate) => candidate.id === where.id) ?? null),
    },
  } as unknown as Prisma.TransactionClient;
}

describe('as sessões do Wazuh na VM própria (CLI aws-sessions)', () => {
  it('uma sessão de 1 hora por conta, com a validade dela; só a sessão sai, nunca a chave', async () => {
    const keyA = new AwsAccessKey(keyId('AKIA'), secret());
    const keyB = new AwsAccessKey(keyId('AKIA'), secret());
    const used: string[] = [];
    const sessions = new Map<string, { id: string; secret: string; token: string }>();
    const sts: SessionSts = (key) => {
      used.push(key.accessKeyId);
      const session = { id: keyId('ASIA'), secret: secret(), token: randomBytes(200).toString('base64') };
      sessions.set(key.accessKeyId, session);
      return Promise.resolve({
        send: (command: { input: { DurationSeconds?: number } }) => {
          expect(command.input.DurationSeconds).toBe(WAZUH_SESSION_SECONDS);
          return Promise.resolve({
            Credentials: {
              AccessKeyId: session.id,
              SecretAccessKey: session.secret,
              SessionToken: session.token,
              // O STS devolve a validade com a hora cheia, sem fração de segundo.
              Expiration: inSeconds(WAZUH_SESSION_SECONDS),
            },
          });
        },
      } as never);
    };
    const report = await awsSessions(
      fakeDb([account('111111111111', keyA), account('222222222222', keyB), account('333333333333')]),
      keyring,
      sts,
      undefined,
      now,
    );
    expect(report).toMatchObject({ accounts: 3, written: 2, skipped: { key_missing: 1 } });
    expect(used).toEqual([keyA.accessKeyId, keyB.accessKeyId]);
    const a = sessions.get(keyA.accessKeyId);
    // O bloco de cada conta: as cinco linhas que o aws-token.sh e o aws-session.py conferem, nesta ordem, e uma linha
    // em branco entre os blocos.
    expect(report.content.split('\n').slice(0, 7)).toEqual([
      '[verax-111111111111]',
      `aws_access_key_id = ${a?.id}`,
      `aws_secret_access_key = ${a?.secret}`,
      `aws_session_token = ${a?.token}`,
      'expiration = 2026-12-04T13:00:00Z',
      '',
      '[verax-222222222222]',
    ]);
    expect(report.content.endsWith('expiration = 2026-12-04T13:00:00Z\n')).toBe(true);
    expect(report.content).not.toContain('333333333333');
    for (const key of [keyA, keyB]) {
      expect(report.content).not.toContain(key.accessKeyId);
      expect(report.content).not.toContain(key.secret());
    }
  });

  it('a validade vai em UTC, sem a fração de segundo, e nunca arredondada para depois', () => {
    expect(sessionExpiration(new Date('2026-12-04T13:00:00.000Z'))).toBe('2026-12-04T13:00:00Z');
    expect(sessionExpiration(new Date('2026-12-04T13:00:00.999Z'))).toBe('2026-12-04T13:00:00Z');
    expect(sessionExpiration(new Date('2026-12-04T10:00:00.000-03:00'))).toBe('2026-12-04T13:00:00Z');
  });

  it('a sessão sem validade, vencida ou com mais de 1 hora fica de fora: o manager só recebe a de 1 hora', async () => {
    // Cada conta com uma resposta do STS: sem `Expiration`; vencida; no limite da folga de relógio (entra); além dele.
    const expirations: (Date | undefined)[] = [
      undefined,
      inSeconds(0),
      inSeconds(WAZUH_SESSION_SECONDS + WAZUH_SESSION_CLOCK_SKEW_SECONDS),
      inSeconds(WAZUH_SESSION_SECONDS + WAZUH_SESSION_CLOCK_SKEW_SECONDS + 1),
      new Date(Number.NaN),
    ];
    let call = 0;
    const sts: SessionSts = () => {
      const expiration = expirations[call];
      call += 1;
      return Promise.resolve({
        send: () =>
          Promise.resolve({
            Credentials: {
              AccessKeyId: keyId('ASIA'),
              SecretAccessKey: secret(),
              SessionToken: randomBytes(200).toString('base64'),
              ...(expiration !== undefined && { Expiration: expiration }),
            },
          }),
      } as never);
    };
    const accounts = ['111111111111', '222222222222', '333333333333', '444444444444', '555555555555'];
    const report = await awsSessions(
      fakeDb(accounts.map((id) => account(id, new AwsAccessKey(keyId('AKIA'), secret())))),
      keyring,
      sts,
      undefined,
      now,
    );
    expect(report).toMatchObject({
      accounts: 5,
      written: 1,
      skipped: { bad_response: 2, bad_expiration: 2 },
    });
    expect(report.content.split('\n')[0]).toBe('[verax-333333333333]');
    expect(report.content).toContain('expiration = 2026-12-04T13:15:00Z\n');
  });

  it('a chave recusada pela AWS ou uma resposta fora do formato deixam a conta de fora, só com o tipo do erro', async () => {
    const refused = Object.assign(new Error('InvalidClientTokenId: detalhe'), {
      name: 'InvalidClientTokenId',
    });
    let call = 0;
    const sts: SessionSts = () => {
      call += 1;
      return Promise.resolve({
        send: () =>
          call === 1
            ? Promise.reject(refused)
            : Promise.resolve({ Credentials: { AccessKeyId: 'AKIA-NAO-E-SESSAO', SecretAccessKey: 'x' } }),
      } as never);
    };
    const report = await awsSessions(
      fakeDb([
        account('111111111111', new AwsAccessKey(keyId('AKIA'), secret())),
        account('222222222222', new AwsAccessKey(keyId('AKIA'), secret())),
      ]),
      keyring,
      sts,
      undefined,
      now,
    );
    expect(report).toEqual({
      content: '',
      accounts: 2,
      written: 0,
      skipped: { InvalidClientTokenId: 1, bad_response: 1 },
    });
  });
});

describe('as sessões do Wazuh no nó na AWS (CLI aws-sessions --assume-role)', () => {
  const EXTERNAL_ID = 'verax-cliente-demo-a-0001';

  /** As contas que o manager lê, com as regiões monitoradas de cada uma (sem chave: o nó na AWS não usa o cofre). */
  function roleDb(accounts: { accountId: string; regions: string[] }[]): Prisma.TransactionClient {
    return {
      cloudAccount: {
        findMany: () =>
          Promise.resolve(accounts.map((row) => ({ id: randomUUID(), tenantId: randomUUID(), ...row }))),
      },
    } as unknown as Prisma.TransactionClient;
  }

  /** O STS falso de cada região: uma sessão no formato da AWS por entrada, ou a falha do cenário. */
  function roleSts(fail: Record<string, Error> = {}) {
    const calls: { region: string; input: Record<string, unknown> }[] = [];
    const issued = new Map<string, { id: string; secret: string; token: string }>();
    const sts = (region: string) =>
      ({
        send: (command: { input: Record<string, unknown> }) => {
          calls.push({ region, input: command.input });
          const roleArn = String(command.input.RoleArn);
          const failure = Object.entries(fail).find(([account]) => roleArn.includes(account))?.[1];
          if (failure !== undefined) return Promise.reject(failure);
          const session = { id: keyId('ASIA'), secret: secret(), token: randomBytes(300).toString('base64') };
          issued.set(roleArn, session);
          return Promise.resolve({
            Credentials: {
              AccessKeyId: session.id,
              SecretAccessKey: session.secret,
              SessionToken: session.token,
              Expiration: inSeconds(WAZUH_SESSION_SECONDS),
            },
          });
        },
      }) as unknown as Pick<STSClient, 'send'>;
    return { sts, calls, issued };
  }

  it('uma sessão do papel de leitura por conta, na sessão do Wazuh, com o ExternalId e na primeira região da conta', async () => {
    const { sts, calls, issued } = roleSts();
    const credentials = new AssumeRoleCredentials({
      externalId: EXTERNAL_ID,
      sessionName: WAZUH_SESSION_NAME,
      sts,
      now,
    });
    const report = await awsAssumedRoleSessions(
      roleDb([
        { accountId: '111111111111', regions: ['sa-east-1', 'us-east-1'] },
        { accountId: '222222222222', regions: [] },
      ]),
      credentials,
      undefined,
      now,
    );
    expect(report).toMatchObject({ accounts: 2, written: 2, skipped: {} });
    expect(calls).toHaveLength(2);
    expect(calls[0]).toEqual({
      region: 'sa-east-1',
      input: {
        RoleArn: 'arn:aws:iam::111111111111:role/verax/verax-control-reader',
        RoleSessionName: 'verax-control-wazuh',
        ExternalId: EXTERNAL_ID,
        DurationSeconds: WAZUH_SESSION_SECONDS,
      },
    });
    // Sem região monitorada, o STS que não pode ser desligado.
    expect(calls[1]).toMatchObject({
      region: 'us-east-1',
      input: { RoleArn: 'arn:aws:iam::222222222222:role/verax/verax-control-reader' },
    });
    const first = issued.get('arn:aws:iam::111111111111:role/verax/verax-control-reader');
    // A validade é a que o STS devolveu para a sessão de 1 hora do papel (o máximo de uma sessão encadeada).
    expect(report.content.split('\n').slice(0, 5)).toEqual([
      '[verax-111111111111]',
      `aws_access_key_id = ${first?.id}`,
      `aws_secret_access_key = ${first?.secret}`,
      `aws_session_token = ${first?.token}`,
      'expiration = 2026-12-04T13:00:00Z',
    ]);
    expect(report.content).toContain('[verax-222222222222]');
    // O ExternalId não é segredo, mas não tem por que ir para o manager.
    expect(report.content).not.toContain(EXTERNAL_ID);
  });

  it('a entrada recusada deixa a conta de fora só com o código da conexão; a forma estranha, com bad_response', async () => {
    const denied = Object.assign(new Error('AccessDenied: detalhe da AWS'), {
      name: 'AccessDenied',
      $metadata: { httpStatusCode: 403 },
    });
    const { sts } = roleSts({ '111111111111': denied });
    const credentials = new AssumeRoleCredentials({
      externalId: EXTERNAL_ID,
      sessionName: WAZUH_SESSION_NAME,
      sts,
      now,
    });
    const report = await awsAssumedRoleSessions(
      roleDb([
        { accountId: '111111111111', regions: ['sa-east-1'] },
        { accountId: '222222222222', regions: ['sa-east-1'] },
      ]),
      credentials,
      undefined,
      now,
    );
    expect(report).toMatchObject({ accounts: 2, written: 1, skipped: { trust_denied: 1 } });
    expect(report.content).not.toContain('111111111111');
    expect(report.content).not.toContain('detalhe');

    // Uma sessão que não é a temporária (ASIA) não vai para o arquivo.
    const strange = {
      session: () =>
        Promise.resolve({
          credentials: { identity: () => ({ accessKeyId: keyId('AKIA'), secretAccessKey: secret() }) },
          stsRegion: 'sa-east-1',
          regionFallback: false,
        }),
      credentialsFor: () => () => Promise.reject(new Error('não usado')),
      forget: () => undefined,
    } as unknown as AssumeRoleCredentials;
    expect(
      await awsAssumedRoleSessions(
        roleDb([{ accountId: '111111111111', regions: [] }]),
        strange,
        undefined,
        now,
      ),
    ).toEqual({ content: '', accounts: 1, written: 0, skipped: { bad_response: 1 } });

    // Uma sessão no formato, com a validade além de 1 hora (mais a folga de relógio), também não.
    const tooLong = {
      session: () =>
        Promise.resolve({
          credentials: {
            identity: () => ({
              accessKeyId: keyId('ASIA'),
              secretAccessKey: secret(),
              sessionToken: randomBytes(300).toString('base64'),
              expiration: inSeconds(12 * 3600),
            }),
          },
          stsRegion: 'sa-east-1',
          regionFallback: false,
        }),
      credentialsFor: () => () => Promise.reject(new Error('não usado')),
      forget: () => undefined,
    } as unknown as AssumeRoleCredentials;
    expect(
      await awsAssumedRoleSessions(
        roleDb([{ accountId: '111111111111', regions: [] }]),
        tooLong,
        undefined,
        now,
      ),
    ).toEqual({ content: '', accounts: 1, written: 0, skipped: { bad_expiration: 1 } });
  });
});
