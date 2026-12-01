import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import type { STSClient } from '@aws-sdk/client-sts';
import { pino } from 'pino';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { fakeClient } from '../inventory/fake-aws.js';
import {
  AssumeRoleCredentials,
  assumeRoleErrorOf,
  checkNodeRole,
  reportNodeRole,
} from '../../src/aws/assume-role-credentials.js';
import { AwsConnectionError, SESSION_REFRESH_MARGIN_MS } from '../../src/aws/web-identity.js';
import { buildPinoOptions } from '../../src/common/logger/logger.options.js';
import { REDACTED, scrubString } from '../../src/common/logger/sanitize.js';

// Valores fictícios: contas de documentação, o ExternalId e o papel do nó inventados.
const ACCOUNT = '111122223333';
const EXTERNAL_ID = 'verax-cliente-demo-a-0001';
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/verax/verax-control-reader`;
const NODE_ROLE_ARN = 'arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a';
const HOUR = 60 * 60 * 1000;

/** Uma sessão fictícia da AWS, com segredos novos a cada chamada. */
function session(expiration: Date) {
  return {
    AccessKeyId: 'ASIAEXEMPLO000000000',
    SecretAccessKey: randomBytes(30).toString('base64'),
    SessionToken: randomBytes(96).toString('base64'),
    Expiration: expiration,
  };
}

function awsError(name: string, status = 403): Error {
  const error = Object.assign(new Error(`${name}: detalhe da AWS que não pode ir para o log`), {
    $metadata: { httpStatusCode: status },
  });
  error.name = name;
  return error;
}

/** Os erros do SDK ao buscar a credencial (sem `$metadata`: não houve resposta da AWS). */
function providerError(name: string): Error {
  const error = new Error('Unable to connect to instance metadata service (detalhe)');
  error.name = name;
  return error;
}

/** Logger que guarda as linhas como o pino do worker as escreveria (com a limpeza). */
function capturedLogger() {
  const lines: string[] = [];
  const logger = pino(buildPinoOptions({ LOG_LEVEL: 'debug' }), {
    write: (line: string) => {
      lines.push(line);
    },
  });
  return { logger, text: () => lines.join('') };
}

describe('sessão no papel de leitura pelo papel da instância (NODE_PLATFORM=aws)', () => {
  function setup({
    answer,
    now = () => new Date('2026-11-04T12:00:00.000Z'),
    sessionName,
  }: { answer?: (region: string) => unknown; now?: () => Date; sessionName?: string } = {}) {
    const factories: string[] = [];
    const stsCalls: { region: string; input: Record<string, unknown> }[] = [];
    const sts = (region: string) => {
      factories.push(region);
      return fakeClient<STSClient>({
        AssumeRoleCommand: (input) => {
          stsCalls.push({ region, input });
          return answer?.(region) ?? { Credentials: session(new Date(now().getTime() + HOUR)) };
        },
      }).client;
    };
    const { logger, text } = capturedLogger();
    const credentials = new AssumeRoleCredentials({
      externalId: EXTERNAL_ID,
      sts,
      now,
      logger,
      ...(sessionName !== undefined && { sessionName }),
    });
    return { credentials, stsCalls, factories, text };
  }

  it('entra no papel derivado da conta, com o ExternalId do nó, por 1 hora, no STS da região da conta', async () => {
    const { credentials, stsCalls } = setup();
    const result = await credentials.session(ACCOUNT, 'sa-east-1');
    expect(stsCalls).toEqual([
      {
        region: 'sa-east-1',
        input: {
          RoleArn: ROLE_ARN,
          RoleSessionName: 'verax-control-worker',
          ExternalId: EXTERNAL_ID,
          DurationSeconds: 3600,
        },
      },
    ]);
    expect(result.regionFallback).toBe(false);
    expect(result.stsRegion).toBe('sa-east-1');
    // Quem a AWS vê é o papel de leitura, como na GCP: não é o usuário IAM da VM própria.
    expect(result.principal).toBeUndefined();
    expect(result.credentials.identity().accessKeyId).toBe('ASIAEXEMPLO000000000');
    // O provedor para os clientes do SDK devolve a mesma sessão, sem entrar de novo.
    expect(await credentials.credentialsFor(ACCOUNT, 'sa-east-1')()).toEqual(result.credentials.identity());
    expect(stsCalls).toHaveLength(1);
  });

  it('a sessão do Wazuh tem o nome dela; região fora do formato vai para us-east-1', async () => {
    const { credentials, stsCalls } = setup({ sessionName: 'verax-control-wazuh' });
    await credentials.session(ACCOUNT, 'nao-e-regiao');
    expect(stsCalls[0]).toMatchObject({
      region: 'us-east-1',
      input: { RoleSessionName: 'verax-control-wazuh', ExternalId: EXTERNAL_ID },
    });
  });

  it('guarda a sessão até faltarem 5 min; pedidos ao mesmo tempo dividem uma entrada; um STS por região', async () => {
    let clock = new Date('2026-11-04T12:00:00.000Z');
    const { credentials, stsCalls, factories } = setup({ now: () => clock });
    await Promise.all([
      credentials.session(ACCOUNT, 'sa-east-1'),
      credentials.session(ACCOUNT, 'sa-east-1'),
      credentials.session(ACCOUNT, 'us-east-1'),
    ]);
    expect(stsCalls).toHaveLength(1);
    clock = new Date(clock.getTime() + HOUR - SESSION_REFRESH_MARGIN_MS - 1000);
    await credentials.session(ACCOUNT, 'sa-east-1');
    expect(stsCalls).toHaveLength(1);
    clock = new Date(clock.getTime() + 2000);
    await credentials.session(ACCOUNT, 'sa-east-1');
    expect(stsCalls).toHaveLength(2);
    // Outra conta, outra sessão, pelo mesmo cliente do STS da região (a credencial da instância fica guardada nele).
    await credentials.session('444455556666', 'sa-east-1');
    expect(stsCalls).toHaveLength(3);
    expect(factories).toEqual(['sa-east-1']);
  });

  it('as credenciais não viram JSON nem texto de log; o segredo e o token são ocultados enquanto valem', async () => {
    let clock = new Date('2026-11-04T12:00:00.000Z');
    const { credentials } = setup({ now: () => clock });
    const first = (await credentials.session(ACCOUNT, 'sa-east-1')).credentials;
    const { secretAccessKey, sessionToken } = first.identity();
    expect(JSON.stringify({ first })).not.toContain(secretAccessKey);
    expect(inspect({ first }, { depth: 5 })).not.toContain(secretAccessKey);
    expect(scrubString(`falhou: ${secretAccessKey} e ${sessionToken}`)).toBe(
      `falhou: ${REDACTED} e ${REDACTED}`,
    );
    // Trocada a sessão, a anterior deixa de ser segredo vivo (o conjunto não cresce a cada hora).
    clock = new Date(clock.getTime() + HOUR);
    const second = (await credentials.session(ACCOUNT, 'sa-east-1')).credentials.identity();
    expect(scrubString(secretAccessKey)).toBe(secretAccessKey);
    expect(scrubString(second.secretAccessKey)).toBe(REDACTED);
    credentials.forget(ACCOUNT);
    expect(scrubString(second.secretAccessKey)).toBe(second.secretAccessKey);
  });

  it('cada falha vira o código da conta, sem a mensagem da AWS', async () => {
    const cases: [unknown, string, boolean][] = [
      [awsError('AccessDenied'), 'trust_denied', true],
      [awsError('ExpiredTokenException', 400), 'token_invalid', true],
      [awsError('InvalidClientTokenId'), 'token_invalid', true],
      [awsError('SignatureDoesNotMatch'), 'token_invalid', true],
      [providerError('CredentialsProviderError'), 'metadata_unavailable', true],
      [providerError('ProviderError'), 'metadata_unavailable', true],
      [awsError('Throttling', 400), 'aws_unavailable', true],
      [awsError('InternalFailure', 500), 'aws_unavailable', true],
      [Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }), 'aws_unavailable', true],
      [awsError('ValidationError', 400), 'check_unavailable', true],
      [awsError('MalformedPolicyDocumentException', 400), 'check_unavailable', true],
    ];
    for (const [error, code, retryable] of cases) {
      const { credentials } = setup({
        answer: () => {
          throw error;
        },
      });
      const failure = await credentials.session(ACCOUNT, 'sa-east-1').catch((caught: unknown) => caught);
      expect(failure, code).toBeInstanceOf(AwsConnectionError);
      expect(failure, code).toMatchObject({ code, retryable });
      expect((failure as Error).message).not.toContain('detalhe');
    }
    const { credentials } = setup({
      answer: () => ({ Credentials: { AccessKeyId: 'ASIAEXEMPLO000000000' } }),
    });
    await expect(credentials.session(ACCOUNT, 'sa-east-1')).rejects.toMatchObject({
      code: 'aws_unavailable',
      retryable: true,
    });
  });

  it('STS da região desligado (RegionDisabled): repete em us-east-1, marca a sessão e avisa só com a região', async () => {
    const { credentials, stsCalls, text } = setup({
      answer: (region) => {
        if (region === 'sa-east-1') throw awsError('RegionDisabledException');
        return undefined;
      },
    });
    const result = await credentials.session(ACCOUNT, 'sa-east-1');
    expect(stsCalls.map((call) => call.region)).toEqual(['sa-east-1', 'us-east-1']);
    expect(stsCalls[1]?.input).toEqual(stsCalls[0]?.input);
    expect(result).toMatchObject({ stsRegion: 'us-east-1', regionFallback: true });
    expect(text()).toContain('STS da região desligado');
    expect(text()).toContain('"stsRegion":"sa-east-1"');
    for (const value of [ACCOUNT, EXTERNAL_ID, result.credentials.identity().secretAccessKey]) {
      expect(text()).not.toContain(value);
    }
  });

  it('na conta de us-east-1, RegionDisabled não tem segunda tentativa: region_disabled', async () => {
    const { credentials, stsCalls } = setup({
      answer: () => {
        throw awsError('RegionDisabledException');
      },
    });
    await expect(credentials.session(ACCOUNT, 'us-east-1')).rejects.toMatchObject({
      code: 'region_disabled',
      retryable: false,
    });
    expect(stsCalls).toHaveLength(1);
  });

  it('a parada do worker passa adiante como cancelamento, não como erro da conexão', async () => {
    const controller = new AbortController();
    const hanging = {
      send: (_command: unknown, options?: { abortSignal?: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          options?.abortSignal?.addEventListener('abort', () => reject(options.abortSignal?.reason as Error));
        }),
    } as unknown as Pick<STSClient, 'send'>;
    const credentials = new AssumeRoleCredentials({ externalId: EXTERNAL_ID, sts: () => hanging });
    const pending = credentials.session(ACCOUNT, 'sa-east-1', controller.signal);
    controller.abort(new DOMException('o worker está parando', 'AbortError'));
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('ExternalId, nome da sessão e conta fora do formato são recusados sem o valor e sem chamar o STS', async () => {
    expect(() => new AssumeRoleCredentials({ externalId: 'curto' })).toThrow(
      'ExternalId do nó fora do formato',
    );
    expect(() => new AssumeRoleCredentials({ externalId: EXTERNAL_ID, sessionName: 'com espaço' })).toThrow(
      'nome da sessão fora do formato',
    );
    const { credentials, stsCalls } = setup();
    await expect(credentials.session('1234', 'sa-east-1')).rejects.toThrow('conta AWS fora do formato');
    expect(stsCalls).toEqual([]);
  });

  it('o mapa dos erros não lê a mensagem: só o nome', () => {
    const error = providerError('Error');
    error.message = 'AccessDenied: o texto não decide nada';
    expect(assumeRoleErrorOf(error)).toMatchObject({ code: 'aws_unavailable' });
  });
});

describe('o papel da instância na partida do worker', () => {
  function stsAnswering(answer: () => unknown) {
    let destroyed = false;
    const fake = fakeClient<STSClient>({ GetCallerIdentityCommand: answer });
    return {
      client: { ...fake.client, destroy: () => (destroyed = true) },
      destroyed: () => destroyed,
    };
  }

  it('a credencial da EC2 é a do AWS_NODE_ROLE_ARN: confere a conta e o nome (o ARN da sessão não tem o caminho)', async () => {
    const sts = stsAnswering(() => ({
      Account: '111111111111',
      Arn: 'arn:aws:sts::111111111111:assumed-role/verax-node-cliente-demo-a/i-0123456789abcdef0',
    }));
    expect(await checkNodeRole(NODE_ROLE_ARN, sts.client)).toEqual({ status: 'ok' });
    expect(sts.destroyed()).toBe(true);
  });

  it('outro papel, outra conta ou o metadata fora: o log diz, sem credencial', async () => {
    const { logger, text } = capturedLogger();
    const other = 'arn:aws:sts::111111111111:assumed-role/verax-node-cliente-demo-b/i-0123456789abcdef0';
    const mismatch = await checkNodeRole(
      NODE_ROLE_ARN,
      stsAnswering(() => ({ Account: '111111111111', Arn: other })).client,
    );
    expect(mismatch).toEqual({ status: 'mismatch', expected: NODE_ROLE_ARN, actual: other });
    reportNodeRole(mismatch, logger);
    expect(text()).toContain('"level":50');
    expect(text()).toContain('não é a do papel do AWS_NODE_ROLE_ARN');
    const otherAccount = await checkNodeRole(
      NODE_ROLE_ARN,
      stsAnswering(() => ({
        Arn: 'arn:aws:sts::222222222222:assumed-role/verax-node-cliente-demo-a/i-0123456789abcdef0',
      })).client,
    );
    expect(otherAccount.status).toBe('mismatch');
    const unavailable = await checkNodeRole(
      NODE_ROLE_ARN,
      stsAnswering(() => {
        throw providerError('CredentialsProviderError');
      }).client,
    );
    expect(unavailable).toEqual({ status: 'unavailable', code: 'metadata_unavailable' });
    reportNodeRole(unavailable, logger);
    reportNodeRole({ status: 'ok' }, logger);
    expect(text()).toContain('papel da instância conferido');
    expect(text()).not.toContain('detalhe');
  });
});

/**
 * O SDK de verdade, sem nenhum dublê no provedor: a cadeia padrão de credenciais acha o papel da instância num metadata
 * IMDSv2 falso (o token primeiro; sem ele, 401, como na EC2 com HttpTokens=required) e assina o AssumeRole com ele num STS
 * falso, que responde pela região da assinatura. Nenhuma credencial da máquina de quem roda o teste entra: as variáveis
 * `AWS_*` saem do ambiente e os arquivos de configuração apontam para uma pasta vazia.
 */
describe('AssumeRole pelo SDK, com o papel da instância de um metadata IMDSv2 falso', () => {
  const imdsToken = randomBytes(24).toString('base64url');
  const issuedImdsTokens = new Set([imdsToken]);
  const instanceSecret = randomBytes(30).toString('base64');
  const instanceToken = randomBytes(120).toString('base64');
  const readerSecret = randomBytes(30).toString('base64');
  const expiration = '2026-11-04T13:00:00Z';
  const imdsSeen: { method: string; path: string; token: string | undefined }[] = [];
  const stsSeen: { region: string; authorization: string; securityToken: string; body: URLSearchParams }[] =
    [];
  const servers: Server[] = [];
  let imdsUrl = '';
  let stsUrl = '';
  let emptyDir = '';
  const savedEnv: Record<string, string | undefined> = {};

  const assumeRoleSuccess = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::${ACCOUNT}:assumed-role/verax-control-reader/verax-control-worker</Arn>
      <AssumedRoleId>AROAEXEMPLO0000000000:verax-control-worker</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAEXEMPLO000000000</AccessKeyId>
      <SecretAccessKey>${readerSecret}</SecretAccessKey>
      <SessionToken>token-de-sessao-do-sts-falso-0000000000</SessionToken>
      <Expiration>${expiration}</Expiration>
    </Credentials>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>00000000-0000-4000-8000-000000000001</RequestId></ResponseMetadata>
</AssumeRoleResponse>`;
  const regionDisabled = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>RegionDisabledException</Code><Message>STS is not activated in this region for account:${ACCOUNT}.</Message></Error>
  <RequestId>00000000-0000-4000-8000-000000000002</RequestId>
</ErrorResponse>`;

  async function readBody(request: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    return Buffer.concat(chunks).toString('utf8');
  }

  async function listen(server: Server): Promise<string> {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  beforeAll(async () => {
    imdsUrl = await listen(
      createServer((request, response) => {
        const token = request.headers['x-aws-ec2-metadata-token'];
        const path = request.url ?? '';
        imdsSeen.push({
          method: request.method ?? '',
          path,
          token: typeof token === 'string' ? token : undefined,
        });
        if (request.method === 'PUT' && path === '/latest/api/token') {
          response.writeHead(200, { 'content-type': 'text/plain' });
          response.end(imdsToken);
          return;
        }
        // Sem o token do PUT, 401 (a EC2 com HttpTokens=required).
        if (typeof token !== 'string' || !issuedImdsTokens.has(token)) {
          response.writeHead(401);
          response.end();
          return;
        }
        if (path === '/latest/meta-data/iam/security-credentials/') {
          response.writeHead(200, { 'content-type': 'text/plain' });
          response.end('verax-node-cliente-demo-a');
          return;
        }
        if (path === '/latest/meta-data/iam/security-credentials/verax-node-cliente-demo-a') {
          response.writeHead(200, { 'content-type': 'application/json' });
          response.end(
            JSON.stringify({
              Code: 'Success',
              LastUpdated: '2026-11-04T11:00:00Z',
              Type: 'AWS-HMAC',
              AccessKeyId: 'ASIAINSTANCIA0000000',
              SecretAccessKey: instanceSecret,
              Token: instanceToken,
              Expiration: '2026-11-04T17:00:00Z',
            }),
          );
          return;
        }
        response.writeHead(404);
        response.end();
      }),
    );
    stsUrl = await listen(
      createServer((request, response) => {
        void readBody(request).then((body) => {
          const authorization = request.headers.authorization ?? '';
          // A região do escopo da assinatura: `Credential=<chave>/<data>/<região>/sts/aws4_request`. Por partes, sem
          // expressão regular sobre o cabeçalho recebido.
          const scope = (authorization.split('Credential=')[1] ?? '').split(',')[0]?.split('/') ?? [];
          const region = scope.length === 5 && scope[3] === 'sts' ? (scope[2] ?? '') : '';
          const securityToken = request.headers['x-amz-security-token'];
          stsSeen.push({
            region,
            authorization,
            securityToken: typeof securityToken === 'string' ? securityToken : '',
            body: new URLSearchParams(body),
          });
          const disabled = region === 'sa-east-1';
          response.writeHead(disabled ? 403 : 200, { 'content-type': 'text/xml' });
          response.end(disabled ? regionDisabled : assumeRoleSuccess);
        });
      }),
    );
    emptyDir = mkdtempSync(join(tmpdir(), 'verax-aws-vazio-'));
  });

  afterEach(() => {
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) Reflect.deleteProperty(process.env, key);
      else process.env[key] = value;
    }
  });

  afterAll(async () => {
    for (const server of servers) await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(emptyDir, { recursive: true, force: true });
  });

  /** O ambiente de um worker do nó na AWS: nenhuma variável AWS_* além do metadata e do STS falsos do teste. */
  function isolateEnvironment(): void {
    for (const key of Object.keys(process.env)) {
      if (key.startsWith('AWS_')) {
        savedEnv[key] = process.env[key];
        Reflect.deleteProperty(process.env, key);
      }
    }
    const overrides: Record<string, string> = {
      AWS_CONFIG_FILE: join(emptyDir, 'config'),
      AWS_SHARED_CREDENTIALS_FILE: join(emptyDir, 'credentials'),
      AWS_EC2_METADATA_SERVICE_ENDPOINT: imdsUrl,
      AWS_ENDPOINT_URL_STS: stsUrl,
    };
    for (const [key, value] of Object.entries(overrides)) {
      if (!(key in savedEnv)) savedEnv[key] = process.env[key];
      process.env[key] = value;
    }
  }

  it('a credencial vem do IMDSv2 (com token) e assina o AssumeRole com o ExternalId; RegionDisabled cai para us-east-1', async () => {
    isolateEnvironment();
    // O provedor de produção, sem STS trocado: a cadeia padrão do SDK.
    const credentials = new AssumeRoleCredentials({
      externalId: EXTERNAL_ID,
      now: () => new Date('2026-11-04T12:00:00.000Z'),
    });
    const result = await credentials.session(ACCOUNT, 'sa-east-1');
    expect(result).toMatchObject({ stsRegion: 'us-east-1', regionFallback: true });
    expect(result.credentials.identity()).toEqual({
      accessKeyId: 'ASIAEXEMPLO000000000',
      secretAccessKey: readerSecret,
      sessionToken: 'token-de-sessao-do-sts-falso-0000000000',
      expiration: new Date(expiration),
    });
    // O IMDSv2: o token primeiro (um por cliente do STS de cada região), e toda leitura com ele.
    expect(imdsSeen[0]).toMatchObject({ method: 'PUT', path: '/latest/api/token' });
    const reads = imdsSeen.filter((request) => request.method !== 'PUT');
    expect(reads.length).toBeGreaterThan(0);
    expect(reads.every((request) => request.method === 'GET' && request.token === imdsToken)).toBe(true);
    expect(
      imdsSeen
        .filter((request) => request.method === 'PUT')
        .every((request) => request.path === '/latest/api/token'),
    ).toBe(true);
    expect(stsSeen.map((request) => request.region)).toEqual(['sa-east-1', 'us-east-1']);
    for (const request of stsSeen) {
      // Assinado com a credencial da instância, nunca com outra.
      expect(request.authorization).toContain('Credential=ASIAINSTANCIA0000000/');
      expect(request.securityToken).toBe(instanceToken);
      expect(Object.fromEntries(request.body)).toMatchObject({
        Action: 'AssumeRole',
        RoleArn: ROLE_ARN,
        RoleSessionName: 'verax-control-worker',
        ExternalId: EXTERNAL_ID,
        DurationSeconds: '3600',
      });
    }
  });
});
