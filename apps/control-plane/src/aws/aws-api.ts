import { readFile } from 'node:fs/promises';
import { CloudApiError, type CloudService } from '../provisioning/cloud-http.js';
import { type AwsCredentials, signRequest } from './sigv4.js';

/**
 * As chamadas à AWS que a frota faz do cp-worker (`CP_PLATFORM=aws`), assinadas aqui (`sigv4.ts`), com as duas
 * credenciais temporárias que o host grava num arquivo só de leitura para o contêiner (`FLEET_AWS_CREDENTIALS_FILE`,
 * no formato do arquivo de credenciais da AWS, com os perfis `plataforma` e `servidores`; `fleet-credentials.sh` do
 * `infra/aws/envs/control-plane` o renova a cada 20 minutos). O contêiner não alcança o metadata da EC2 (salto 1): a
 * credencial do papel da VM nunca chega a ele, só as dos papéis da frota, que só fazem o que a frota precisa.
 *
 * Nenhuma resposta de erro da AWS vai a log ou ao console: só o serviço, a operação, o status e o código curto.
 */
export type AwsAccount = 'plataforma' | 'servidores';

export const AWS_REGION = 'us-east-1';
const TIMEOUT_MS = 20_000;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const CODE_PATTERN = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;

/** As credenciais dos dois perfis, relidas quando o arquivo muda (o host o troca a cada renovação). */
export interface AwsCredentialSource {
  credentials(account: AwsAccount): Promise<AwsCredentials>;
}

/** O arquivo de credenciais da AWS (`[perfil]` e `chave = valor`), só os três campos usados. */
export function parseCredentialsFile(text: string): Map<string, AwsCredentials> {
  const profiles = new Map<string, Partial<AwsCredentials>>();
  let current: Partial<AwsCredentials> | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#') || line.startsWith(';')) continue;
    const section = /^\[([a-z][a-z0-9-]{0,30})\]$/.exec(line);
    if (section?.[1] !== undefined) {
      current = {};
      profiles.set(section[1], current);
      continue;
    }
    const pair = /^([a-z_]+)\s*=\s*(\S+)$/.exec(line);
    if (pair === null || current === undefined) continue;
    const [, key, value] = pair;
    if (key === 'aws_access_key_id') current.accessKeyId = value;
    else if (key === 'aws_secret_access_key') current.secretAccessKey = value;
    else if (key === 'aws_session_token') current.sessionToken = value;
  }
  const result = new Map<string, AwsCredentials>();
  for (const [name, value] of profiles) {
    if (value.accessKeyId !== undefined && value.secretAccessKey !== undefined) {
      result.set(name, {
        accessKeyId: value.accessKeyId,
        secretAccessKey: value.secretAccessKey,
        ...(value.sessionToken === undefined ? {} : { sessionToken: value.sessionToken }),
      });
    }
  }
  return result;
}

/** A credencial da frota não está no arquivo (o host ainda não a gravou, ou o perfil falta). */
export class AwsCredentialsUnavailableError extends Error {
  constructor(readonly account: AwsAccount) {
    super(`credencial da frota indisponível (${account})`);
    this.name = 'AwsCredentialsUnavailableError';
  }
}

export class FileAwsCredentialSource implements AwsCredentialSource {
  constructor(private readonly path: string) {}

  async credentials(account: AwsAccount): Promise<AwsCredentials> {
    let text: string;
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- o caminho é o da configuração (FLEET_AWS_CREDENTIALS_FILE), conferido no schema
      text = await readFile(this.path, 'utf8');
    } catch {
      throw new AwsCredentialsUnavailableError(account);
    }
    const found = parseCredentialsFile(text).get(account);
    if (found === undefined) throw new AwsCredentialsUnavailableError(account);
    return found;
  }
}

/** O que a frota pede à AWS. Em produção, `HttpAwsApi`; nos testes, um dublê. */
export interface AwsApi {
  /** Uma chamada JSON 1.1 (`X-Amz-Target`): SSM e a API de etiquetas. */
  json(account: AwsAccount, service: 'ssm' | 'tagging', target: string, body: unknown): Promise<unknown>;
  s3Put(
    bucket: string,
    key: string,
    body: Buffer,
    headers: {
      contentType: string;
      cacheControl: string;
      sha256Base64: string;
      metadata?: Record<string, string>;
    },
  ): Promise<void>;
  /** As chaves sob um prefixo (todas as páginas). */
  s3List(bucket: string, prefix: string): Promise<string[]>;
  s3Delete(bucket: string, key: string): Promise<void>;
  /** Os metadados `x-amz-meta-*` de um objeto (sem o prefixo), ou `undefined` se ele não existe. */
  s3Metadata(bucket: string, key: string): Promise<Record<string, string> | undefined>;
  cloudfrontInvalidate(distribution: string, paths: readonly string[], reference: string): Promise<void>;
  /** O código publicado (LIVE) de uma função da CloudFront. */
  cloudfrontFunctionCode(name: string): Promise<string>;
}

interface Call {
  account: AwsAccount;
  service: CloudService;
  signingService: string;
  operation: string;
  method: string;
  url: URL;
  headers?: Record<string, string>;
  body?: Buffer;
  /** Status aceitos além de 2xx (o 404 do HEAD, por exemplo). */
  accept?: readonly number[];
}

function codeOf(body: string): string | undefined {
  const type = /"__type"\s*:\s*"([^"]{1,200})"/.exec(body)?.[1];
  const fromJson = type?.slice(type.lastIndexOf('#') + 1);
  const fromXml = /<Code>([^<]+)<\/Code>/.exec(body)?.[1];
  const code = fromJson ?? fromXml;
  return code !== undefined && CODE_PATTERN.test(code) ? code : undefined;
}

export class HttpAwsApi implements AwsApi {
  constructor(
    private readonly source: AwsCredentialSource,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly now: () => Date = () => new Date(),
  ) {}

  private async call(call: Call): Promise<{ status: number; headers: Headers; body: Buffer }> {
    const credentials = await this.source.credentials(call.account);
    const body = call.body ?? Buffer.alloc(0);
    const headers = signRequest(
      { method: call.method, url: call.url, headers: call.headers ?? {}, body },
      credentials,
      AWS_REGION,
      call.signingService,
      this.now(),
    );
    let response: Response;
    try {
      response = await this.fetchFn(call.url, {
        method: call.method,
        headers,
        ...(body.length === 0 ? {} : { body: new Uint8Array(body) }),
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      throw new CloudApiError(call.service, call.operation, 0);
    }
    const raw = Buffer.from(await response.arrayBuffer());
    if (raw.length > MAX_RESPONSE_BYTES)
      throw new CloudApiError(call.service, call.operation, 502, 'too_large');
    if (!response.ok && !(call.accept ?? []).includes(response.status)) {
      throw new CloudApiError(call.service, call.operation, response.status, codeOf(raw.toString('utf8')));
    }
    return { status: response.status, headers: response.headers, body: raw };
  }

  async json(
    account: AwsAccount,
    service: 'ssm' | 'tagging',
    target: string,
    body: unknown,
  ): Promise<unknown> {
    const host = service === 'ssm' ? 'ssm' : 'tagging';
    const prefix = service === 'ssm' ? 'AmazonSSM' : 'ResourceGroupsTaggingAPI_20170126';
    const result = await this.call({
      account,
      service,
      signingService: host,
      operation: target,
      method: 'POST',
      url: new URL(`https://${host}.${AWS_REGION}.amazonaws.com/`),
      headers: {
        'content-type': 'application/x-amz-json-1.1',
        'x-amz-target': `${prefix}.${target}`,
      },
      body: Buffer.from(JSON.stringify(body), 'utf8'),
    });
    try {
      return JSON.parse(result.body.toString('utf8')) as unknown;
    } catch {
      throw new CloudApiError(service, target, 502, 'invalid_json');
    }
  }

  private objectUrl(bucket: string, key: string, query = ''): URL {
    return new URL(`https://${bucket}.s3.${AWS_REGION}.amazonaws.com/${key}${query}`);
  }

  async s3Put(
    bucket: string,
    key: string,
    body: Buffer,
    headers: {
      contentType: string;
      cacheControl: string;
      sha256Base64: string;
      metadata?: Record<string, string>;
    },
  ): Promise<void> {
    await this.call({
      account: 'plataforma',
      service: 's3',
      signingService: 's3',
      operation: 'PutObject',
      method: 'PUT',
      url: this.objectUrl(bucket, key),
      headers: {
        'content-type': headers.contentType,
        'cache-control': headers.cacheControl,
        'x-amz-checksum-sha256': headers.sha256Base64,
        'x-amz-server-side-encryption': 'AES256',
        ...Object.fromEntries(
          Object.entries(headers.metadata ?? {}).map(([name, value]) => [`x-amz-meta-${name}`, value]),
        ),
      },
      body,
    });
  }

  async s3List(bucket: string, prefix: string): Promise<string[]> {
    const keys: string[] = [];
    let continuation: string | undefined;
    for (let page = 0; page < 50; page += 1) {
      const query = new URLSearchParams({ 'list-type': '2', prefix, 'max-keys': '1000' });
      if (continuation !== undefined) query.set('continuation-token', continuation);
      const result = await this.call({
        account: 'plataforma',
        service: 's3',
        signingService: 's3',
        operation: 'ListObjectsV2',
        method: 'GET',
        url: new URL(`https://${bucket}.s3.${AWS_REGION}.amazonaws.com/?${query.toString()}`),
      });
      const xml = result.body.toString('utf8');
      for (const match of xml.matchAll(/<Key>([^<]+)<\/Key>/g)) {
        if (match[1] !== undefined) keys.push(decodeXml(match[1]));
      }
      const next = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml)?.[1];
      if (next === undefined) return keys;
      continuation = decodeXml(next);
    }
    throw new CloudApiError('s3', 'ListObjectsV2', 502, 'too_many_pages');
  }

  async s3Delete(bucket: string, key: string): Promise<void> {
    await this.call({
      account: 'plataforma',
      service: 's3',
      signingService: 's3',
      operation: 'DeleteObject',
      method: 'DELETE',
      url: this.objectUrl(bucket, key),
    });
  }

  async s3Metadata(bucket: string, key: string): Promise<Record<string, string> | undefined> {
    const result = await this.call({
      account: 'plataforma',
      service: 's3',
      signingService: 's3',
      operation: 'HeadObject',
      method: 'HEAD',
      url: this.objectUrl(bucket, key),
      accept: [404],
    });
    if (result.status === 404) return undefined;
    const metadata: Record<string, string> = {};
    result.headers.forEach((value, name) => {
      if (name.startsWith('x-amz-meta-')) metadata[name.slice('x-amz-meta-'.length)] = value;
    });
    return metadata;
  }

  async cloudfrontInvalidate(
    distribution: string,
    paths: readonly string[],
    reference: string,
  ): Promise<void> {
    const items = paths.map((path) => `<Path>${encodeXml(path)}</Path>`).join('');
    const body = `<?xml version="1.0" encoding="UTF-8"?><InvalidationBatch xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><Paths><Quantity>${paths.length}</Quantity><Items>${items}</Items></Paths><CallerReference>${encodeXml(reference)}</CallerReference></InvalidationBatch>`;
    await this.call({
      account: 'plataforma',
      service: 'cloudfront',
      signingService: 'cloudfront',
      operation: 'CreateInvalidation',
      method: 'POST',
      url: new URL(`https://cloudfront.amazonaws.com/2020-05-31/distribution/${distribution}/invalidation`),
      headers: { 'content-type': 'application/xml' },
      body: Buffer.from(body, 'utf8'),
    });
  }

  async cloudfrontFunctionCode(name: string): Promise<string> {
    const result = await this.call({
      account: 'plataforma',
      service: 'cloudfront',
      signingService: 'cloudfront',
      operation: 'GetFunction',
      method: 'GET',
      url: new URL(`https://cloudfront.amazonaws.com/2020-05-31/function/${name}?Stage=LIVE`),
    });
    return result.body.toString('utf8');
  }
}

function decodeXml(value: string): string {
  return value
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&apos;', "'")
    .replaceAll('&amp;', '&');
}

/** As entidades do XML para o corpo dos pedidos à API da CloudFront (texto de elemento, não HTML). */
const XML_ENTITIES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&apos;',
};

function encodeXml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => XML_ENTITIES[char] ?? char);
}
