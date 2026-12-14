import {
  isNodeSyncAwsIdentity,
  NODE_SYNC_AWS_MAX_SKEW_MS,
  NODE_SYNC_AWS_STS_BODY,
  NODE_SYNC_AWS_STS_HOST,
  type NodeSyncAwsIdentity,
  nodeSyncAwsAuthorization,
  nodeSyncAwsDate,
  nodeSyncAwsSignedHeaders,
  tenantSlugSchema,
} from '@verax/shared';
import type { Clock } from '../common/clock.js';

/**
 * A identidade do nó na AWS na sincronização (`@verax/shared`, `node-sync-aws.ts`), conferida no cp-worker pela própria
 * AWS: a chamada `sts:GetCallerIdentity` é montada aqui, com o endereço, o corpo e os cabeçalhos fixos do contrato e o
 * audience desta rota (`NODE_SYNC_AUDIENCE`); do nó vêm só a assinatura, o `AccessKeyId`, a data e o token da sessão. O
 * STS recusa a assinatura se qualquer um dos valores assinados for outro, e responde quem assinou. Nenhum endereço,
 * cabeçalho ou corpo do nó chega ao STS sem passar pelo formato, e nada da resposta do STS vai a log além do código.
 *
 * Quem passa: uma sessão de instância da EC2 (`assumed-role/verax-node-<slug>/<id da instância>`, o `UserId` com o
 * mesmo id) do papel de um nó (`infra/aws/modules/node`, `verax-node-<slug>`) na conta dos nós
 * (`NODE_SYNC_AWS_ACCOUNT_ID`, a conta Servidores). O papel só confia no serviço da EC2, e só a Verax cria papel e
 * instância naquela conta: o slug do papel é o cliente. Sem a conta configurada, nenhum nó na AWS passa (503).
 */

/** O que a sincronização usa da identidade conferida. */
export interface AwsNodeIdentity {
  accountId: string;
  /** O slug do cliente, do nome do papel (`verax-node-<slug>`). */
  slug: string;
  /** O id da instância (o nome da sessão do papel da instância). */
  instanceId: string;
  /** O id interno do papel (`AROA…`), só para o log. */
  roleId: string;
}

/**
 * Por que a identidade não passou:
 * - `malformed`: a assinatura fora do formato;
 * - `date`: o `x-amz-date` a mais de 5 min do relógio;
 * - `refused`: o STS recusou a assinatura (com o código dele, `code`);
 * - `response`: o STS respondeu 200 com um corpo fora do formato;
 * - `account`: outra conta;
 * - `role`: não é a sessão de instância de um papel de nó.
 */
export type AwsNodeIdentityFailure = 'malformed' | 'date' | 'refused' | 'response' | 'account' | 'role';

export type AwsNodeIdentityVerification =
  { ok: true; identity: AwsNodeIdentity } | { ok: false; reason: AwsNodeIdentityFailure; code?: string };

/** O STS não respondeu (rede, tempo, 5xx, limite de chamadas) ou a conta não está configurada: 503, nunca 401. */
export class AwsNodeIdentityUnavailableError extends Error {
  constructor(readonly reason: 'disabled' | 'sts_unavailable') {
    super(`identidade do nó na AWS indisponível (${reason})`);
    this.name = 'AwsNodeIdentityUnavailableError';
  }
}

const STS_URL = `https://${NODE_SYNC_AWS_STS_HOST}/`;
const STS_TIMEOUT_MS = 10_000;
const MAX_STS_RESPONSE_BYTES = 16 * 1024;
/** Os códigos do STS que são falta de capacidade, não recusa da assinatura. */
const STS_UNAVAILABLE_CODES: ReadonlySet<string> = new Set([
  'Throttling',
  'ThrottlingException',
  'RequestLimitExceeded',
  'ServiceUnavailable',
  'InternalFailure',
]);
const ACCOUNT_ID = /^\d{12}$/;
const ARN = /^arn:aws:sts::(\d{12}):assumed-role\/verax-node-([a-z0-9-]{3,16})\/(i-[0-9a-f]{8,17})$/;
const USER_ID = /^(AROA[A-Z0-9]{12,124}):(i-[0-9a-f]{8,17})$/;
const ERROR_CODE = /<Code>([A-Za-z][A-Za-z0-9.]{0,63})<\/Code>/;
const ARN_TAG = /<Arn>([^<]{1,2048})<\/Arn>/g;
const USER_ID_TAG = /<UserId>([^<]{1,256})<\/UserId>/g;
const ACCOUNT_TAG = /<Account>([^<]{1,64})<\/Account>/g;

/** O único valor da etiqueta na resposta; nenhuma ou mais de uma é fora do formato. */
function single(xml: string, pattern: RegExp): string | undefined {
  const found = [...xml.matchAll(pattern)];
  return found.length === 1 ? found[0]?.[1] : undefined;
}

/** O `x-amz-date` está a até 5 min do relógio? */
function freshDate(amzDate: string, now: Date): boolean {
  const at = nodeSyncAwsDate(amzDate);
  return at !== undefined && Math.abs(at.getTime() - now.getTime()) <= NODE_SYNC_AWS_MAX_SKEW_MS;
}

/**
 * A olhada barata do cp-public, sem chamar a AWS: o formato e a data. Não autentica nada; quem confere é o cp-worker
 * (`AwsNodeIdentityVerifier`).
 */
export function plausibleAwsNodeIdentity(identity: NodeSyncAwsIdentity, now: Date): boolean {
  return isNodeSyncAwsIdentity(identity) && freshDate(identity.amzDate, now);
}

/** A identidade na resposta do STS, se for a sessão de instância de um papel de nó na conta dos nós. */
export function awsNodeIdentityOf(xml: string, accountId: string): AwsNodeIdentityVerification {
  // A resposta vem do STS, com tamanho limitado (`readCapped`), e as expressões são lineares: ancoradas, com classes
  // limitadas e sem sobreposição.
  const arn = single(xml, ARN_TAG); // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  const userId = single(xml, USER_ID_TAG); // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  const account = single(xml, ACCOUNT_TAG);
  if (arn === undefined || userId === undefined || account === undefined || !ACCOUNT_ID.test(account)) {
    return { ok: false, reason: 'response' };
  }
  if (account !== accountId) return { ok: false, reason: 'account' };
  const arnMatch = ARN.exec(arn);
  const userMatch = USER_ID.exec(userId);
  if (arnMatch === null || userMatch === null) return { ok: false, reason: 'role' };
  const [, arnAccount = '', slug = '', instanceId = ''] = arnMatch;
  const [, roleId = '', sessionInstance = ''] = userMatch;
  if (
    arnAccount !== accountId ||
    sessionInstance !== instanceId ||
    !tenantSlugSchema.safeParse(slug).success
  ) {
    return { ok: false, reason: 'role' };
  }
  return { ok: true, identity: { accountId, slug, instanceId, roleId } };
}

async function readCapped(response: Response, max: number): Promise<string> {
  if (response.body === null) return '';
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response.body) {
    const piece = Buffer.from(chunk as Uint8Array);
    size += piece.length;
    if (size > max) {
      await response.body.cancel().catch(() => undefined);
      throw new Error('resposta do STS grande demais');
    }
    chunks.push(piece);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** O verificador no cp-worker: monta a chamada, manda ao STS e confere quem assinou. */
export class AwsNodeIdentityVerifier {
  constructor(
    private readonly clock: Clock,
    private readonly audience: string,
    /** A conta dos nós (`NODE_SYNC_AWS_ACCOUNT_ID`); sem ela, nenhum nó na AWS passa. */
    private readonly accountId: string | undefined,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly timeoutMs: number = STS_TIMEOUT_MS,
  ) {}

  async verify(identity: NodeSyncAwsIdentity): Promise<AwsNodeIdentityVerification> {
    const accountId = this.accountId;
    if (accountId === undefined) throw new AwsNodeIdentityUnavailableError('disabled');
    if (!isNodeSyncAwsIdentity(identity)) return { ok: false, reason: 'malformed' };
    if (!freshDate(identity.amzDate, this.clock.now())) return { ok: false, reason: 'date' };
    // O `host` sai do endereço (o fetch o põe); os outros cabeçalhos assinados, com os valores do contrato.
    const { host: _host, ...signed } = nodeSyncAwsSignedHeaders(identity, this.audience);
    let status: number;
    let text: string;
    try {
      const response = await this.fetchFn(STS_URL, {
        method: 'POST',
        headers: { ...signed, authorization: nodeSyncAwsAuthorization(identity) },
        body: NODE_SYNC_AWS_STS_BODY,
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      status = response.status;
      text = await readCapped(response, MAX_STS_RESPONSE_BYTES);
    } catch {
      throw new AwsNodeIdentityUnavailableError('sts_unavailable');
    }
    if (status >= 500) throw new AwsNodeIdentityUnavailableError('sts_unavailable');
    if (status !== 200) {
      const code = ERROR_CODE.exec(text)?.[1];
      if (code !== undefined && STS_UNAVAILABLE_CODES.has(code)) {
        throw new AwsNodeIdentityUnavailableError('sts_unavailable');
      }
      return { ok: false, reason: 'refused', ...(code === undefined ? {} : { code }) };
    }
    return awsNodeIdentityOf(text, accountId);
  }
}
