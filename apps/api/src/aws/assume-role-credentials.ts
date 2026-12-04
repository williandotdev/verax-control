import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  type AwsConnectionErrorCode,
  awsAccountIdSchema,
  awsReaderRoleArn,
  isNodeRoleArn,
  isReaderExternalId,
  isAwsRegion,
} from '@verax/shared';
import { z } from 'zod';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { type AwsCredentialIdentity, TemporaryCredentials } from '../inventory/read-only-session.js';
import {
  AWS_CLIENT_OPTIONS,
  type AwsCredentialProvider,
  AwsConnectionError,
  type AwsLogger,
  type AwsReaderCredentials,
  awsErrorName,
  isTransientAwsError,
  type NodeIdentityLogger,
  type ReaderSession,
  SESSION_REFRESH_MARGIN_MS,
  STS_FALLBACK_REGION,
  type StsForRegion,
  WORKER_SESSION_NAME,
  WORKER_SESSION_SECONDS,
} from './web-identity.js';

/**
 * Entrada no papel de leitura da conta AWS do cliente no nó na AWS (`NODE_PLATFORM=aws`; `docs/ARQUITETURA.md`, "Nó na
 * AWS"). O nó é uma EC2 da Verax, e a credencial dele é o papel da instância (`AWS_NODE_ROLE_ARN`, na conta da Verax),
 * que o SDK busca no metadata da EC2 (IMDSv2) pela cadeia padrão de credenciais. Só o worker alcança o metadata
 * (`infra/node/bin/aws-metadata-guard.sh`), e a configuração dele recusa qualquer variável `AWS_*` que passaria na
 * frente do papel da instância (`foreignAwsVariables`, em `common/config/env.schema.ts`). Com essa credencial, o worker
 * pede `sts:AssumeRole` no papel `/verax/verax-control-reader` da conta, derivado do ID cadastrado, com o ExternalId do
 * nó (`AWS_READER_EXTERNAL_ID`), que a confiança do papel do cliente exige junto com o papel da instância, por 1 hora
 * (o máximo de uma sessão encadeada: a credencial da instância já é temporária).
 *
 * As regras são as do papel sem chave da GCP (`WebIdentityCredentials`, em `web-identity.ts`), e o contrato é o mesmo
 * (`AwsReaderCredentials`): a conferência da conexão, o inventário, a descoberta e a coleta pela API não mudam.
 * - Uma sessão por conta, guardada até faltarem 5 min para vencer; pedidos ao mesmo tempo dividem a mesma entrada.
 * - O STS da região da conta; se o cliente desligou o STS dela (`RegionDisabled`), a entrada é repetida no de us-east-1,
 *   que não pode ser desligado, e a sessão fica marcada (`regionFallback`).
 * - As credenciais ficam num objeto que se recusa a virar JSON ou texto de log (`TemporaryCredentials`), com o segredo e
 *   o token registrados como segredos vivos enquanto valem; da AWS, só o código vai para o log e para a conta.
 * - Quem a AWS vê é o papel de leitura (`assumed-role/verax-control-reader/<sessão>`), como na GCP: o `principal` da
 *   sessão fica ausente (não é o usuário IAM da VM própria).
 */

/** O nome da sessão no CloudTrail do cliente: 2 a 64 caracteres do alfabeto do IAM (`RoleSessionName`). */
const SESSION_NAME_PATTERN = /^[\w+=,.@-]{2,64}$/;

/** As quatro partes da sessão que a AWS devolve; qualquer outra forma é recusada sem ir para o log. */
const sessionSchema = z.object({
  AccessKeyId: z.string().regex(/^[A-Z0-9]{16,128}$/),
  SecretAccessKey: z.string().min(16).max(256),
  SessionToken: z.string().min(16).max(8192),
  Expiration: z.date(),
});

/** Os erros do SDK ao buscar a credencial do papel da instância (a cadeia padrão e o metadata da EC2). */
const NODE_CREDENTIAL_UNAVAILABLE = new Set([
  'ProviderError',
  'CredentialsProviderError',
  'TokenProviderError',
  'InstanceMetadataV1FallbackError',
]);

/** A credencial do próprio nó (a do papel da instância) recusada pela AWS: vencida, desconhecida ou mal assinada. */
const NODE_CREDENTIAL_REFUSED = new Set([
  'ExpiredToken',
  'InvalidClientTokenId',
  'SignatureDoesNotMatch',
  'IncompleteSignature',
  'UnrecognizedClient',
]);

const SILENT: AwsLogger = { warn: () => undefined };

/**
 * O código da conta para uma falha do `AssumeRole` (o `RegionDisabled` é tratado antes, com a segunda tentativa em
 * us-east-1):
 * - sem a credencial do papel da instância (o metadata da EC2 fora, sem papel na instância, o salto do IMDSv2 curto
 *   demais): `metadata_unavailable`, que pode passar;
 * - `AccessDenied`: `trust_denied`, que pode passar (o papel do cliente não existe ainda, não confia no papel do nó ou
 *   pede outro ExternalId, ou o papel do nó não tem `sts:AssumeRole`; logo depois da criação da pilha, o IAM leva
 *   alguns segundos);
 * - a credencial do nó recusada pela AWS: `token_invalid`, que pode passar (ela se renova sozinha);
 * - falha passageira: `aws_unavailable`; qualquer outra: `check_unavailable`, que pode passar.
 */
export function assumeRoleErrorOf(error: unknown): AwsConnectionError {
  const name = awsErrorName(error);
  if (NODE_CREDENTIAL_UNAVAILABLE.has(name)) return new AwsConnectionError('metadata_unavailable', true);
  const code = name.replace(/Exception$/, '');
  if (code === 'AccessDenied') return new AwsConnectionError('trust_denied', true);
  if (code === 'RegionDisabled') return new AwsConnectionError('region_disabled', false);
  if (NODE_CREDENTIAL_REFUSED.has(code)) return new AwsConnectionError('token_invalid', true);
  return new AwsConnectionError(isTransientAwsError(error) ? 'aws_unavailable' : 'check_unavailable', true);
}

function isRegionDisabled(error: unknown): boolean {
  return awsErrorName(error).replace(/Exception$/, '') === 'RegionDisabled';
}

/**
 * O STS da região com a credencial do papel da instância: sem `credentials`, o cliente usa a cadeia padrão do SDK, que
 * no worker do nó na AWS só tem o metadata da EC2 (a configuração recusa as variáveis que viriam antes dele).
 */
function instanceRoleSts(region: string): Pick<STSClient, 'send'> {
  return new STSClient({ region, ...AWS_CLIENT_OPTIONS });
}

export interface AssumeRoleCredentialsOptions {
  /** O ExternalId do nó (`AWS_READER_EXTERNAL_ID`), que a confiança do papel de cada cliente exige. */
  externalId: string;
  /** O nome da sessão no CloudTrail do cliente: o do worker (o padrão) ou o do Wazuh (`verax-control-wazuh`). */
  sessionName?: string;
  /** O STS de cada região, com a credencial do papel da instância; os testes usam um falso. */
  sts?: StsForRegion;
  now?: () => Date;
  logger?: AwsLogger;
  /**
   * O papel de cada conta: o de leitura (o padrão) ou o do bloqueio no WAF (`awsBlockerRoleArn`, pilha
   * `verax-control-blocker`), com a mesma identidade do nó e outra instância (outra sessão por conta).
   */
  roleArnOf?: (accountId: string) => string;
}

/**
 * Provedor de sessões no papel de leitura, uma por conta, para qualquer cliente do SDK (`credentialsFor`): a conferência
 * da conexão, o inventário e as tarefas da descoberta dividem a mesma instância e, com ela, a sessão de cada conta. O
 * CLI `aws-sessions` usa outra, com a sessão do Wazuh.
 */
export class AssumeRoleCredentials implements AwsReaderCredentials {
  readonly #sessions = new Map<string, ReaderSession>();
  readonly #pending = new Map<string, Promise<ReaderSession>>();
  readonly #clients = new Map<string, Pick<STSClient, 'send'>>();
  readonly #externalId: string;
  readonly #sessionName: string;
  readonly #sts: StsForRegion;
  readonly #now: () => Date;
  readonly #logger: AwsLogger;
  readonly #roleArnOf: (accountId: string) => string;

  constructor({
    externalId,
    sessionName = WORKER_SESSION_NAME,
    sts = instanceRoleSts,
    now = () => new Date(),
    logger = SILENT,
    roleArnOf = awsReaderRoleArn,
  }: AssumeRoleCredentialsOptions) {
    // O valor nunca entra na mensagem.
    if (!isReaderExternalId(externalId)) throw new Error('ExternalId do nó fora do formato');
    if (!SESSION_NAME_PATTERN.test(sessionName)) throw new Error('nome da sessão fora do formato');
    this.#externalId = externalId;
    this.#sessionName = sessionName;
    this.#sts = sts;
    this.#now = now;
    this.#logger = logger;
    this.#roleArnOf = roleArnOf;
  }

  /**
   * A sessão da conta: a guardada, se ainda falta mais de 5 min para vencer, ou uma nova (uma entrada no papel). Pedidos
   * ao mesmo tempo para a mesma conta dividem a mesma entrada. A falha é um `AwsConnectionError` com o código da conta.
   */
  async session(accountId: string, region: string, signal?: AbortSignal): Promise<ReaderSession> {
    const cached = this.#sessions.get(accountId);
    if (cached !== undefined && this.#fresh(cached)) return cached;
    const running = this.#pending.get(accountId);
    if (running !== undefined) return running;
    const assumed = this.#assume(accountId, region, signal).finally(() => this.#pending.delete(accountId));
    this.#pending.set(accountId, assumed);
    return assumed;
  }

  /** Para um cliente do SDK: `new S3Client({ region, credentials: provedor.credentialsFor(conta, região) })`. */
  credentialsFor(accountId: string, region: string): AwsCredentialProvider {
    return async () => (await this.session(accountId, region)).credentials.identity();
  }

  /** Descarta a sessão guardada da conta (conta removida, ou a sessão recusada numa conferência). */
  forget(accountId: string): void {
    const cached = this.#sessions.get(accountId);
    if (cached !== undefined) this.#release(cached);
    this.#sessions.delete(accountId);
  }

  #fresh(session: ReaderSession): boolean {
    const expiration = session.credentials.expiration;
    return (
      expiration !== undefined && expiration.getTime() - this.#now().getTime() > SESSION_REFRESH_MARGIN_MS
    );
  }

  /**
   * Um cliente do STS por região, guardado: a credencial do papel da instância fica guardada nele (o SDK a renova perto
   * de vencer), sem uma ida ao metadata a cada entrada no papel.
   */
  #client(region: string): Pick<STSClient, 'send'> {
    const cached = this.#clients.get(region);
    if (cached !== undefined) return cached;
    const client = this.#sts(region);
    this.#clients.set(region, client);
    return client;
  }

  async #assume(accountId: string, region: string, signal?: AbortSignal): Promise<ReaderSession> {
    if (!awsAccountIdSchema.safeParse(accountId).success) throw new Error('conta AWS fora do formato');
    const home = isAwsRegion(region) ? region : STS_FALLBACK_REGION;
    const command = new AssumeRoleCommand({
      RoleArn: this.#roleArnOf(accountId),
      RoleSessionName: this.#sessionName,
      ExternalId: this.#externalId,
      DurationSeconds: WORKER_SESSION_SECONDS,
    });
    let stsRegion = home;
    let response;
    try {
      response = await this.#client(home).send(command, { abortSignal: signal });
    } catch (error) {
      if (signal?.aborted) throw signal.reason;
      if (!isRegionDisabled(error) || home === STS_FALLBACK_REGION) throw assumeRoleErrorOf(error);
      // O cliente desligou o STS da região: o de us-east-1 não pode ser desligado. Só a região vai para o log.
      this.#logger.warn(
        { stsRegion: home, fallbackRegion: STS_FALLBACK_REGION },
        'STS da região desligado na conta AWS: entrando no papel pelo de us-east-1',
      );
      stsRegion = STS_FALLBACK_REGION;
      try {
        response = await this.#client(STS_FALLBACK_REGION).send(command, { abortSignal: signal });
      } catch (fallbackError) {
        if (signal?.aborted) throw signal.reason;
        throw assumeRoleErrorOf(fallbackError);
      }
    }
    const parsed = sessionSchema.safeParse(response.Credentials);
    if (!parsed.success) throw new AwsConnectionError('aws_unavailable', true);
    const identity: AwsCredentialIdentity = {
      accessKeyId: parsed.data.AccessKeyId,
      secretAccessKey: parsed.data.SecretAccessKey,
      sessionToken: parsed.data.SessionToken,
      expiration: parsed.data.Expiration,
    };
    const session: ReaderSession = {
      credentials: new TemporaryCredentials(identity),
      stsRegion,
      regionFallback: stsRegion !== home,
    };
    const previous = this.#sessions.get(accountId);
    if (previous !== undefined) this.#release(previous);
    registerLiveSecret(identity.secretAccessKey);
    registerLiveSecret(parsed.data.SessionToken);
    this.#sessions.set(accountId, session);
    return session;
  }

  /** A sessão substituída deixa de ser segredo vivo do logger (o conjunto não cresce a cada hora). */
  #release(session: ReaderSession): void {
    const identity = session.credentials.identity();
    forgetLiveSecret(identity.secretAccessKey);
    if (identity.sessionToken !== undefined) forgetLiveSecret(identity.sessionToken);
  }
}

/** O resultado da conferência do papel da instância na partida do worker. Nenhum campo é segredo. */
export type NodeRoleCheck =
  | { readonly status: 'ok' }
  | { readonly status: 'mismatch'; readonly expected: string; readonly actual: string | null }
  | { readonly status: 'unavailable'; readonly code: AwsConnectionErrorCode };

const callerSchema = z.object({ Arn: z.string().max(2048) });
/** A sessão do papel da instância: `arn:aws:sts::<conta>:assumed-role/<papel>/<id da instância>` (sem o caminho). */
const INSTANCE_SESSION_ARN = /^arn:aws:sts::([0-9]{12}):assumed-role\/([\w+=,.@-]{1,64})\/[\w+=,.@-]{2,64}$/;
const NODE_ROLE_ARN_PARTS = /^arn:aws:iam::([0-9]{12}):role\/verax\/nodes\/([a-z0-9-]{1,64})$/;

/**
 * Na partida do worker: a credencial que o metadata da EC2 entrega é a do papel do `node.conf` (`AWS_NODE_ROLE_ARN`, o
 * principal em que a confiança do papel de cada cliente confia)? Um `GetCallerIdentity` (que não pode ser negado) no STS
 * de us-east-1, na conta da Verax. O ARN da sessão da instância não tem o caminho do papel: confere a conta e o nome.
 * Nenhum resultado carrega credencial.
 */
export async function checkNodeRole(
  expectedRoleArn: string,
  sts: Pick<STSClient, 'send'> = instanceRoleSts(STS_FALLBACK_REGION),
): Promise<NodeRoleCheck> {
  const expected = isNodeRoleArn(expectedRoleArn) ? NODE_ROLE_ARN_PARTS.exec(expectedRoleArn) : null;
  let response: unknown;
  try {
    response = await sts.send(new GetCallerIdentityCommand({}));
  } catch (error) {
    return { status: 'unavailable', code: assumeRoleErrorOf(error).code };
  } finally {
    (sts as { destroy?: () => void }).destroy?.();
  }
  const caller = callerSchema.safeParse(response);
  const actual = caller.success ? caller.data.Arn : null;
  const session = actual === null ? null : INSTANCE_SESSION_ARN.exec(actual);
  const matches =
    expected !== null && session !== null && session[1] === expected[1] && session[2] === expected[2];
  return matches ? { status: 'ok' } : { status: 'mismatch', expected: expectedRoleArn, actual };
}

/**
 * O resultado da conferência do papel da instância, no log do worker: os dois ARNs (nenhum é segredo: o painel mostra
 * o do `node.conf`) e o código, nunca credencial. A divergência é um erro: as pilhas criadas com o valor do painel
 * recusam o nó (`trust_denied`) até o papel da instância (ou o `node.conf`) ser corrigido.
 */
export function reportNodeRole(check: NodeRoleCheck, logger: NodeIdentityLogger): void {
  switch (check.status) {
    case 'ok':
      logger.info({}, 'papel da instância conferido: a credencial da EC2 é a do AWS_NODE_ROLE_ARN');
      return;
    case 'mismatch':
      logger.error(
        { nodeRoleArn: check.expected, instanceSessionArn: check.actual },
        'a credencial da EC2 não é a do papel do AWS_NODE_ROLE_ARN do node.conf: as pilhas criadas com o valor do ' +
          'painel recusam o nó. Corrija o perfil da instância (ou o AWS_NODE_ROLE_ARN) e reinicie o nó',
      );
      return;
    case 'unavailable':
      logger.warn(
        { code: check.code },
        'não foi possível conferir o papel da instância na partida: o metadata da EC2 ou o STS não responderam',
      );
  }
}
