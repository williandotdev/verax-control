import { createHash, createHmac } from 'node:crypto';
import { STSClient } from '@aws-sdk/client-sts';
import {
  formatNodeSyncAwsCredential,
  isNodeSyncAwsIdentity,
  NODE_SYNC_AWS_STS_REGION,
  NODE_SYNC_AWS_STS_SERVICE,
  nodeSyncAwsAmzDate,
  nodeSyncAwsCanonicalRequest,
  nodeSyncAwsScope,
} from '@verax/shared';
import { AWS_CLIENT_OPTIONS } from './web-identity.js';

/**
 * A identidade do nó na AWS (`NODE_PLATFORM=aws`) na sincronização com o plano de controle (`@verax/shared`,
 * `node-sync-aws.ts`; `docs/ARQUITETURA.md`, "Sincronização com o plano de controle"): a assinatura SigV4 de uma chamada
 * `sts:GetCallerIdentity` que o nó não faz. Quem faz a chamada é o cp-worker, com o audience dele, e quem diz quem
 * assinou é o STS.
 *
 * A credencial é a do papel da instância, pela mesma cadeia padrão do SDK com que o worker entra no papel de leitura
 * dos clientes (`assume-role-credentials.ts`): o metadata da EC2 (IMDSv2), que só o worker alcança
 * (`aws-metadata-guard.sh`), e nenhuma variável `AWS_*` passa na frente (`foreignAwsVariables`). A chave secreta só
 * deriva a assinatura aqui; sai do nó a assinatura, o `AccessKeyId`, a data e o token da sessão.
 */

/** A credencial temporária do papel da instância (o que a cadeia padrão do SDK devolve). */
export interface InstanceCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
}

export interface NodeSyncAwsSignOptions {
  /** A credencial da instância (os testes passam a deles). */
  credentials?: () => Promise<InstanceCredentials>;
  now?: () => Date;
}

const ALGORITHM = 'AWS4-HMAC-SHA256';

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmac(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

/**
 * O valor do `Bearer` (`vxaws1.…`) para este audience e este instante. Credencial sem token de sessão (uma chave fixa)
 * ou fora do formato é um erro do nó: o papel da instância sempre dá uma temporária.
 */
export function signNodeSyncAws(credentials: InstanceCredentials, audience: string, now: Date): string {
  const sessionToken = credentials.sessionToken;
  if (sessionToken === undefined || sessionToken === '') {
    throw new Error('a credencial da instância não é temporária (sem token de sessão)');
  }
  const amzDate = nodeSyncAwsAmzDate(now);
  const canonical = nodeSyncAwsCanonicalRequest({ amzDate, sessionToken }, audience);
  const scope = nodeSyncAwsScope(amzDate);
  const toSign = [ALGORITHM, amzDate, scope, sha256Hex(canonical)].join('\n');
  // A chave de assinatura derivada do segredo da credencial temporária (o algoritmo do SigV4), não um segredo fixo.
  // nosemgrep: ajinabraham.njsscan.generic.hardcoded_secrets.node_secret
  const key = hmac(
    hmac(
      hmac(hmac(`AWS4${credentials.secretAccessKey}`, amzDate.slice(0, 8)), NODE_SYNC_AWS_STS_REGION),
      NODE_SYNC_AWS_STS_SERVICE,
    ),
    'aws4_request',
  );
  const signature = createHmac('sha256', key).update(toSign, 'utf8').digest('hex');
  const identity = { accessKeyId: credentials.accessKeyId, amzDate, signature, sessionToken };
  if (!isNodeSyncAwsIdentity(identity)) {
    throw new Error('a credencial da instância está fora do formato esperado');
  }
  return formatNodeSyncAwsCredential(identity);
}

let instanceProvider: (() => Promise<InstanceCredentials>) | undefined;

/** A credencial do papel da instância pela cadeia padrão do SDK (guardada e renovada por ele antes de vencer). */
function instanceCredentials(): Promise<InstanceCredentials> {
  instanceProvider ??= new STSClient({ region: NODE_SYNC_AWS_STS_REGION, ...AWS_CLIENT_OPTIONS }).config
    .credentials;
  return instanceProvider();
}

/** A identidade de uma chamada (o `idToken` da sincronização no nó na AWS): assina na hora, a cada chamada. */
export async function signNodeSyncAwsIdentity(
  audience: string,
  signal: AbortSignal,
  { credentials = instanceCredentials, now = () => new Date() }: NodeSyncAwsSignOptions = {},
): Promise<string> {
  signal.throwIfAborted();
  const current = await credentials();
  signal.throwIfAborted();
  return signNodeSyncAws(current, audience, now());
}
