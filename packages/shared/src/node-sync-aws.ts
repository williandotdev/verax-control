/**
 * A identidade do nó na AWS (`NODE_PLATFORM=aws`) na sincronização com o plano de controle (`POST /v1/node-sync`), no
 * modelo do login por IAM do Vault: o nó assina com a credencial do papel da instância (o metadata da EC2) uma chamada
 * `sts:GetCallerIdentity` que ele **não** manda; manda só a assinatura, no `Authorization`. O cp-worker monta a mesma
 * chamada com os valores daqui, manda ao STS, e quem responde quem assinou é a AWS: o papel do nó, a conta e a sessão da
 * instância (`assumed-role/verax-node-<slug>/<id da instância>`).
 *
 * - Nenhum segredo fica no plano de controle nem no nó além do que a AWS já dá à instância. A credencial da instância
 *   nunca sai do nó: sai só a assinatura (válida por poucos minutos) e o token da sessão, que sem a chave secreta não
 *   assina nada.
 * - O endereço do STS, o corpo e os cabeçalhos assinados são fixos (todos daqui): o cp-worker nunca chama um endereço
 *   que veio do nó, e uma assinatura de outra chamada não passa.
 * - O cabeçalho `x-verax-node-sync-audience` entra na assinatura com o endereço da rota (o mesmo audience do token do
 *   Google): uma chamada assinada para outro serviço que use o mesmo truque (outro Vault, outro plano de controle) não
 *   vale aqui, porque o cp-worker a monta com o audience dele e o STS recusa a assinatura.
 * - O `x-amz-date` tem de estar a até 5 minutos do relógio do plano de controle (o STS ainda aplica o prazo dele).
 *
 * O formato no `Authorization`: `Bearer vxaws1.<AccessKeyId>.<x-amz-date>.<assinatura>.<token da sessão>`. O
 * `AccessKeyId` é sempre o de uma credencial temporária (`ASIA…`): o papel da instância nunca tem chave fixa.
 *
 * Nada aqui usa `node:crypto` (o pacote também vai para o navegador): a assinatura é feita no nó
 * (`apps/api/src/aws/node-sync-identity.ts`), e o hash do corpo fixo vai como constante, conferida nos testes dos dois
 * lados.
 */

/** O STS regional de us-east-1 (a região da assinatura). Nunca vem do nó. */
export const NODE_SYNC_AWS_STS_HOST = 'sts.us-east-1.amazonaws.com';
export const NODE_SYNC_AWS_STS_REGION = 'us-east-1';
export const NODE_SYNC_AWS_STS_SERVICE = 'sts';
/** O corpo da chamada (formulário da API de consulta da AWS) e o SHA-256 dele em hexadecimal. */
export const NODE_SYNC_AWS_STS_BODY = 'Action=GetCallerIdentity&Version=2011-06-15';
export const NODE_SYNC_AWS_STS_BODY_SHA256 =
  'ab821ae955788b0e33ebd34c208442ccfc2d406e2edc5e7a39bd6458fbb4f843';
export const NODE_SYNC_AWS_CONTENT_TYPE = 'application/x-www-form-urlencoded; charset=utf-8';
/** O cabeçalho assinado com o audience da rota (`<origem do cp-public>/v1/node-sync`). */
export const NODE_SYNC_AWS_AUDIENCE_HEADER = 'x-verax-node-sync-audience';
/** Os cabeçalhos assinados, em ordem, como o SigV4 os lista. */
export const NODE_SYNC_AWS_SIGNED_HEADERS = [
  'content-type',
  'host',
  'x-amz-date',
  'x-amz-security-token',
  NODE_SYNC_AWS_AUDIENCE_HEADER,
] as const;
/** A maior diferença aceita entre o `x-amz-date` da assinatura e o relógio do plano de controle. */
export const NODE_SYNC_AWS_MAX_SKEW_MS = 5 * 60_000;
/** O maior token da sessão aceito (o SDK do nó aceita até 8 KB; o da instância tem perto de 1,5 KB). */
export const NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH = 8192;
/** O maior valor do `Authorization` com a identidade da AWS (o `Bearer `, o prefixo e as cinco partes). */
export const NODE_SYNC_AWS_MAX_AUTHORIZATION_LENGTH = NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH + 256;

const PREFIX = 'vxaws1';
const ACCESS_KEY_ID = /^ASIA[A-Z0-9]{12,124}$/;
const AMZ_DATE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
const SIGNATURE = /^[0-9a-f]{64}$/;
const SESSION_TOKEN = /^[A-Za-z0-9+/]+={0,2}$/;

/** A assinatura que o nó manda (nada além disto vem dele). */
export interface NodeSyncAwsIdentity {
  /** O `AccessKeyId` da credencial temporária da instância (`ASIA…`); não é segredo. */
  accessKeyId: string;
  /** O `x-amz-date` assinado (`AAAAMMDDTHHMMSSZ`). */
  amzDate: string;
  /** A assinatura SigV4 (64 hexadecimais). */
  signature: string;
  /** O token da sessão da instância (`x-amz-security-token`). Vai para a máscara do logger; nunca para log. */
  sessionToken: string;
}

/** O instante de um `x-amz-date`, ou undefined fora do formato (ou numa data que não existe). */
export function nodeSyncAwsDate(amzDate: string): Date | undefined {
  const match = AMZ_DATE.exec(amzDate);
  if (match === null) return undefined;
  const [, year, month, day, hour, minute, second] = match.map(Number);
  const at = new Date(Date.UTC(year ?? 0, (month ?? 1) - 1, day ?? 0, hour ?? 0, minute ?? 0, second ?? 0));
  const roundTrip = at
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d{3}/, '');
  return roundTrip === amzDate ? at : undefined;
}

/** O `x-amz-date` de um instante (`20261214T120000Z`). */
export function nodeSyncAwsAmzDate(now: Date): string {
  return now
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d{3}/, '');
}

/** As quatro partes no formato (o `AccessKeyId` temporário, a data, a assinatura e o token)? */
export function isNodeSyncAwsIdentity(identity: NodeSyncAwsIdentity): boolean {
  return (
    ACCESS_KEY_ID.test(identity.accessKeyId) &&
    nodeSyncAwsDate(identity.amzDate) !== undefined &&
    SIGNATURE.test(identity.signature) &&
    identity.sessionToken.length <= NODE_SYNC_AWS_MAX_SESSION_TOKEN_LENGTH &&
    SESSION_TOKEN.test(identity.sessionToken)
  );
}

/** O valor que vai depois do `Bearer ` no `Authorization`. */
export function formatNodeSyncAwsCredential(identity: NodeSyncAwsIdentity): string {
  return [PREFIX, identity.accessKeyId, identity.amzDate, identity.signature, identity.sessionToken].join(
    '.',
  );
}

/** As quatro partes do valor do `Bearer` (`vxaws1.…`), ou undefined fora do formato. */
export function parseNodeSyncAwsCredential(value: string): NodeSyncAwsIdentity | undefined {
  if (value.length > NODE_SYNC_AWS_MAX_AUTHORIZATION_LENGTH) return undefined;
  const parts = value.split('.');
  if (parts.length !== 5 || parts[0] !== PREFIX) return undefined;
  const [, accessKeyId = '', amzDate = '', signature = '', sessionToken = ''] = parts;
  const identity = { accessKeyId, amzDate, signature, sessionToken };
  return isNodeSyncAwsIdentity(identity) ? identity : undefined;
}

/**
 * Os cabeçalhos assinados da chamada ao STS (sem o `authorization`), com o valor de cada um: o nó os usa para assinar,
 * o cp-worker para montar a chamada. As chaves saem na ordem de `NODE_SYNC_AWS_SIGNED_HEADERS`.
 */
export function nodeSyncAwsSignedHeaders(
  identity: Pick<NodeSyncAwsIdentity, 'amzDate' | 'sessionToken'>,
  audience: string,
): Record<(typeof NODE_SYNC_AWS_SIGNED_HEADERS)[number], string> {
  return {
    'content-type': NODE_SYNC_AWS_CONTENT_TYPE,
    host: NODE_SYNC_AWS_STS_HOST,
    'x-amz-date': identity.amzDate,
    'x-amz-security-token': identity.sessionToken,
    [NODE_SYNC_AWS_AUDIENCE_HEADER]: audience,
  };
}

/** O escopo da credencial: `<dia>/us-east-1/sts/aws4_request`. */
export function nodeSyncAwsScope(amzDate: string): string {
  return `${amzDate.slice(0, 8)}/${NODE_SYNC_AWS_STS_REGION}/${NODE_SYNC_AWS_STS_SERVICE}/aws4_request`;
}

/**
 * A requisição canônica do SigV4 desta chamada (o que o nó assina). Os valores dos cabeçalhos não têm espaço a aparar:
 * o audience e o token são conferidos no formato antes, e o `content-type` tem um espaço só.
 */
export function nodeSyncAwsCanonicalRequest(
  identity: Pick<NodeSyncAwsIdentity, 'amzDate' | 'sessionToken'>,
  audience: string,
): string {
  const headers = nodeSyncAwsSignedHeaders(identity, audience);
  const canonicalHeaders = NODE_SYNC_AWS_SIGNED_HEADERS.map((name) => `${name}:${headers[name]}\n`).join('');
  return [
    'POST',
    '/',
    '',
    canonicalHeaders,
    NODE_SYNC_AWS_SIGNED_HEADERS.join(';'),
    NODE_SYNC_AWS_STS_BODY_SHA256,
  ].join('\n');
}

/** O `Authorization` do SigV4 da chamada ao STS (o cp-worker o monta com a assinatura que o nó mandou). */
export function nodeSyncAwsAuthorization(identity: Omit<NodeSyncAwsIdentity, 'sessionToken'>): string {
  return (
    `AWS4-HMAC-SHA256 Credential=${identity.accessKeyId}/${nodeSyncAwsScope(identity.amzDate)}, ` +
    `SignedHeaders=${NODE_SYNC_AWS_SIGNED_HEADERS.join(';')}, Signature=${identity.signature}`
  );
}
