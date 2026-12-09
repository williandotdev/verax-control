import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  DETECTION_AI_TOKEN_PATTERN,
  DETECTION_AI_TOKEN_TTL_MS,
  type NodeSyncDetectionAi,
} from '@verax/shared';
import { COLLECTIONS } from '../firestore/collections.js';
import { type DocumentReader, type DocumentTransaction, parseDocument } from '../firestore/document-store.js';
import {
  AI_KEY_DOC,
  limitReached,
  NODE_AI_SESSION_DOC,
  NODE_AI_SETTINGS_DOC,
  type NodeAiSession,
  nodeAiSessionSchema,
  type NodeAiSettings,
  nodeAiSettingsSchema,
  type NodeAiUsage,
  nodeAiUsageSchema,
  usageDocId,
  usageMonth,
} from './detection-ai.schema.js';

/**
 * A sessão da IA que a sincronização entrega ao nó (`detectionAi` da resposta). O token leva o id do cliente (só para
 * achar onde conferir) e 32 bytes aleatórios; o plano de controle guarda só o hash dos dois últimos. A conferência na
 * conversa exige o hash guardado sob o mesmo cliente do token, dentro da validade.
 */

export function tokenHash(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function sameHash(a: string, b: string): boolean {
  const left = Buffer.from(a, 'hex');
  const right = Buffer.from(b, 'hex');
  return left.length === right.length && timingSafeEqual(left, right);
}

export function tenantOfToken(token: string): string | undefined {
  if (!DETECTION_AI_TOKEN_PATTERN.test(token)) return undefined;
  return token.slice(5, 31);
}

export async function readNodeAiSettings(
  reader: DocumentReader,
  tenantId: string,
): Promise<NodeAiSettings | undefined> {
  const collection = COLLECTIONS.nodeAi(tenantId);
  const data = await reader.get(collection, NODE_AI_SETTINGS_DOC);
  return data === undefined
    ? undefined
    : parseDocument(nodeAiSettingsSchema, collection, NODE_AI_SETTINGS_DOC, data);
}

export async function readNodeAiUsage(
  reader: DocumentReader,
  tenantId: string,
  month: string,
): Promise<NodeAiUsage | undefined> {
  const collection = COLLECTIONS.nodeAi(tenantId);
  const id = usageDocId(month);
  const data = await reader.get(collection, id);
  return data === undefined ? undefined : parseDocument(nodeAiUsageSchema, collection, id, data);
}

async function readSession(reader: DocumentReader, tenantId: string): Promise<NodeAiSession | undefined> {
  const collection = COLLECTIONS.nodeAi(tenantId);
  const data = await reader.get(collection, NODE_AI_SESSION_DOC);
  return data === undefined
    ? undefined
    : parseDocument(nodeAiSessionSchema, collection, NODE_AI_SESSION_DOC, data);
}

/** O que a sincronização leu na fase de leitura da transação (Firestore: todas as leituras antes das escritas). */
export interface NodeAiSyncRead {
  keyConfigured: boolean;
  settings: NodeAiSettings | undefined;
  session: NodeAiSession | undefined;
  usage: NodeAiUsage | undefined;
}

export async function readForSync(
  tx: DocumentTransaction,
  tenantId: string,
  now: Date,
): Promise<NodeAiSyncRead> {
  const key = await tx.get(COLLECTIONS.aiSettings, AI_KEY_DOC);
  const settings = await readNodeAiSettings(tx, tenantId);
  const session = await readSession(tx, tenantId);
  const usage = settings?.enabled === true ? await readNodeAiUsage(tx, tenantId, usageMonth(now)) : undefined;
  return { keyConfigured: key !== undefined, settings, session, usage };
}

/**
 * A parte `detectionAi` da resposta, na fase de escrita: ligada (a chave cadastrada e o cliente ligado), um token novo
 * (o anterior continua valendo até o próximo); desligada, `null` e a sessão apagada (nenhum token antigo vale mais).
 */
export function issueForSync(
  tx: DocumentTransaction,
  tenantId: string,
  read: NodeAiSyncRead,
  now: Date,
): NodeSyncDetectionAi | null {
  const collection = COLLECTIONS.nodeAi(tenantId);
  if (!read.keyConfigured || read.settings?.enabled !== true) {
    if (read.session !== undefined) tx.delete(collection, NODE_AI_SESSION_DOC);
    return null;
  }
  const token = `vxai_${tenantId}_${randomBytes(32).toString('base64url')}`;
  const validUntil = new Date(now.getTime() + DETECTION_AI_TOKEN_TTL_MS);
  const previous =
    read.session !== undefined && read.session.current.validUntil.getTime() > now.getTime()
      ? read.session.current
      : null;
  tx.set(
    collection,
    NODE_AI_SESSION_DOC,
    nodeAiSessionSchema.parse({ current: { hash: tokenHash(token), validUntil }, previous }),
  );
  return {
    token,
    expiresAt: validUntil.toISOString(),
    limitReached: limitReached(read.usage, read.settings),
  };
}

/** O token confere com um dos dois últimos guardados sob o cliente dele, dentro da validade. */
export async function sessionValid(
  reader: DocumentReader,
  tenantId: string,
  token: string,
  now: Date,
): Promise<boolean> {
  const session = await readSession(reader, tenantId);
  if (session === undefined) return false;
  const hash = tokenHash(token);
  return [session.current, session.previous].some(
    (entry) => entry !== null && entry.validUntil.getTime() > now.getTime() && sameHash(entry.hash, hash),
  );
}
