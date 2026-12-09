import { nodeSyncDetectionAiSchema } from '@verax/shared';
import { z } from 'zod';
import { isHttpsOrigin } from '../common/config/sso.js';
import type { Prisma } from '../generated/prisma/client.js';

/** A linha única da sincronização (`ControlPlaneSync`, `id = node`). */
export const SYNC_ROW_ID = 'node';
/** Um token que vence em menos que isto já não abre conversa: a resposta pode levar minutos. */
export const SESSION_MARGIN_MS = 10 * 60 * 1000;

/**
 * O que o worker guarda da seção `detectionAi` da sincronização (`ControlPlaneSync.detectionAi`): o token, quando vence,
 * o aviso do limite do mês, o cliente do nó (o id do banco do nó, conferido contra a sessão a cada conversa) e a origem do
 * plano de controle que o emitiu (a do `worker.env`; a API não tem a variável). Conferido ao gravar e ao ler.
 */
export const detectionAiNodeSessionSchema = z.strictObject({
  ...nodeSyncDetectionAiSchema.shape,
  tenantId: z.uuid(),
  origin: z.string().max(200).refine(isHttpsOrigin),
});
export type DetectionAiNodeSession = z.infer<typeof detectionAiNodeSessionSchema>;

/** A sessão guardada, se ainda vale pelo contrato; null sem ela (desligada, nó de antes, fora do formato). */
export async function readNodeAiSession(
  db: Pick<Prisma.TransactionClient, 'controlPlaneSync'>,
): Promise<DetectionAiNodeSession | null> {
  const row = await db.controlPlaneSync.findUnique({
    where: { id: SYNC_ROW_ID },
    select: { detectionAi: true },
  });
  const parsed = detectionAiNodeSessionSchema.safeParse(row?.detectionAi ?? null);
  return parsed.success ? parsed.data : null;
}

/** A sessão abre conversa para este cliente agora: do cliente da sessão e longe de vencer. */
export function sessionUsable(
  session: DetectionAiNodeSession | null,
  tenantId: string,
  now: Date,
): session is DetectionAiNodeSession {
  return (
    session !== null &&
    session.tenantId === tenantId.toLowerCase() &&
    Date.parse(session.expiresAt) - now.getTime() > SESSION_MARGIN_MS
  );
}
