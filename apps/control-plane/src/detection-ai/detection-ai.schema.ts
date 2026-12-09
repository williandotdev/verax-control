import { z } from 'zod';
import { auditActorSchema } from '../audit/audit.service.js';

/**
 * Os documentos da conversa com a IA nos casos de uso (docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso").
 * Nenhum guarda conteúdo de conversa: só a chave cifrada, a ligação e o limite por cliente, os hashes dos tokens de
 * sessão e o gasto do mês.
 */

/** `aiSettings/anthropic`: a chave da API, cifrada para o cofre da IA (só o cp-worker decifra). */
export const AI_KEY_DOC = 'anthropic';
export const AI_KEY_HINT_LENGTH = 4;

export const aiKeyDocSchema = z.strictObject({
  envelope: z.string().min(16).max(8192),
  /** Os últimos caracteres da chave, para o console mostrar qual está cadastrada. */
  hint: z.string().regex(/^[A-Za-z0-9_-]{4}$/),
  updatedAt: z.date(),
  updatedBy: auditActorSchema,
});
export type AiKeyDoc = z.infer<typeof aiKeyDocSchema>;

/** `tenants/{id}/nodeAi/settings`: ligada para o cliente e o limite de gasto do mês, em dólares. */
export const NODE_AI_SETTINGS_DOC = 'settings';
export const AI_MONTHLY_LIMIT_MIN_USD = 1;
export const AI_MONTHLY_LIMIT_MAX_USD = 5000;

export const monthlyLimitSchema = z
  .number()
  .min(AI_MONTHLY_LIMIT_MIN_USD)
  .max(AI_MONTHLY_LIMIT_MAX_USD)
  .refine((value) => Math.round(value * 100) === value * 100, { error: 'no máximo dois decimais' });

export const nodeAiSettingsSchema = z.strictObject({
  enabled: z.boolean(),
  monthlyLimitUsd: monthlyLimitSchema,
  updatedAt: z.date(),
  updatedBy: auditActorSchema,
});
export type NodeAiSettings = z.infer<typeof nodeAiSettingsSchema>;

/**
 * `tenants/{id}/nodeAi/session`: os hashes (SHA-256) dos dois últimos tokens entregues ao nó. A sincronização troca o
 * token a cada chamada; o anterior continua valendo até o próximo (a corrida entre o worker do nó gravar o novo e a API
 * do nó ler o antigo).
 */
export const NODE_AI_SESSION_DOC = 'session';

const sessionTokenSchema = z.strictObject({
  hash: z.string().regex(/^[0-9a-f]{64}$/),
  validUntil: z.date(),
});

export const nodeAiSessionSchema = z.strictObject({
  current: sessionTokenSchema,
  previous: sessionTokenSchema.nullable(),
});
export type NodeAiSession = z.infer<typeof nodeAiSessionSchema>;

/** `tenants/{id}/nodeAi/usage-AAAA-MM`: o gasto do mês (UTC), somado a cada resposta. */
export const NODE_AI_USAGE_PREFIX = 'usage-';

export function usageDocId(month: string): string {
  return `${NODE_AI_USAGE_PREFIX}${month}`;
}

/** O mês de cobrança de um instante: o mês UTC, como a fatura da Anthropic. */
export function usageMonth(now: Date): string {
  return now.toISOString().slice(0, 7);
}

export const nodeAiUsageSchema = z.strictObject({
  month: z.string().regex(/^\d{4}-\d{2}$/),
  /** O custo em nanodólares (10⁻⁹ US$): inteiro, sem arredondar a cada resposta. */
  costNanoUsd: z.int().min(0),
  inputTokens: z.int().min(0),
  outputTokens: z.int().min(0),
  cacheReadTokens: z.int().min(0),
  cacheWriteTokens: z.int().min(0),
  responses: z.int().min(0),
  updatedAt: z.date(),
});
export type NodeAiUsage = z.infer<typeof nodeAiUsageSchema>;

export const NANO_PER_USD = 1_000_000_000;

export function limitReached(usage: NodeAiUsage | undefined, settings: NodeAiSettings): boolean {
  return (usage?.costNanoUsd ?? 0) >= Math.round(settings.monthlyLimitUsd * NANO_PER_USD);
}
