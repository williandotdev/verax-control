import {
  sharedIntelReportedSchema,
  sharedIntelSignedListSchema,
  SHARED_INTEL_MAX_REPORTED,
} from '@verax/shared';
import { z } from 'zod';

/**
 * Os documentos da inteligência compartilhada (docs/ARQUITETURA.md, "Inteligência compartilhada"). Estritos, como os da
 * sincronização: fora do formato, o documento não é usado.
 */

/** `tenants/{id}/nodeSync/sharedIntel`: os indicadores confirmados que o nó do cliente mandou na última chamada. */
export const NODE_SYNC_SHARED_INTEL_DOC = 'sharedIntel';

export const nodeSharedIntelSchema = z.strictObject({
  indicators: z.array(sharedIntelReportedSchema).max(SHARED_INTEL_MAX_REPORTED),
  reportedAt: z.date(),
});
export type NodeSharedIntel = z.infer<typeof nodeSharedIntelSchema>;

/** `sharedIntel/current`: a lista assinada mais nova, igual para todos os nós (nenhum cliente nela). */
export const SHARED_INTEL_CURRENT_DOC = 'current';

export const publishedSharedIntelSchema = z.strictObject({
  version: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  issuedAt: z.date(),
  notAfter: z.date(),
  /** Quantos indicadores a lista tem (para o log e o console; os valores só no conteúdo assinado). */
  entries: z.number().int().min(0),
  /**
   * A impressão da configuração com que saiu (a chave e `SHARED_INTEL_EXCLUDED_CIDRS`): outra configuração refaz a lista
   * na próxima sincronização, sem esperar a hora. Ausente conta como outra.
   */
  configHash: z.string().max(64).optional(),
  signed: sharedIntelSignedListSchema,
});
export type PublishedSharedIntel = z.infer<typeof publishedSharedIntelSchema>;
