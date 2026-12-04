import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  ipContainmentSchema,
  paginatedSchema,
  wafBlockEntrySchema,
  type WafBlocksQuery,
  wafBlocksOverviewSchema,
} from '@verax/shared';
import { toSearch } from '@/features/detections/detections-api';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

const entriesSchema = paginatedSchema(wafBlockEntrySchema);

/** O nó de antes da tela Bloqueios responde 404: a tela diz que ela chega com a versão nova do nó. */
async function orNull<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404) return null;
    throw error;
  }
}

/** Os valores das listas do WAF (`GET /v1/waf-blocks`). */
export function useWafBlocks(query: WafBlocksQuery) {
  return useQuery({
    queryKey: ['waf-blocks', query],
    queryFn: () => orNull(api.get(`/v1/waf-blocks?${toSearch(query)}`, entriesSchema)),
    placeholderData: keepPreviousData,
  });
}

/** A leitura de cada conta, as Web ACLs e as listas (`GET /v1/waf-blocks/overview`). */
export function useWafOverview() {
  return useQuery({
    queryKey: ['waf-blocks-overview'],
    queryFn: () => orNull(api.get('/v1/waf-blocks/overview', wafBlocksOverviewSchema)),
  });
}

/**
 * O IP de origem do alerta no WAF (`GET /v1/findings/:id/containment`): já barrado, ou numa lista de liberação. Rota à
 * parte do detalhe; no nó de antes (404), o selo não aparece.
 */
export function useFindingContainment(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ['finding-containment', id],
    queryFn: () => orNull(api.get(`/v1/findings/${encodeURIComponent(id)}/containment`, ipContainmentSchema)),
    enabled,
  });
}
