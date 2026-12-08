import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type WafBlockCreate,
  wafBlockPreviewSchema,
  wafBlockSettingsSchema,
  wafVeraxBlockSchema,
} from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** O nó de antes do bloqueio responde 404: o botão não aparece. */
async function orNull<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404) return null;
    throw error;
  }
}

/** O que o botão "Bloquear IP" mostra (`GET /v1/findings/:id/waf-block`). */
export function useWafBlockPreview(findingId: string, enabled: boolean) {
  return useQuery({
    queryKey: ['waf-block-preview', findingId],
    queryFn: () =>
      orNull(api.get(`/v1/findings/${encodeURIComponent(findingId)}/waf-block`, wafBlockPreviewSchema)),
    enabled,
  });
}

export function useCreateWafBlock(findingId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: WafBlockCreate) =>
      api.post(`/v1/findings/${encodeURIComponent(findingId)}/waf-block`, body, wafVeraxBlockSchema),
    onSuccess: () => client.invalidateQueries({ queryKey: ['waf-block-preview'] }),
  });
}

/**
 * Se o bloqueio com aprovação está ligado no servidor (`GET /v1/waf-blocks/settings`, `nodeEnabled`). Nasce desligado;
 * no nó de antes (404) ou com erro, desligado. Diz se as dicas em volta do botão "Bloquear IP" aparecem.
 */
export function useWafBlockingOn(): boolean {
  const settings = useQuery({
    queryKey: ['waf-block-settings'],
    queryFn: () => orNull(api.get('/v1/waf-blocks/settings', wafBlockSettingsSchema)),
    staleTime: 5 * 60_000,
  });
  return settings.data?.nodeEnabled === true;
}
