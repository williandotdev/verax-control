import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type WafBlockCreate,
  wafBlockPreviewSchema,
  wafBlockSettingsSchema,
  type WafBlockSettingsUpdate,
  wafVeraxBlockListSchema,
  wafVeraxBlockSchema,
} from '@verax/shared';
import { z } from 'zod';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** O nó de antes do bloqueio responde 404: o botão e a seção não aparecem. */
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

function useInvalidateBlocks() {
  const client = useQueryClient();
  return () =>
    Promise.all([
      client.invalidateQueries({ queryKey: ['waf-verax-blocks'] }),
      client.invalidateQueries({ queryKey: ['waf-block-preview'] }),
      client.invalidateQueries({ queryKey: ['waf-block-settings'] }),
    ]);
}

export function useCreateWafBlock(findingId: string) {
  const invalidate = useInvalidateBlocks();
  return useMutation({
    mutationFn: (body: WafBlockCreate) =>
      api.post(`/v1/findings/${encodeURIComponent(findingId)}/waf-block`, body, wafVeraxBlockSchema),
    onSuccess: () => invalidate(),
  });
}

/** As entradas da Verax (`GET /v1/waf-blocks/verax`). */
export function useVeraxBlocks(state: 'open' | 'closed') {
  return useQuery({
    queryKey: ['waf-verax-blocks', state],
    queryFn: () => orNull(api.get(`/v1/waf-blocks/verax?state=${state}`, wafVeraxBlockListSchema)),
  });
}

export function useUndoVeraxBlock() {
  const invalidate = useInvalidateBlocks();
  return useMutation({
    mutationFn: (id: string) =>
      api.post(`/v1/waf-blocks/verax/${encodeURIComponent(id)}/undo`, {}, wafVeraxBlockSchema),
    onSuccess: () => invalidate(),
  });
}

export function useUndoAllVeraxBlocks() {
  const invalidate = useInvalidateBlocks();
  return useMutation({
    mutationFn: () =>
      api.post(
        '/v1/waf-blocks/verax/undo-all',
        {},
        z.strictObject({ removing: z.number().int().min(0), canceled: z.number().int().min(0) }),
      ),
    onSuccess: () => invalidate(),
  });
}

/** Os interruptores, a pilha de cada conta, o degrau e a regra para colar (`GET` e `PATCH /v1/waf-blocks/settings`). */
export function useWafBlockSettings() {
  return useQuery({
    queryKey: ['waf-block-settings'],
    queryFn: () => orNull(api.get('/v1/waf-blocks/settings', wafBlockSettingsSchema)),
  });
}

export function useUpdateWafBlockSettings() {
  const invalidate = useInvalidateBlocks();
  return useMutation({
    mutationFn: (body: WafBlockSettingsUpdate) =>
      api.patch('/v1/waf-blocks/settings', body, wafBlockSettingsSchema),
    onSuccess: () => invalidate(),
  });
}
