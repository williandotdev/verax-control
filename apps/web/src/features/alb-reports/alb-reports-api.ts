import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  type WebAddressDetail,
  webAddressDetailSchema,
  type WebAddresses,
  webAddressesSchema,
  type WebAddressWindow,
  type WebReport,
  webReportSchema,
} from '@verax/shared';
import type { z } from 'zod';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * Os relatórios padrão do balanceador (`/v1/web-logs/addresses`, `/addresses/detail` e `/report`). Como o resto de
 * `/v1/web-logs`, o nó com os ataques web desligados e o de antes deles respondem 404: aqui isso é "não existe" (`null`),
 * e a tela diz que os relatórios ainda não estão neste servidor, sem erro.
 */

const BASE = '/v1/web-logs';

export interface AlbRange {
  window: WebAddressWindow;
  /** Um balanceador; sem ele, todos. */
  source?: string;
}

async function orNull<T>(path: string, schema: z.ZodType<T>): Promise<T | null> {
  try {
    return await api.get(path, schema);
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404) return null;
    throw error;
  }
}

function paramsOf(range: AlbRange, extra: Record<string, string> = {}): string {
  const params = new URLSearchParams({ window: range.window, ...extra });
  if (range.source !== undefined) params.set('source', range.source);
  return params.toString();
}

export const albKeys = {
  addresses: (scope: string, range: AlbRange) =>
    ['alb-addresses', scope, range.window, range.source ?? 'all'] as const,
  detail: (scope: string, range: AlbRange, address: string) =>
    ['alb-addresses', scope, 'detail', range.window, range.source ?? 'all', address] as const,
  report: (scope: string, range: AlbRange) =>
    ['alb-report', scope, range.window, range.source ?? 'all'] as const,
};

/** Os principais endereços do período, já analisados. Ao trocar de período, os números anteriores seguem até os novos. */
export function useAlbAddresses(scope: string, range: AlbRange, enabled = true) {
  return useQuery<WebAddresses | null>({
    queryKey: albKeys.addresses(scope, range),
    queryFn: () => orNull(`${BASE}/addresses?${paramsOf(range)}`, webAddressesSchema),
    enabled,
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

/** Um endereço: a linha do tempo, a reputação, os alertas e os casos. Pedido só com o detalhe aberto. */
export function useAlbAddressDetail(scope: string, range: AlbRange, address: string, enabled: boolean) {
  return useQuery<WebAddressDetail | null>({
    queryKey: albKeys.detail(scope, range, address),
    queryFn: () => orNull(`${BASE}/addresses/detail?${paramsOf(range, { address })}`, webAddressDetailSchema),
    enabled,
    staleTime: 60_000,
  });
}

/** Rotas, status no tempo, user agents e erros 5xx por rota. */
export function useAlbReport(scope: string, range: AlbRange, enabled = true) {
  return useQuery<WebReport | null>({
    queryKey: albKeys.report(scope, range),
    queryFn: () => orNull(`${BASE}/report?${paramsOf(range)}`, webReportSchema),
    enabled,
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}
