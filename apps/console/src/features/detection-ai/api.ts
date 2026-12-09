import { useQuery } from '@tanstack/react-query';
import { request } from '@/lib/api';

/**
 * A IA nos casos de uso no console (`apps/control-plane/src/detection-ai/admin-detection-ai.*`): a chave da API (a tela
 * só vê o final) e, por cliente, ligada e o limite de gasto do mês.
 */
export interface AiKeyView {
  model: string;
  vaultReady: boolean;
  key: { hint: string; updatedAt: string; updatedBy: string } | null;
}

export interface TenantAiView {
  enabled: boolean;
  monthlyLimitUsd: number;
  month: string;
  spentUsd: number;
  responses: number;
  limitReached: boolean;
  keyConfigured: boolean;
  updatedAt: string | null;
}

export interface TenantAiWrite {
  enabled: boolean;
  monthlyLimitUsd: number;
}

const BASE = '/v1/admin';

export const detectionAiApi = {
  key: (): Promise<AiKeyView> => request('GET', `${BASE}/ai`),
  /** A chave vai uma vez, no corpo; a resposta e o cache só têm o final dela. */
  setKey: (apiKey: string): Promise<AiKeyView> => request('PUT', `${BASE}/ai/key`, { apiKey }),
  removeKey: (): Promise<void> => request('DELETE', `${BASE}/ai/key`, {}),
  tenant: (id: string): Promise<TenantAiView> =>
    request('GET', `${BASE}/tenants/${encodeURIComponent(id)}/ai`),
  setTenant: (id: string, body: TenantAiWrite): Promise<TenantAiView> =>
    request('PUT', `${BASE}/tenants/${encodeURIComponent(id)}/ai`, body),
};

export function useAiKey() {
  return useQuery({ queryKey: ['detection-ai', 'key'], queryFn: detectionAiApi.key });
}

export function useTenantAi(id: string) {
  return useQuery({ queryKey: ['detection-ai', 'tenant', id], queryFn: () => detectionAiApi.tenant(id) });
}

export function formatUsd(value: number): string {
  return new Intl.NumberFormat('pt-BR', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: 2,
  }).format(value);
}
