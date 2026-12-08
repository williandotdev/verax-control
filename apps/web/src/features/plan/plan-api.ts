import { useQuery } from '@tanstack/react-query';
import { analyzedUsageSchema, planUsageSchema } from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** Plano do nó e uso do cliente da sessão (`GET /v1/plan`). Só leitura: o plano vem da configuração do nó. */
export function usePlanUsage(enabled: boolean) {
  return useQuery({
    queryKey: ['plan'],
    queryFn: () => api.get('/v1/plan', planUsageSchema),
    enabled,
  });
}

/**
 * O volume "analisado" do mês (`GET /v1/plan/analyzed`): o que as consultas do log do WAF varreram na conta AWS do cliente,
 * fora do plano. O nó de antes responde 404, e o quadro não aparece (`null`).
 */
export function useAnalyzedUsage(enabled: boolean) {
  return useQuery({
    queryKey: ['plan-analyzed'],
    queryFn: async () => {
      try {
        return await api.get('/v1/plan/analyzed', analyzedUsageSchema);
      } catch (error) {
        if (error instanceof ApiRequestError && error.status === 404) return null;
        throw error;
      }
    },
    enabled,
  });
}
