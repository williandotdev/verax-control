import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { coverageRequestResultSchema, detectionCoverageSchema } from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * A Cobertura de detecção do cliente da sessão (`/v1/detection-coverage`): os casos de uso do padrão da Verax com a
 * situação neste cliente, a cobertura por tática e, para quem administra, as sugestões. Toda escrita nas regras e nas
 * listas relê a cobertura (as sugestões mudam com elas).
 */
export const COVERAGE_KEY = ['detection-coverage'] as const;

/**
 * O nó ainda numa versão sem a cobertura responde 404 (o painel é publicado antes de o nó do cliente ser atualizado): não é
 * erro para mostrar, é "ainda não disponível". A aba MITRE esconde a seção; Casos de uso diz para atualizar o nó.
 */
export const isCoverageUnavailable = (error: unknown): boolean =>
  error instanceof ApiRequestError && error.status === 404;

export const useDetectionCoverage = (enabled: boolean) =>
  useQuery({
    queryKey: COVERAGE_KEY,
    queryFn: () => api.get('/v1/detection-coverage', detectionCoverageSchema),
    enabled,
  });

/** "Pedir à Verax": grava o pedido na trilha do cliente e relê as sugestões (o "pedido em" vem delas). */
export const useCoverageRequest = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (key: string) =>
      api.post('/v1/detection-coverage/requests', { key }, coverageRequestResultSchema),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: [...COVERAGE_KEY] }),
  });
};
