import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type AccessReview,
  type AccessReviewDecisionInput,
  type AccessReviewItem,
  accessReviewItemSchema,
  accessReviewListSchema,
  accessReviewSchema,
  accessReviewStatusSchema,
} from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * Revisão trimestral dos acessos privilegiados (`/v1/access-reviews`), sempre do cliente da sessão. Lê quem administra
 * (a equipe da Verax acompanha); só o administrador do cliente inicia, decide e conclui. O nó de antes da tela responde
 * 404, e a tela diz que ela chega com a versão nova.
 */

const PATH = '/v1/access-reviews';
const ROOT_KEY = ['access-reviews'] as const;
const STATUS_KEY = [...ROOT_KEY, 'status'] as const;
const LIST_KEY = [...ROOT_KEY, 'list'] as const;
const reviewKey = (id: string) => [...ROOT_KEY, 'review', id] as const;

async function orNull<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404) return null;
    throw error;
  }
}

/** A situação (vencimento, última concluída, a em andamento). `null`: o nó ainda não tem a revisão. */
export function useAccessReviewStatus(enabled = true) {
  return useQuery({
    queryKey: STATUS_KEY,
    queryFn: () => orNull(api.get(`${PATH}/status`, accessReviewStatusSchema)),
    enabled,
  });
}

/** As últimas revisões, da mais nova para a mais antiga. */
export function useAccessReviews(enabled = true) {
  return useQuery({
    queryKey: LIST_KEY,
    queryFn: () => orNull(api.get(PATH, accessReviewListSchema)),
    enabled,
  });
}

/** Uma revisão com a foto inteira (as identidades e as lacunas). */
export function useAccessReview(id: string | null) {
  return useQuery({
    queryKey: reviewKey(id ?? ''),
    queryFn: () => api.get(`${PATH}/${encodeURIComponent(id ?? '')}`, accessReviewSchema),
    enabled: id !== null,
  });
}

/** Depois de uma escrita, a situação e o histórico mudam junto. */
function useRefreshAfter() {
  const queryClient = useQueryClient();
  return (review?: AccessReview) => {
    if (review) queryClient.setQueryData(reviewKey(review.id), review);
    void queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    void queryClient.invalidateQueries({ queryKey: LIST_KEY });
  };
}

/** Inicia a revisão: a API tira a foto das identidades privilegiadas de agora. */
export function useStartAccessReview() {
  const refresh = useRefreshAfter();
  return useMutation({
    mutationFn: () => api.post(PATH, undefined, accessReviewSchema),
    onSuccess: (review) => refresh(review),
  });
}

/** Marca uma identidade como "manter" (com justificativa) ou "remover"; dá para trocar enquanto está em andamento. */
export function useDecideAccessItem(reviewId: string) {
  const queryClient = useQueryClient();
  const refresh = useRefreshAfter();
  return useMutation({
    mutationFn: ({ itemId, input }: { itemId: string; input: AccessReviewDecisionInput }) =>
      api.patch(
        `${PATH}/${encodeURIComponent(reviewId)}/items/${encodeURIComponent(itemId)}`,
        input,
        accessReviewItemSchema,
      ),
    onSuccess: (item: AccessReviewItem) => {
      queryClient.setQueryData<AccessReview>(reviewKey(reviewId), (review) => {
        if (!review) return review;
        const items = review.items.map((current) => (current.id === item.id ? item : current));
        return {
          ...review,
          items,
          decided: items.filter((current) => current.decision !== null).length,
          keep: items.filter((current) => current.decision === 'keep').length,
          remove: items.filter((current) => current.decision === 'remove').length,
        };
      });
      refresh();
    },
  });
}

/** Conclui a revisão: fica quem concluiu e quando, e a próxima vence em 90 dias. */
export function useCompleteAccessReview(reviewId: string) {
  const refresh = useRefreshAfter();
  return useMutation({
    mutationFn: () =>
      api.post(`${PATH}/${encodeURIComponent(reviewId)}/complete`, undefined, accessReviewSchema),
    onSuccess: (review) => refresh(review),
  });
}
