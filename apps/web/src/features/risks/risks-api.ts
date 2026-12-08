import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type MaturityAssessmentCreate,
  maturityAssessmentSchema,
  maturityHistorySchema,
  type RiskCommentCreate,
  riskCommentListSchema,
  riskCommentSchema,
  type RiskCreate,
  riskListSchema,
  type RiskReviewCreate,
  riskReviewListSchema,
  riskReviewSchema,
  riskSchema,
  riskSuggestionListSchema,
  type RiskUpdate,
} from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * O mapa de riscos, a revisão trimestral e o diagnóstico de maturidade do cliente da sessão. Toda escrita relê o que
 * mudou; a troca de cliente da sessão já descarta o cache inteiro.
 */

const RISKS = ['risks'] as const;
const REVIEWS = ['risk-reviews'] as const;
const SUGGESTIONS = ['risk-suggestions'] as const;
const MATURITY = ['maturity-assessments'] as const;

/**
 * O nó ainda numa versão sem o mapa de riscos responde 404 (o painel é publicado antes de o nó do cliente ser atualizado):
 * não é erro para mostrar, é "ainda não disponível".
 */
export const isRiskMapUnavailable = (error: unknown): boolean =>
  error instanceof ApiRequestError && error.status === 404;

export const useRisks = (enabled: boolean) =>
  useQuery({ queryKey: RISKS, queryFn: () => api.get('/v1/risks', riskListSchema), enabled });

export const useRiskSuggestions = (enabled: boolean) =>
  useQuery({
    queryKey: SUGGESTIONS,
    queryFn: () => api.get('/v1/risks/suggestions', riskSuggestionListSchema),
    enabled,
  });

export const useRiskReviews = (enabled: boolean) =>
  useQuery({ queryKey: REVIEWS, queryFn: () => api.get('/v1/risk-reviews', riskReviewListSchema), enabled });

export const useRiskComments = (id: string | null) =>
  useQuery({
    queryKey: ['risk-comments', id],
    queryFn: () => api.get(`/v1/risks/${encodeURIComponent(id ?? '')}/comments`, riskCommentListSchema),
    enabled: id !== null,
  });

export const useMaturityHistory = (enabled: boolean) =>
  useQuery({
    queryKey: MATURITY,
    queryFn: () => api.get('/v1/maturity-assessments', maturityHistorySchema),
    enabled,
  });

function useWrite<TInput, TOutput>(
  keys: readonly (readonly string[])[],
  write: (input: TInput) => Promise<TOutput>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: write,
    onSuccess: () => {
      for (const key of keys) void queryClient.invalidateQueries({ queryKey: [...key] });
    },
  });
}

export const useCreateRisk = () =>
  useWrite([RISKS, SUGGESTIONS, REVIEWS], (input: RiskCreate) => api.post('/v1/risks', input, riskSchema));

export const useUpdateRisk = (id: string) =>
  useWrite([RISKS], (input: RiskUpdate) =>
    api.patch(`/v1/risks/${encodeURIComponent(id)}`, input, riskSchema),
  );

export const useCommentRisk = (id: string) =>
  useWrite([RISKS, ['risk-comments', id]], (input: RiskCommentCreate) =>
    api.post(`/v1/risks/${encodeURIComponent(id)}/comments`, input, riskCommentSchema),
  );

export const useCreateReview = () =>
  useWrite([REVIEWS], (input: RiskReviewCreate) => api.post('/v1/risk-reviews', input, riskReviewSchema));

export const useCreateAssessment = () =>
  useWrite([MATURITY], (input: MaturityAssessmentCreate) =>
    api.post('/v1/maturity-assessments', input, maturityAssessmentSchema),
  );
