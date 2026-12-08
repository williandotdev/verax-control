import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  paginatedSchema,
  postureAcceptancesSchema,
  type RemediationActionCreate,
  remediationActionDetailSchema,
  type RemediationActionListQuery,
  remediationActionSchema,
  type RemediationActionUpdate,
  remediationAssigneeListSchema,
  remediationPlanSchema,
  type RemediationStatusUpdate,
  type RiskAcceptanceCreate,
  type RiskAcceptanceListQuery,
  riskAcceptanceSchema,
} from '@verax/shared';
import { toSearch } from '@/features/detections/detections-api';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

const actionsSchema = paginatedSchema(remediationActionSchema);
const acceptancesSchema = paginatedSchema(riskAcceptanceSchema);

/** O nó de antes do plano de correções responde 404: a tela diz que ele chega com a versão nova. */
async function orNull<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404) return null;
    throw error;
  }
}

type ListQuery = Partial<RemediationActionListQuery>;

/** As ações de correção (`GET /v1/remediation-actions`). */
export function useRemediationActions(query: ListQuery, enabled = true) {
  return useQuery({
    queryKey: ['remediation-actions', query],
    queryFn: () => orNull(api.get(`/v1/remediation-actions?${toSearch(query)}`, actionsSchema)),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** Uma ação com o histórico (`GET /v1/remediation-actions/:id`). */
export function useRemediationAction(id: string | null) {
  return useQuery({
    queryKey: ['remediation-action', id],
    queryFn: () =>
      api.get(`/v1/remediation-actions/${encodeURIComponent(id ?? '')}`, remediationActionDetailSchema),
    enabled: id !== null,
  });
}

/** O plano de 12 meses (`GET /v1/remediation-plan`). */
export function useRemediationPlan(enabled = true) {
  return useQuery({
    queryKey: ['remediation-plan'],
    queryFn: () => orNull(api.get('/v1/remediation-plan', remediationPlanSchema)),
    enabled,
  });
}

/** Quem pode ser responsável (`GET /v1/remediation-actions/assignees`). */
export function useRemediationAssignees(enabled: boolean) {
  return useQuery({
    queryKey: ['remediation-assignees'],
    queryFn: () => api.get('/v1/remediation-actions/assignees', remediationAssigneeListSchema),
    enabled,
  });
}

/** Os aceites de risco (`GET /v1/risk-acceptances`). */
export function useRiskAcceptances(query: Partial<RiskAcceptanceListQuery>, enabled = true) {
  return useQuery({
    queryKey: ['risk-acceptances', query],
    queryFn: () => orNull(api.get(`/v1/risk-acceptances?${toSearch(query)}`, acceptancesSchema)),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** Os achados da postura aceitos na última varredura (`GET /v1/risk-acceptances/posture`). */
export function usePostureAcceptances(enabled: boolean) {
  return useQuery({
    queryKey: ['risk-acceptances', 'posture'],
    queryFn: () => orNull(api.get('/v1/risk-acceptances/posture', postureAcceptancesSchema)),
    enabled,
  });
}

function useInvalidateRemediation() {
  const client = useQueryClient();
  return () =>
    Promise.all([
      client.invalidateQueries({ queryKey: ['remediation-actions'] }),
      client.invalidateQueries({ queryKey: ['remediation-action'] }),
      client.invalidateQueries({ queryKey: ['remediation-plan'] }),
      client.invalidateQueries({ queryKey: ['risk-acceptances'] }),
    ]);
}

export function useCreateRemediationAction() {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (body: RemediationActionCreate) =>
      api.post('/v1/remediation-actions', body, remediationActionSchema),
    onSuccess: () => invalidate(),
  });
}

export function useUpdateRemediationAction(id: string) {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (body: RemediationActionUpdate) =>
      api.patch(`/v1/remediation-actions/${encodeURIComponent(id)}`, body, remediationActionSchema),
    onSuccess: () => invalidate(),
  });
}

export function useAssignRemediationAction(id: string) {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (assigneeId: string | null) =>
      api.post(
        `/v1/remediation-actions/${encodeURIComponent(id)}/assignee`,
        { assigneeId },
        remediationActionSchema,
      ),
    onSuccess: () => invalidate(),
  });
}

export function useRemediationStatus(id: string) {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (body: RemediationStatusUpdate) =>
      api.post(`/v1/remediation-actions/${encodeURIComponent(id)}/status`, body, remediationActionSchema),
    onSuccess: () => invalidate(),
  });
}

export function useAcceptRisk() {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (body: RiskAcceptanceCreate) => api.post('/v1/risk-acceptances', body, riskAcceptanceSchema),
    onSuccess: () => invalidate(),
  });
}

export function useRevokeRiskAcceptance() {
  const invalidate = useInvalidateRemediation();
  return useMutation({
    mutationFn: (id: string) =>
      api.post(`/v1/risk-acceptances/${encodeURIComponent(id)}/revoke`, {}, riskAcceptanceSchema),
    onSuccess: () => invalidate(),
  });
}
