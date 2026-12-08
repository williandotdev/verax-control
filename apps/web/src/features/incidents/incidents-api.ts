import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  awaitingGuidanceSchema,
  incidentAssigneesSchema,
  incidentGuidanceItemSchema,
  incidentGuidanceListSchema,
  type IncidentGuidanceItem,
  type IncidentCreate,
  type IncidentDetail,
  incidentDetailSchema,
  incidentEventSchema,
  incidentHistorySchema,
  incidentSchema,
  type IncidentUpdate,
  MAX_PAGE_SIZE,
  paginatedSchema,
} from '@verax/shared';
import { invalidateCases } from '@/features/cases/cases-api';
import { api } from '@/lib/api';

export function useIncident(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ['incident', id],
    queryFn: () => api.get(`/v1/incidents/${encodeURIComponent(id)}`, incidentDetailSchema),
    enabled,
  });
}

export function useIncidentAssignees(enabled: boolean) {
  return useQuery({
    queryKey: ['incident-assignees'],
    queryFn: () => api.get('/v1/incidents/assignees', incidentAssigneesSchema),
    enabled,
    select: (response) => response.items,
    staleTime: 5 * 60_000,
  });
}

/** Status e responsável (T5.7); a API audita. O detalhe devolvido entra na tela na hora. Concluir pede a observação. */
export function useUpdateIncident(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (update: IncidentUpdate) =>
      api.patch(`/v1/incidents/${encodeURIComponent(id)}`, update, incidentDetailSchema),
    onSuccess: (detail) => {
      queryClient.setQueryData(['incident', id], detail);
      void queryClient.invalidateQueries({ queryKey: ['incident-history', id] });
      void queryClient.invalidateQueries({ queryKey: ['incidents'] });
      void queryClient.invalidateQueries({ queryKey: ['detections'] });
      // O resumo da tela Detecções conta os incidentes abertos e os sem responsável.
      void queryClient.invalidateQueries({ queryKey: ['tower'] });
    },
  });
}

/**
 * O histórico do incidente (rota própria, 08/12/2026): o que aconteceu nele, com os comentários e a conclusão. Num nó de
 * antes a rota não existe (404): a tela avisa no lugar do histórico, sem nova tentativa.
 */
export function useIncidentHistory(id: string) {
  return useQuery({
    queryKey: ['incident-history', id],
    queryFn: () => api.get(`/v1/incidents/${encodeURIComponent(id)}/history`, incidentHistorySchema),
    retry: false,
  });
}

/** Comenta o incidente aberto ou em análise; a API audita. O histórico recarrega com o comentário. */
export function useAddIncidentComment(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: string) =>
      api.post(`/v1/incidents/${encodeURIComponent(id)}/comments`, { body }, incidentEventSchema),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['incident-history', id] });
    },
  });
}

/**
 * Os prazos de orientação dos incidentes dados (rota própria, 08/12/2026), por incidente. Num nó de antes a rota não
 * existe: a recusa só deixa o prazo de fora (sem nova tentativa e sem erro na tela).
 */
export function useIncidentGuidance(ids: readonly string[]) {
  const sorted = [...ids].sort();
  return useQuery({
    queryKey: ['incidents', 'guidance', sorted.join(',')],
    queryFn: () =>
      api.get(
        `/v1/incidents/guidance?ids=${sorted.map(encodeURIComponent).join(',')}`,
        incidentGuidanceListSchema,
      ),
    enabled: sorted.length > 0,
    retry: false,
    select: (response) => new Map(response.items.map((item) => [item.incidentId, item])),
  });
}

/** "Registrar orientação" no incidente crítico (só a equipe da Verax); a API audita. O relógio do prazo para. */
export function useRegisterGuidance(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (note: string): Promise<IncidentGuidanceItem> =>
      api.post(`/v1/incidents/${encodeURIComponent(id)}/guidance`, { note }, incidentGuidanceItemSchema),
    onSuccess: () => {
      // Os prazos da lista e do detalhe, a fila da Verax e o histórico (a orientação entra nele).
      void queryClient.invalidateQueries({ queryKey: ['incidents'] });
      void queryClient.invalidateQueries({ queryKey: ['incident-history', id] });
    },
  });
}

/** Depois de promover, anexar ou remover: as listas, o alerta e o incidente mudam, e a Torre conta de novo. */
function useRefreshAfterMembership() {
  const queryClient = useQueryClient();
  return (detail: IncidentDetail) => {
    queryClient.setQueryData(['incident', detail.id], detail);
    for (const key of [
      'incidents',
      'incident-history',
      'detections',
      'findings',
      'finding',
      'related-findings',
      'tower',
    ]) {
      void queryClient.invalidateQueries({ queryKey: [key] });
    }
    invalidateCases(queryClient);
  };
}

/** Promove alertas a um incidente novo (`POST /v1/incidents`); a API audita e avisa por e-mail. */
export function useCreateIncident() {
  const refresh = useRefreshAfterMembership();
  return useMutation({
    mutationFn: (input: IncidentCreate) => api.post('/v1/incidents', input, incidentDetailSchema),
    onSuccess: refresh,
  });
}

/** Anexa alertas a um incidente que não está resolvido. */
export function useAttachFindings() {
  const refresh = useRefreshAfterMembership();
  return useMutation({
    mutationFn: ({ incidentId, findingIds }: { incidentId: string; findingIds: string[] }) =>
      api.post(
        `/v1/incidents/${encodeURIComponent(incidentId)}/findings`,
        { findingIds },
        incidentDetailSchema,
      ),
    onSuccess: refresh,
  });
}

/** Tira um alerta do incidente: ele volta para a lista de alertas a validar. */
export function useDetachFinding(incidentId: string) {
  const refresh = useRefreshAfterMembership();
  return useMutation({
    mutationFn: (findingId: string) =>
      api.delete(
        `/v1/incidents/${encodeURIComponent(incidentId)}/findings/${encodeURIComponent(findingId)}`,
        incidentDetailSchema,
      ),
    onSuccess: refresh,
  });
}

const incidentPageSchema = paginatedSchema(incidentSchema);

/** Os incidentes que ainda recebem alertas (abertos e em análise), os de maior nota primeiro, até 100 de cada. */
export function useOpenIncidents(enabled: boolean) {
  return useQuery({
    queryKey: ['incidents', 'not-resolved'],
    queryFn: async () => {
      const pages = await Promise.all(
        (['open', 'investigating'] as const).map((status) =>
          api.get(`/v1/incidents?status=${status}&pageSize=${MAX_PAGE_SIZE}`, incidentPageSchema),
        ),
      );
      return pages
        .flatMap((page) => page.items)
        .sort((a, b) => b.riskScore - a.riskScore || b.lastSeenAt.localeCompare(a.lastSeenAt));
    },
    enabled,
  });
}

/** Os críticos aguardando a orientação da Verax, do prazo mais próximo ao mais distante (até 100). */
export function useAwaitingGuidance(enabled: boolean) {
  return useQuery({
    queryKey: ['incidents', 'guidance-awaiting'],
    queryFn: () => api.get('/v1/incidents/guidance/awaiting', awaitingGuidanceSchema),
    enabled,
    retry: false,
    refetchInterval: 60_000,
  });
}
