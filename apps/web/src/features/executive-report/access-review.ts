import { useQuery } from '@tanstack/react-query';
import { type AccessReviewStatusView, accessReviewStatusSchema, hasPermission } from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** O nó de antes da revisão de acessos responde 404; quem não administra o cliente, 403: a seção sai do relatório. */
async function statusOrNull(): Promise<AccessReviewStatusView | null> {
  try {
    return await api.get('/v1/access-reviews/status', accessReviewStatusSchema);
  } catch (error) {
    if (error instanceof ApiRequestError && (error.status === 404 || error.status === 403)) return null;
    throw error;
  }
}

/**
 * A revisão trimestral de acessos privilegiados (`GET /v1/access-reviews/status`, da revisão de acessos): a situação de
 * hoje. `undefined` enquanto carrega (o "Exportar PDF" espera), `null` sem a rota, sem a permissão ou com erro. Quem não
 * lê os usuários (analista e somente leitura) nem pede: a rota responderia 403 e a seção sairia do mesmo jeito.
 */
export function useAccessReview(enabled: boolean): AccessReviewStatusView | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const allowed = me !== undefined && hasPermission(me.role, 'users:read');
  const query = useQuery({
    queryKey: ['access-review-status', scope],
    queryFn: statusOrNull,
    enabled: enabled && scope !== null && allowed,
  });
  if (me !== undefined && !allowed) return null;
  return query.isError ? null : query.data;
}

/** Sem revisão nenhuma (concluída ou em andamento), a seção não tem o que mostrar. */
export function hasAccessReview(status: AccessReviewStatusView | null): status is AccessReviewStatusView {
  return status !== null && (status.lastCompletedAt !== null || status.inProgress !== null);
}
