import { useQuery } from '@tanstack/react-query';
import {
  type ExecutiveAlb,
  executiveAlbSchema,
  type ExecutiveReport,
  WEB_ADDRESS_RETENTION_DAYS,
} from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** Sem os logs do balanceador no nó (ou o nó de antes), 404: o relatório sai sem a seção. */
async function albOrNull(kind: string, start: string): Promise<ExecutiveAlb | null> {
  try {
    return await api.get(
      `/v1/reports/executive/alb?${new URLSearchParams({ kind, start }).toString()}`,
      executiveAlbSchema,
    );
  } catch (error) {
    if (error instanceof ApiRequestError && (error.status === 404 || error.status === 403)) return null;
    throw error;
  }
}

/**
 * O load balancer no período (`GET /v1/reports/executive/alb`). `undefined` enquanto carrega (o "Exportar PDF" espera),
 * `null` sem a rota, sem os logs do balanceador ou com erro (a seção sai do relatório).
 */
export function useExecutiveAlb(report: ExecutiveReport | undefined): ExecutiveAlb | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const kind = report?.kind ?? 'month';
  const start = report?.start ?? '';
  const query = useQuery({
    queryKey: ['report', scope, 'executive-alb', kind, start],
    queryFn: () => albOrNull(kind, start),
    enabled: scope !== null && report !== undefined,
  });
  return query.isError ? null : query.data;
}

/** O período começa antes dos 35 dias que o agregado por endereço fica guardado. */
export const ALB_PARTIAL_NOTE = `O tráfego por endereço fica guardado por ${WEB_ADDRESS_RETENTION_DAYS} dias: os números cobrem só a parte do período que ainda está guardada.`;

/** Sem requisição no período, não há o que mostrar. */
export function hasAlbTraffic(alb: ExecutiveAlb | null): alb is ExecutiveAlb {
  return alb !== null && alb.totals.requests > 0;
}
