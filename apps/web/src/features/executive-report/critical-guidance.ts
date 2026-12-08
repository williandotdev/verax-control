import { useQuery } from '@tanstack/react-query';
import {
  type CriticalGuidanceSummary,
  criticalGuidanceSummarySchema,
  type ExecutiveReport,
} from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** O nó de antes do prazo dos críticos responde 404: o relatório sai sem a seção. */
async function summaryOrNull(from: string, to: string): Promise<CriticalGuidanceSummary | null> {
  try {
    return await api.get(
      `/v1/incidents/guidance-summary?${new URLSearchParams({ from, to }).toString()}`,
      criticalGuidanceSummarySchema,
    );
  } catch (error) {
    if (error instanceof ApiRequestError && (error.status === 404 || error.status === 403)) return null;
    throw error;
  }
}

/**
 * O prazo dos críticos no período (`GET /v1/incidents/guidance-summary`, do prazo do incidente crítico): os incidentes
 * cujo relógio de 4 horas úteis começou no período. `undefined` enquanto carrega (o "Exportar PDF" espera), `null` sem a
 * rota ou com erro (a seção sai do relatório).
 */
export function useCriticalGuidance(
  report: ExecutiveReport | undefined,
): CriticalGuidanceSummary | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const from = report?.current.from ?? '';
  const to = report?.current.to ?? '';
  const query = useQuery({
    queryKey: ['critical-guidance-summary', scope, from, to],
    queryFn: () => summaryOrNull(from, to),
    enabled: scope !== null && report !== undefined && Date.parse(from) < Date.parse(to),
  });
  return query.isError ? null : query.data;
}

/** A parte dos críticos que recebeu a orientação no prazo, em %, entre os que já fecharam a conta (no prazo ou não). */
export function onTimeShare(summary: CriticalGuidanceSummary): number | null {
  const closed = summary.met + summary.late;
  return closed === 0 ? null : Math.round((summary.met / closed) * 100);
}
