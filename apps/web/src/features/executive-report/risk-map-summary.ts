import { useQuery } from '@tanstack/react-query';
import { type RiskMapSummary, riskMapSummarySchema } from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/** O nó de antes do mapa de riscos responde 404: o relatório sai sem a seção. */
async function summaryOrNull(): Promise<RiskMapSummary | null> {
  try {
    return await api.get('/v1/risk-map/summary', riskMapSummarySchema);
  } catch (error) {
    if (error instanceof ApiRequestError && (error.status === 404 || error.status === 403)) return null;
    throw error;
  }
}

/**
 * A maturidade (NIST CSF 2.0) e o mapa de riscos no relatório executivo (`GET /v1/risk-map/summary`, do mapa de riscos).
 * É a situação de hoje, não a do período: o diagnóstico mais recente e os riscos em aberto. `undefined` enquanto carrega
 * (o "Exportar PDF" espera), `null` sem a rota ou com erro (a seção sai do relatório).
 */
export function useRiskMapSummary(enabled: boolean): RiskMapSummary | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const query = useQuery({
    queryKey: ['risk-map-summary', scope],
    queryFn: summaryOrNull,
    enabled: enabled && scope !== null,
  });
  return query.isError ? null : query.data;
}

/** "2,4" (uma casa, vírgula). */
export function formatMaturity(score: number): string {
  return score.toLocaleString('pt-BR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
}
