import { useQuery } from '@tanstack/react-query';
import {
  type ExecutiveAlb,
  type ExecutiveAlbAddress,
  executiveAlbSchema,
  type ExecutiveReport,
  WEB_ADDRESS_RETENTION_DAYS,
  type WebReportRoute,
} from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';
import { formatCount } from '@/lib/format';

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

/** O mesmo aviso, curto, para o subtítulo do PDF. */
export const ALB_PARTIAL_SHORT = `Parcial: só os últimos ${WEB_ADDRESS_RETENTION_DAYS} dias ficam guardados.`;

/** Sem requisição no período, não há o que mostrar. */
export function hasAlbTraffic(alb: ExecutiveAlb | null): alb is ExecutiveAlb {
  return alb !== null && alb.totals.requests > 0;
}

/** Os fora do padrão do maior número de requisições para o menor (a API manda pela nota). */
export const sortedOutliers = (alb: ExecutiveAlb): ExecutiveAlbAddress[] =>
  [...alb.outliers].sort((a, b) => b.requests - a.requests || b.score - a.score);

/** Uma linha das barras: o rótulo e as requisições, liberadas e barradas pelo WAF (nessa ordem). */
export interface AlbBarRow {
  key: string;
  name: string;
  values: [number, number];
  valueText: string;
}

const requestsRow = (key: string, name: string, requests: number, blocked: number): AlbBarRow => {
  const held = Math.min(Math.max(blocked, 0), requests);
  return {
    key,
    name,
    values: [requests - held, held],
    valueText: formatCount(requests),
  };
};

/** Os endereços em barras: as requisições de cada um, com a parte barrada pelo WAF. */
export const albAddressRows = (
  rows: readonly ExecutiveAlbAddress[],
): (AlbBarRow & { address: string; country: string })[] =>
  rows.map((row) => ({
    ...requestsRow(row.address, row.address, row.requests, row.blocked),
    address: row.address,
    country: row.country,
  }));

/** As rotas em barras, do mesmo jeito. */
export const albRouteRows = (rows: readonly WebReportRoute[]): AlbBarRow[] =>
  rows.map((row) => requestsRow(row.path, row.path, row.requests, row.blocked));
