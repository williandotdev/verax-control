import { useQuery } from '@tanstack/react-query';
import { type ExecutivePeriodKind, executiveReportSchema } from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';

/** O relatório executivo do cliente da sessão: a semana ou o mês que começa em `start`. */
export function useExecutiveReport(kind: ExecutivePeriodKind, start: string, enabled: boolean) {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  return useQuery({
    queryKey: ['report', scope, 'executive', kind, start],
    queryFn: () =>
      api.get(
        `/v1/reports/executive?${new URLSearchParams({ kind, start }).toString()}`,
        executiveReportSchema,
      ),
    enabled: enabled && scope !== null,
  });
}
