import { useQueries } from '@tanstack/react-query';
import {
  type ExecutiveReport,
  type RemediationAction,
  type RemediationSummary,
  remediationSummarySchema,
  type RiskAcceptance,
} from '@verax/shared';
import { useMe } from '@/features/session/session';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * O plano de correções no relatório executivo (`GET /v1/remediation-summary?month=`, do plano de correções). O resumo da
 * API é por mês; a semana pede o mês em que começa e, se virar o mês, o seguinte, e fica só com as feitas dentro dela.
 */
export interface PeriodRemediation {
  /** A data de referência (`AAAA-MM-DD`): o fim do mês, ou hoje no mês corrente. */
  asOf: string;
  /** Abertas hoje, de qualquer mês. */
  open: number;
  done: { count: number; items: RemediationAction[] };
  overdue: { count: number; items: RemediationAction[] };
  upcoming: { count: number; items: RemediationAction[] };
  acceptances: { count: number; items: RiskAcceptance[] };
}

/** Os meses (`AAAA-MM`) que o período toca: o do primeiro dia e o do último. */
export function reportMonths(report: Pick<ExecutiveReport, 'start' | 'end'>): string[] {
  const first = report.start.slice(0, 7);
  const last = report.end.slice(0, 7);
  return first === last ? [first] : [first, last];
}

/**
 * Junta os resumos dos meses do período. O mês usa o resumo como vem; a semana conta só as ações feitas entre o
 * primeiro e o último instante dela. Atrasadas, próximas e aceites em vigor são os do último mês (a referência mais nova).
 */
export function periodRemediation(
  report: Pick<ExecutiveReport, 'kind' | 'current'>,
  summaries: readonly RemediationSummary[],
): PeriodRemediation | null {
  const latest = summaries.at(-1);
  if (!latest) return null;
  let done = latest.done;
  if (report.kind === 'week') {
    const from = Date.parse(report.current.from);
    const to = Date.parse(report.current.to);
    const seen = new Set<string>();
    const items = summaries
      .flatMap((summary) => summary.done.items)
      .filter((action) => {
        if (seen.has(action.id) || action.completedAt === null) return false;
        seen.add(action.id);
        const at = Date.parse(action.completedAt);
        return at >= from && at <= to;
      });
    done = { count: items.length, items };
  }
  return {
    asOf: latest.asOf,
    open: latest.open,
    done,
    overdue: latest.overdue,
    upcoming: latest.upcoming,
    acceptances: latest.acceptances,
  };
}

/** Sem nada feito, atrasado, próximo ou aberto, a seção do plano não entra. */
export function hasRemediationPlan(plan: PeriodRemediation | null): plan is PeriodRemediation {
  return plan !== null && plan.done.count + plan.overdue.count + plan.upcoming.count + plan.open > 0;
}

/** O nó de antes do plano de correções responde 404: o relatório sai sem a seção. */
async function summaryOrNull(month: string): Promise<RemediationSummary | null> {
  try {
    return await api.get(
      `/v1/remediation-summary?${new URLSearchParams({ month }).toString()}`,
      remediationSummarySchema,
    );
  } catch (error) {
    if (error instanceof ApiRequestError && (error.status === 404 || error.status === 403)) return null;
    throw error;
  }
}

/**
 * O plano de correções do período: `undefined` enquanto carrega (o "Exportar PDF" espera), `null` sem a rota ou com erro
 * (a seção sai do relatório).
 */
export function usePeriodRemediation(
  report: ExecutiveReport | undefined,
): PeriodRemediation | null | undefined {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const months = report ? reportMonths(report) : [];
  const results = useQueries({
    queries: months.map((month) => ({
      queryKey: ['remediation-summary', scope, month],
      queryFn: () => summaryOrNull(month),
      enabled: scope !== null,
    })),
  });
  if (!report) return undefined;
  if (results.some((result) => result.isError || result.data === null)) return null;
  if (results.some((result) => result.data === undefined)) return undefined;
  return periodRemediation(
    report,
    results.map((result) => result.data as RemediationSummary),
  );
}
