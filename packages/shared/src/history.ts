import { z } from 'zod';
import { PLAN_LIMIT_BOUNDS, resolvedPlanSchema } from './plans.js';

/**
 * Histórico do plano nas telas (fase 2, PR-20). O banco do nó guarda achados, incidentes e postura pelo histórico do
 * plano (`historyDays`: 90 dias no Essencial, 365 no Profissional, sem limite no Interno), e o expurgo diário (PR-19)
 * tira o que passou dele. Os filtros de período de achados, auditoria e relatórios alcançam no máximo esse histórico:
 * a API recusa (400) o período mais longo, e o painel só oferece os que cabem.
 */

/** Dias de cada período dos filtros. `12m` são 365 dias, o histórico do Profissional. */
export const HISTORY_PERIOD_DAYS = { '24h': 1, '7d': 7, '30d': 30, '90d': 90, '12m': 365 } as const;
export type HistoryPeriod = keyof typeof HISTORY_PERIOD_DAYS;

const DAY_MS = 24 * 60 * 60 * 1000;

/** Início do período que termina em `now`. */
export function historyPeriodStart(period: HistoryPeriod, now: Date): Date {
  return new Date(now.getTime() - HISTORY_PERIOD_DAYS[period] * DAY_MS);
}

/**
 * Histórico que todo plano tem (o piso dos ajustes, 30 dias). O painel oferece só os períodos até ele enquanto não sabe
 * o plano do nó: nunca um período que a API recusaria.
 */
export const MIN_HISTORY_DAYS = PLAN_LIMIT_BOUNDS.historyDays.min;

/** O período cabe no histórico do plano (`null` é sem limite). */
export function periodFitsHistory(period: HistoryPeriod, historyDays: number | null): boolean {
  return historyDays === null || HISTORY_PERIOD_DAYS[period] <= historyDays;
}

/** Os períodos da lista que cabem no histórico, na mesma ordem. */
export function periodsWithinHistory<P extends HistoryPeriod>(
  periods: readonly P[],
  historyDays: number | null,
): P[] {
  return periods.filter((period) => periodFitsHistory(period, historyDays));
}

/** Código da recusa (400) do período mais longo que o histórico do plano. */
export const PERIOD_BEYOND_HISTORY_CODE = 'PERIOD_BEYOND_PLAN_HISTORY';

/** Mensagem da recusa, a mesma na API e na demonstração: diz o histórico do plano e o que fazer. */
export function periodBeyondHistoryMessage(historyDays: number): string {
  return `Seu plano guarda ${historyDays} dias de histórico. Escolha um período menor ou fale com a Verax para ampliar.`;
}

/**
 * Por quanto tempo ficam as amostras mascaradas e as indicações dos arquivos na evidência dos ataques web
 * (`FindingEvidence`, o expurgo diário); as contagens seguem o histórico do plano. O nome é de antes de 04/12/2026, quando
 * o detalhe do achado relia o evento no índice do Wazuh por 30 dias: desde então, a Verax nunca guarda o log bruto, o
 * evento do alerta fica reduzido e mascarado no próprio achado (`Finding.alertEvent`), e o índice é só a fila de passagem
 * da sincronização (7 dias, `infra/wazuh/scripts/configure-indexer.sh`).
 */
export const RAW_EVENT_RETENTION_DAYS = 30;

/**
 * `GET /v1/plan/history`: o histórico do plano do nó, o mesmo para toda sessão. Todos os papéis leem (os filtros de
 * período de achados e relatórios são de todos); o resto do plano e o uso continuam só no `GET /v1/plan`.
 */
export const planHistorySchema = z.strictObject({
  historyDays: resolvedPlanSchema.shape.limits.shape.historyDays,
});
export type PlanHistory = z.infer<typeof planHistorySchema>;

/**
 * Intervalo personalizado dos filtros (tela Detecções): o começo e o fim, em ISO com `Z`. O painel manda o começo do
 * primeiro dia e o fim do último, no fuso de quem escolheu. Vale no lugar do período, nunca junto.
 */
export const customRangeShape = {
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
};

/** O intervalo mais longo: o histórico do Profissional (365 dias). */
export const CUSTOM_RANGE_MAX_DAYS = 365;

/** Confere o intervalo: as duas pontas juntas, o começo antes do fim, no máximo 365 dias e sem período junto. */
export function checkCustomRange(
  value: { period?: unknown; from?: string | undefined; to?: string | undefined },
  ctx: z.RefinementCtx,
): void {
  if ((value.from === undefined) !== (value.to === undefined)) {
    ctx.addIssue({ code: 'custom', message: 'informe o começo e o fim do intervalo', path: ['from'] });
    return;
  }
  if (value.from === undefined || value.to === undefined) return;
  const from = Date.parse(value.from);
  const to = Date.parse(value.to);
  if (from > to) {
    ctx.addIssue({ code: 'custom', message: 'o começo do intervalo vem depois do fim', path: ['from'] });
  }
  if (to - from > CUSTOM_RANGE_MAX_DAYS * DAY_MS) {
    ctx.addIssue({
      code: 'custom',
      message: `intervalo de no máximo ${CUSTOM_RANGE_MAX_DAYS} dias`,
      path: ['from'],
    });
  }
  if (value.period !== undefined) {
    ctx.addIssue({
      code: 'custom',
      message: 'escolha um período ou um intervalo, não os dois',
      path: ['period'],
    });
  }
}

/**
 * O começo do intervalo cabe no histórico do plano (`null` é sem limite). Um dia de folga: o começo do dia escolhido
 * no painel, no fuso de quem escolheu, pode cair um pouco antes do início exato do histórico.
 */
export function rangeFitsHistory(from: Date, historyDays: number | null, now: Date): boolean {
  return historyDays === null || from.getTime() >= now.getTime() - (historyDays + 1) * DAY_MS;
}
