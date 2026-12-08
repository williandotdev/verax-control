import {
  type DetectionCoverage,
  type ExecutivePeriod,
  type ExecutivePeriodKind,
  type ExecutiveReport,
  executivePeriodLabel,
  MITRE_TACTICS,
  periodOverPeriod,
  type PostureOverview,
  previousPeriodStart,
} from '@verax/shared';
import type { ScorePoint } from '@/components/security/score-trend';
import { formatDuration } from '@/lib/format';

/**
 * As contas do relatório executivo que não vêm da rota dele: a postura (`/v1/posture`) e a cobertura de detecção
 * (`/v1/detection-coverage`), recortadas para o período. Funções puras: a tela e o PDF mostram os mesmos números.
 */

export const KIND_WORDS: Readonly<
  Record<ExecutivePeriodKind, { label: string; noun: string; article: string; previous: string }>
> = {
  month: { label: 'Mensal', noun: 'mês', article: 'o', previous: 'o mês anterior' },
  week: { label: 'Semanal', noun: 'semana', article: 'a', previous: 'a semana anterior' },
};

/** "Novembro de 2026" ou "Semana de 23/11 a 29/11/2026". */
export function periodTitle(kind: ExecutivePeriodKind, start: string): string {
  const label = executivePeriodLabel(kind, start);
  return kind === 'month' ? label.charAt(0).toUpperCase() + label.slice(1) : `Semana de ${label}`;
}

/** O nome curto do período anterior, para a comparação: "outubro" ou "a semana de 16/11". */
export function previousName(kind: ExecutivePeriodKind, start: string): string {
  const previous = previousPeriodStart(kind, start);
  if (kind === 'month') return executivePeriodLabel('month', previous).split(' de ')[0] ?? previous;
  return `a semana de ${previous.slice(8, 10)}/${previous.slice(5, 7)}`;
}

/**
 * A comparação de um número com o período anterior, em uma linha curta: "12% a mais que em outubro", "igual a outubro".
 * Sem período anterior (fora do histórico) ou com o anterior zerado, diz só o número de antes.
 */
export function comparisonLine(
  current: number,
  previous: number | null | undefined,
  kind: ExecutivePeriodKind,
  start: string,
): string {
  const name = previousName(kind, start);
  const where = kind === 'month' ? `em ${name}` : `n${name}`;
  if (previous === null || previous === undefined) return 'Sem o período anterior para comparar';
  const change = periodOverPeriod(current, previous);
  if (change === null) return current === 0 ? `Nenhum também ${where}` : `Nenhum ${where}`;
  if (change === 0) return kind === 'month' ? `Igual a ${name}` : `Igual ${name.replace(/^a /, 'à ')}`;
  return `${Math.abs(change)}% a ${change > 0 ? 'mais' : 'menos'} que ${where}`;
}

/** O tempo até tratar do período: a mediana dos casos, quando há; senão, a média até a primeira triagem do alerta. */
export function minutesToTreat(period: ExecutivePeriod): number | null {
  return period.cases?.medianMinutesToTreat ?? period.meanTimeToTriageMinutes;
}

export const formatMinutes = (minutes: number | null): string =>
  minutes === null ? '—' : formatDuration(minutes * 60);

export interface PeriodPosture {
  /** A nota no último dia do período com varredura. */
  score: number;
  /** A diferença entre o último e o primeiro dia do período (pontos); null com um dia só. */
  change: number | null;
  points: ScorePoint[];
  warningBelow: number;
}

/**
 * A nota de postura no período: por dia, a média das contas com varredura naquele dia (a nota de uma conta só é a dela). O
 * último dia do período dá a nota; o primeiro, a tendência. Sem varredura no período, null (a seção não entra).
 */
export function periodPosture(
  overview: PostureOverview | undefined,
  start: string,
  end: string,
): PeriodPosture | null {
  if (!overview) return null;
  const byDate = new Map<string, number[]>();
  for (const account of overview.accounts) {
    for (const point of account.history) {
      if (point.date < start || point.date > end) continue;
      byDate.set(point.date, [...(byDate.get(point.date) ?? []), point.score]);
    }
  }
  const points = [...byDate]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, scores]) => ({
      date,
      score: Math.round(scores.reduce((sum, value) => sum + value, 0) / scores.length),
    }));
  const first = points[0];
  const last = points.at(-1);
  if (first === undefined || last === undefined) return null;
  return {
    score: last.score,
    change: points.length > 1 ? last.score - first.score : null,
    points,
    warningBelow: overview.warningBelow,
  };
}

export interface PeriodCoverage {
  tacticsCovered: number;
  tacticsTotal: number;
  techniques: number;
  activeScenarios: number;
  needsSource: number;
}

/** A cobertura de detecção de hoje (o que o produto sabe detectar neste cliente). Sem o catálogo, null. */
export function periodCoverage(coverage: DetectionCoverage | undefined): PeriodCoverage | null {
  if (!coverage?.catalog.available) return null;
  const standard = coverage.scenarios.filter((scenario) => !scenario.perCustomer);
  return {
    tacticsCovered: coverage.mitre.filter((tactic) => tactic.techniques.length > 0 || tactic.customRules > 0)
      .length,
    tacticsTotal: MITRE_TACTICS.length,
    techniques: new Set(coverage.mitre.flatMap((tactic) => tactic.techniques)).size,
    activeScenarios: standard.filter((scenario) => scenario.situation === 'active').length,
    needsSource: standard.filter((scenario) => scenario.situation === 'needs_source').length,
  };
}

/** As táticas do ATT&CK com alerta no período, da mais vista para a menos (até `limit`). */
export function topTactics(report: ExecutiveReport, limit = 5): ExecutiveReport['mitre'] {
  return report.mitre
    .filter((tactic) => tactic.findings > 0)
    .sort((a, b) => b.findings - a.findings || a.name.localeCompare(b.name))
    .slice(0, limit);
}
