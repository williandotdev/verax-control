import { FINDING_SEVERITIES, type FindingStatus, type SummaryReport } from '@verax/shared';
import { INK_RAMP } from '@/components/charts/chart-utils';
import { LineChart } from '@/components/charts/line-chart';
import { PieChart } from '@/components/charts/pie-chart';
import { SEVERITY_MARKS, SEVERITY_STYLES } from '@/design/severity';
import { FINDING_STATUS_LABELS } from '@/features/findings/labels';
import { BarList } from './bar-list';
import { dailyInPeriod, hasPeriodAlerts, statusRows, topSources } from './period-reports';

const ALERTS = { one: 'alerta', many: 'alertas' };
/** Os gráficos ficam sobre a superfície dos cartões: é contra ela que as cores foram validadas. */
const CHART_FRAME = 'rounded-field border bg-surface p-3';
/** Status na pizza: a rampa de tinta, do "novo" (mais tinta, mais atenção pendente) ao resolvido. Status não é severidade. */
const STATUS_TONES: Readonly<Record<FindingStatus, (typeof INK_RAMP)[number]>> = {
  new: INK_RAMP[0],
  investigating: INK_RAMP[1],
  legitimate: INK_RAMP[2],
  resolved: INK_RAMP[3],
};

/**
 * Os alertas do período em gráficos, no "Resumo em números" (08/12/2026: o Resumo que era uma aba de Detecções): por dia e
 * severidade, por status e as fontes que mais geraram. Sem a rota (ou sem alerta), nada.
 */
export function PeriodAlertsCharts({
  summary,
  start,
  end,
}: {
  summary: SummaryReport | null;
  /** O primeiro e o último dia do período (São Paulo). */
  start: string;
  end: string;
}) {
  if (!hasPeriodAlerts(summary)) return null;
  const sources = topSources(summary, 10);
  return (
    <div className="space-y-6">
      <LineChart
        title="Alertas por dia"
        className={CHART_FRAME}
        rows={dailyInPeriod(summary.daily, start, end)}
        unit={ALERTS}
        empty="Nenhum alerta no período."
        series={FINDING_SEVERITIES.map((severity) => ({
          key: severity,
          label: SEVERITY_STYLES[severity].label,
          icon: SEVERITY_STYLES[severity].icon,
          iconClass: SEVERITY_STYLES[severity].tone,
          ...SEVERITY_MARKS[severity],
        }))}
      />
      <div className="grid gap-x-8 gap-y-6 lg:grid-cols-2">
        <PieChart
          title="Alertas por status"
          className={CHART_FRAME}
          unit={ALERTS}
          columns={{ category: 'Status', value: 'Alertas' }}
          empty="Nenhum alerta no período."
          slices={statusRows(summary).map((row) => ({
            key: row.status,
            label: FINDING_STATUS_LABELS[row.status].label,
            icon: FINDING_STATUS_LABELS[row.status].icon,
            value: row.count,
            ...STATUS_TONES[row.status],
          }))}
        />
        <BarList
          title={sources.length > 1 ? `As ${sources.length} fontes com mais alertas` : 'Alertas por fonte'}
          series={[{ key: 'alerts', label: 'Alertas', tone: 'strong' }]}
          rows={sources.map((source) => ({
            key: source.label,
            name: source.label,
            label: source.label,
            values: [source.count],
          }))}
        />
      </div>
    </div>
  );
}
