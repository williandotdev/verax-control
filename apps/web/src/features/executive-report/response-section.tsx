import type { IncidentsReport } from '@verax/shared';
import { SeverityBadge } from '@/components/security/severity-badge';
import { SEVERITY_STYLES } from '@/design/severity';
import { plural } from '@/lib/format';
import { BarList, type BarSeries } from './bar-list';
import { formatMinutes } from './model';
import { hasResponse, responseBySeverity, topAssignees } from './period-reports';

const SEVERITY_SERIES: readonly BarSeries[] = [
  { key: 'opened', label: 'Abertos', tone: 'strong' },
  { key: 'resolved', label: 'Resolvidos', tone: 'soft' },
];
const ASSIGNEE_SERIES: readonly BarSeries[] = [
  { key: 'open', label: 'Em aberto hoje', tone: 'strong' },
  { key: 'resolved', label: 'Resolvidos no período', tone: 'soft' },
];

/**
 * A resposta a incidentes do período em gráficos (08/12/2026: era uma aba de Detecções): por severidade, os abertos e os
 * resolvidos com o tempo médio até resolver, e os responsáveis com mais incidentes. Sem a rota (ou sem nada), nada.
 */
export function ResponseCharts({ response }: { response: IncidentsReport | null }) {
  if (!hasResponse(response)) return null;
  const assignees = topAssignees(response, 10);
  return (
    <div className="grid gap-x-8 gap-y-6 lg:grid-cols-2">
      <BarList
        title="Por severidade"
        layout="grouped"
        series={SEVERITY_SERIES}
        rows={responseBySeverity(response).map((row) => ({
          key: row.severity,
          name: SEVERITY_STYLES[row.severity].label,
          label: <SeverityBadge severity={row.severity} />,
          values: [row.opened, row.resolved],
          valueText: `${plural(row.opened, 'aberto', 'abertos')} · ${plural(row.resolved, 'resolvido', 'resolvidos')}`,
          detail:
            row.meanTimeToResolveMinutes === null
              ? undefined
              : `Tempo médio até resolver: ${formatMinutes(row.meanTimeToResolveMinutes)}`,
        }))}
      />
      <BarList
        title={
          assignees.length > 1 ? `Os ${assignees.length} responsáveis com mais incidentes` : 'Por responsável'
        }
        series={ASSIGNEE_SERIES}
        empty="Nenhum incidente com responsável."
        rows={assignees.map((row) => ({
          key: row.key,
          name: row.name,
          label: row.name,
          values: [row.open, row.resolved],
          valueText: `${plural(row.open, 'em aberto', 'em aberto')} · ${plural(row.resolved, 'resolvido', 'resolvidos')}`,
        }))}
      />
    </div>
  );
}
