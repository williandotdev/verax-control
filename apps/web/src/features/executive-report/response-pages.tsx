import type { ExecutivePeriodKind, IncidentsReport } from '@verax/shared';
import { SEVERITY_STYLES } from '@/design/severity';
import { plural } from '@/lib/format';
import { RankChart, type RankColumns } from './document-charts';
import { ChartCard, type DocumentPage } from './document-parts';
import { formatMinutes, KIND_WORDS } from './model';
import { hasResponse, responseBySeverity, topAssignees } from './period-reports';

/** Cabem oito responsáveis na altura da página. */
const MAX_ASSIGNEES = 8;
const SEVERITY_COLUMNS: RankColumns = { label: 70, track: 120, value: 34, note: 150 };
const ASSIGNEE_COLUMNS: RankColumns = { label: 120, track: 110, value: 34, note: 160 };

/**
 * A página da resposta a incidentes no PDF (08/12/2026: era uma aba de Detecções), depois da lista dos incidentes: por
 * severidade, os abertos e os resolvidos no período com o tempo médio até resolver, e os responsáveis com mais incidentes.
 * Sem a rota ou sem nada no período, não entra.
 */
export function responsePages(kind: ExecutivePeriodKind, response: IncidentsReport | null): DocumentPage[] {
  if (!hasResponse(response)) return [];
  const words = KIND_WORDS[kind];
  const severities = responseBySeverity(response);
  const resolved = severities.reduce((sum, row) => sum + row.resolved, 0);
  const assignees = topAssignees(response, MAX_ASSIGNEES);
  return [
    {
      key: 'resposta-a-incidentes',
      tone: 'light',
      label: 'Resposta a incidentes',
      title: `${plural(resolved, 'incidente resolvido', 'incidentes resolvidos')} n${words.article} ${words.noun}.`,
      subtitle: 'Por severidade, com o tempo médio até resolver, e por responsável.',
      body: (
        <div className="exec-pair">
          <ChartCard
            title="Por severidade"
            legend={[
              { tone: 'main', label: 'Abertos' },
              { tone: 'ok', label: 'Resolvidos' },
            ]}
          >
            <RankChart
              layout="grouped"
              columns={SEVERITY_COLUMNS}
              tones={['main', 'ok']}
              rows={severities.map((row) => ({
                key: row.severity,
                label: SEVERITY_STYLES[row.severity].label,
                values: [row.opened, row.resolved],
                note:
                  row.meanTimeToResolveMinutes === null
                    ? undefined
                    : `resolve em ${formatMinutes(row.meanTimeToResolveMinutes)}`,
              }))}
            />
          </ChartCard>
          {assignees.length > 0 && (
            <ChartCard
              title="Por responsável"
              legend={[
                { tone: 'main', label: 'Em aberto hoje' },
                { tone: 'ok', label: 'Resolvidos no período' },
              ]}
            >
              <RankChart
                columns={ASSIGNEE_COLUMNS}
                tones={['main', 'ok']}
                rows={assignees.map((row) => ({
                  key: row.key,
                  label: row.name,
                  values: [row.open, row.resolved],
                  note: `${plural(row.open, 'em aberto', 'em aberto')}, ${plural(row.resolved, 'resolvido', 'resolvidos')}`,
                }))}
              />
            </ChartCard>
          )}
        </div>
      ),
    },
  ];
}
