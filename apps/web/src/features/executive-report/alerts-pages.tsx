import { type ExecutivePeriodKind, FINDING_SEVERITIES, type SummaryReport } from '@verax/shared';
import { SEVERITY_STYLES } from '@/design/severity';
import { FINDING_STATUS_LABELS } from '@/features/findings/labels';
import { plural } from '@/lib/format';
import { DailyColumns, RankChart, type RankColumns } from './document-charts';
import { ChartCard, type DocumentPage } from './document-parts';
import { KIND_WORDS } from './model';
import { dailyInPeriod, hasPeriodAlerts, statusRows, topSources } from './period-reports';

/** Cabem quatro fontes embaixo dos status, na coluna da direita. */
const MAX_SOURCES = 4;
const SIDE_COLUMNS: RankColumns = { label: 96, track: 116, value: 56 };
const SIDE_ROW = 21;

/**
 * A página dos alertas do período no PDF (08/12/2026: o Resumo que era uma aba de Detecções), logo depois do resumo em
 * números: por dia (as severidades empilhadas), por status e as fontes que mais geraram. Sem a rota ou sem alerta, não entra.
 */
export function alertsPages(
  kind: ExecutivePeriodKind,
  start: string,
  end: string,
  summary: SummaryReport | null,
): DocumentPage[] {
  if (!hasPeriodAlerts(summary)) return [];
  const words = KIND_WORDS[kind];
  const sources = topSources(summary, MAX_SOURCES);
  return [
    {
      key: 'alertas',
      tone: 'light',
      label: 'Alertas',
      title: `${plural(summary.findings.total, 'alerta', 'alertas')} n${words.article} ${words.noun}.`,
      subtitle: 'Por dia e severidade, por status e por fonte.',
      body: (
        <div className="exec-split">
          <ChartCard
            title="Por dia"
            legend={FINDING_SEVERITIES.map((severity) => ({
              tone: severity,
              label: SEVERITY_STYLES[severity].label,
            }))}
          >
            <DailyColumns rows={dailyInPeriod(summary.daily, start, end)} />
          </ChartCard>
          <div className="exec-stack">
            <ChartCard title="Por status">
              <RankChart
                columns={SIDE_COLUMNS}
                row={SIDE_ROW}
                tones={['main']}
                rows={statusRows(summary).map((row) => ({
                  key: row.status,
                  label: FINDING_STATUS_LABELS[row.status].label,
                  values: [row.count],
                }))}
              />
            </ChartCard>
            {sources.length > 0 && (
              <ChartCard title="Por fonte">
                <RankChart
                  columns={SIDE_COLUMNS}
                  row={SIDE_ROW}
                  tones={['main']}
                  rows={sources.map((source) => ({
                    key: source.label,
                    label: source.label,
                    values: [source.count],
                  }))}
                />
              </ChartCard>
            )}
          </div>
        </div>
      ),
    },
  ];
}
