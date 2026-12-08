import {
  type CriticalGuidanceSummary,
  type ExecutivePeriodKind,
  GUIDANCE_BUSINESS_HOURS,
} from '@verax/shared';
import { StatTile } from '@/components/charts/stat-tile';
import { formatBusinessDuration } from '@/features/incidents/guidance-format';
import { formatCount, plural } from '@/lib/format';
import { onTimeShare } from './critical-guidance';
import { KIND_WORDS } from './model';
import { ReportSection } from './report-section';

/** O prazo dos críticos na tela. Sem a rota (nó antigo), a seção não aparece; sem crítico no período, diz isso. */
export function CriticalGuidanceSection({
  kind,
  summary,
}: {
  kind: ExecutivePeriodKind;
  summary: CriticalGuidanceSummary | null;
}) {
  if (summary === null) return null;
  const words = KIND_WORDS[kind];
  const share = onTimeShare(summary);
  return (
    <ReportSection
      id="executivo-prazo-criticos"
      title="Prazo dos críticos"
      description={`Orientação de um especialista em até ${GUIDANCE_BUSINESS_HOURS} horas úteis depois que o incidente fica crítico.`}
    >
      {summary.total === 0 ? (
        <p className="text-sm text-muted-foreground">
          Nenhum incidente crítico n{words.article} {words.noun}.
        </p>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatTile
            label="Críticos"
            value={formatCount(summary.total)}
            detail={share === null ? undefined : `${share}% orientados no prazo`}
          />
          <StatTile label="No prazo" value={formatCount(summary.met)} />
          <StatTile
            label="Fora do prazo"
            value={formatCount(summary.late)}
            detail={
              summary.open > 0 ? `${plural(summary.open, 'ainda corre', 'ainda correm')} no prazo` : undefined
            }
          />
          <StatTile
            label="Tempo médio"
            value={
              summary.averageBusinessMs === null ? '—' : formatBusinessDuration(summary.averageBusinessMs)
            }
            detail="Horas úteis até a orientação"
          />
        </div>
      )}
    </ReportSection>
  );
}
