import {
  type CriticalGuidanceSummary,
  type ExecutivePeriodKind,
  GUIDANCE_BUSINESS_HOURS,
} from '@verax/shared';
import { formatBusinessDuration } from '@/features/incidents/guidance-format';
import { formatCount, plural } from '@/lib/format';
import { onTimeShare } from './critical-guidance';
import { Cards, type DocumentPage, DurationValue, NumberCard } from './document-parts';
import { KIND_WORDS } from './model';

/** A página do prazo dos críticos no PDF; sem incidente crítico no período, ela não entra. */
export function criticalGuidancePages(
  kind: ExecutivePeriodKind,
  summary: CriticalGuidanceSummary | null,
): DocumentPage[] {
  if (summary === null || summary.total === 0) return [];
  const words = KIND_WORDS[kind];
  const share = onTimeShare(summary);
  return [
    {
      key: 'prazo-dos-criticos',
      tone: 'dark',
      label: 'Prazo dos críticos',
      title:
        share === null
          ? `${plural(summary.total, 'incidente crítico', 'incidentes críticos')} n${words.article} ${words.noun}.`
          : `${share}% dos críticos orientados no prazo.`,
      subtitle: `Orientação de um especialista em até ${GUIDANCE_BUSINESS_HOURS} horas úteis, contadas de quando o incidente fica crítico.`,
      body: (
        <Cards columns={4}>
          <NumberCard
            label="Críticos"
            value={formatCount(summary.total)}
            caption={`Com o relógio iniciado n${words.article} ${words.noun}`}
          />
          <NumberCard
            label="No prazo"
            value={formatCount(summary.met)}
            caption="Orientação registrada a tempo"
          />
          <NumberCard
            label="Fora do prazo"
            value={formatCount(summary.late)}
            caption={
              summary.open > 0
                ? `${plural(summary.open, 'ainda corre', 'ainda correm')} no prazo`
                : 'Registrada depois ou ainda sem registro'
            }
          />
          <NumberCard
            label="Tempo médio"
            value={
              summary.averageBusinessMs === null ? (
                '—'
              ) : (
                <DurationValue text={formatBusinessDuration(summary.averageBusinessMs)} />
              )
            }
            caption="Em horas úteis, até a orientação"
          />
        </Cards>
      ),
    },
  ];
}
