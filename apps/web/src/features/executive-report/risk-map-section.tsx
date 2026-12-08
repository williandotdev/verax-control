import {
  CSF_FUNCTION_LABELS,
  MATURITY_ASSESSMENT_KIND_LABELS,
  MATURITY_MAX_LEVEL,
  maturityLevelLabel,
  RISK_LEVELS,
  type RiskMapSummary,
} from '@verax/shared';
import { StatTile } from '@/components/charts/stat-tile';
import { SeverityBadge } from '@/components/security/severity-badge';
import { formatCount, formatDate } from '@/lib/format';
import { ReportSection } from './report-section';
import { formatMaturity } from './risk-map-summary';

/** A maturidade e o mapa de riscos na tela: a situação de hoje. Sem a rota (nó antigo), a seção não aparece. */
export function RiskMapSection({ summary }: { summary: RiskMapSummary | null }) {
  if (summary === null || (summary.maturity === null && summary.risks.open === 0)) return null;
  const { maturity, risks, review } = summary;
  return (
    <ReportSection
      id="executivo-riscos"
      title="Maturidade e mapa de riscos"
      description="A situação de hoje: o diagnóstico mais recente (NIST CSF 2.0) e os riscos em aberto."
    >
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-3">
          {maturity ? (
            <>
              <StatTile
                label="Maturidade"
                value={`${formatMaturity(maturity.overall)} de ${MATURITY_MAX_LEVEL}`}
                detail={`${maturityLevelLabel(maturity.overall)}; ${MATURITY_ASSESSMENT_KIND_LABELS[maturity.kind].toLowerCase()} de ${formatDate(maturity.assessedAt)}`}
              />
              <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
                {maturity.scores.map((item) => (
                  <div key={item.function} className="flex justify-between gap-3 border-t py-1.5">
                    <dt>{CSF_FUNCTION_LABELS[item.function]}</dt>
                    <dd className="tabular-nums">{formatMaturity(item.score)}</dd>
                  </div>
                ))}
              </dl>
            </>
          ) : (
            <p className="text-sm text-muted-foreground">Sem diagnóstico de maturidade ainda.</p>
          )}
        </div>
        <div className="space-y-3">
          <StatTile
            label="Riscos em aberto"
            value={formatCount(risks.open)}
            detail={
              review.lastReviewedAt
                ? `Mapa revisado em ${formatDate(review.lastReviewedAt)}${review.overdue ? '; revisão atrasada' : ''}`
                : 'Mapa ainda sem revisão'
            }
          />
          <ul className="space-y-1 text-sm">
            {[...RISK_LEVELS].reverse().map((level) => (
              <li key={level} className="flex items-center justify-between gap-3 border-t py-1.5">
                <SeverityBadge severity={level} />
                <span className="tabular-nums">{formatCount(risks.byLevel[level])}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </ReportSection>
  );
}
