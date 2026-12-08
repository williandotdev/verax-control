import {
  MATURITY_ASSESSMENT_KIND_LABELS,
  MATURITY_MAX_LEVEL,
  maturityLevelLabel,
  RISK_LEVELS,
  type RiskMapSummary,
} from '@verax/shared';
import { formatCount, formatDate, plural } from '@/lib/format';
import { Cards, type DocumentPage, NumberCard, SeverityCell } from './document-parts';
import { MaturityBars, RiskMatrix } from './risk-map-charts';
import { formatMaturity } from './risk-map-summary';

/** A revisão do mapa em uma frase. */
function reviewLine(review: RiskMapSummary['review']): string {
  const last = review.lastReviewedAt
    ? `Revisado em ${formatDate(review.lastReviewedAt)}`
    : 'Ainda sem revisão';
  if (review.dueAt === null) return `${last}.`;
  return review.overdue
    ? `${last}; a revisão venceu em ${formatDate(review.dueAt)}.`
    : `${last}; a próxima até ${formatDate(review.dueAt)}.`;
}

/**
 * As páginas da maturidade e do mapa de riscos no PDF: a situação de hoje (o diagnóstico mais recente e os riscos em
 * aberto). A página sem dado não entra.
 */
export function riskMapPages(summary: RiskMapSummary | null): DocumentPage[] {
  if (summary === null) return [];
  const pages: DocumentPage[] = [];
  const { maturity, risks, review } = summary;

  if (maturity !== null) {
    pages.push({
      key: 'maturidade',
      tone: 'light',
      label: 'Maturidade',
      title: `Maturidade ${formatMaturity(maturity.overall)} de ${MATURITY_MAX_LEVEL}: ${maturityLevelLabel(maturity.overall).toLowerCase()}.`,
      subtitle: `NIST CSF 2.0, nas seis funções. ${MATURITY_ASSESSMENT_KIND_LABELS[maturity.kind]} de ${formatDate(maturity.assessedAt)}.`,
      body: (
        <div className="exec-split">
          <div className="exec-card">
            <MaturityBars scores={maturity.scores} />
          </div>
          <Cards columns={1}>
            <NumberCard
              label="Nota geral"
              value={
                <>
                  {formatMaturity(maturity.overall)}
                  <small> /{MATURITY_MAX_LEVEL}</small>
                </>
              }
              caption={`Nível ${maturityLevelLabel(maturity.overall).toLowerCase()}, de 0 (inexistente) a 5 (otimizado)`}
            />
          </Cards>
        </div>
      ),
    });
  }

  if (risks.open > 0) {
    const serious = risks.byLevel.critical + risks.byLevel.high;
    pages.push({
      key: 'mapa-de-riscos',
      tone: 'light',
      label: 'Mapa de riscos',
      title: `${plural(risks.open, 'risco em aberto', 'riscos em aberto')}.`,
      subtitle: `${plural(serious, 'crítico ou alto', 'críticos ou altos')}. ${reviewLine(review)}`,
      body: (
        <div className="exec-split">
          <div className="exec-card">
            <RiskMatrix cells={risks.cells} />
          </div>
          <div>
            <p className="exec-strip-title">Riscos por nível</p>
            <ul className="exec-strip exec-strip--column">
              {[...RISK_LEVELS].reverse().map((level) => (
                <li key={level}>
                  <SeverityCell severity={level} />
                  <strong>{formatCount(risks.byLevel[level])}</strong>
                </li>
              ))}
            </ul>
          </div>
        </div>
      ),
    });
  }

  return pages;
}
