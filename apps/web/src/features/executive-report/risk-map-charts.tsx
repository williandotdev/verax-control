import {
  CSF_FUNCTION_CODES,
  CSF_FUNCTION_LABELS,
  MATURITY_MAX_LEVEL,
  type RiskMapSummary,
  riskLevel,
} from '@verax/shared';
import { formatMaturity } from './risk-map-summary';

const SCALE = [1, 2, 3, 4, 5] as const;
const BAR = { label: 190, track: 330, row: 46 };
const CELL = { x: 46, width: 58, height: 46 };

/** A nota de cada função do NIST CSF 2.0, em barras (SVG: a CSP não deixa `style` na linha). */
export function MaturityBars({ scores }: { scores: NonNullable<RiskMapSummary['maturity']>['scores'] }) {
  const height = scores.length * BAR.row;
  return (
    <svg className="exec-chart" viewBox={`0 0 ${BAR.label + BAR.track + 70} ${height}`}>
      {scores.map((item, index) => {
        const y = index * BAR.row;
        const width = (BAR.track * Math.min(item.score, MATURITY_MAX_LEVEL)) / MATURITY_MAX_LEVEL;
        return (
          <g key={item.function}>
            <text className="exec-chart-label" x={0} y={y + 27}>
              {CSF_FUNCTION_LABELS[item.function]}
              <tspan className="exec-chart-code"> {CSF_FUNCTION_CODES[item.function]}</tspan>
            </text>
            <rect className="exec-bar-track" x={BAR.label} y={y + 13} width={BAR.track} height={18} rx={9} />
            {width > 0 && (
              <rect
                className="exec-bar-fill"
                x={BAR.label}
                y={y + 13}
                width={Math.max(width, 18)}
                height={18}
                rx={9}
              />
            )}
            <text className="exec-chart-value" x={BAR.label + BAR.track + 16} y={y + 28}>
              {formatMaturity(item.score)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

/** A matriz 5×5 (probabilidade × impacto) com a contagem dos riscos em aberto em cada célula. */
export function RiskMatrix({ cells }: { cells: RiskMapSummary['risks']['cells'] }) {
  const count = (probability: number, impact: number) =>
    cells.find((cell) => cell.probability === probability && cell.impact === impact)?.count ?? 0;
  const top = 6;
  const bottom = top + SCALE.length * CELL.height;
  return (
    <svg className="exec-chart" viewBox={`0 0 ${CELL.x + SCALE.length * CELL.width + 4} ${bottom + 44}`}>
      <text
        className="exec-chart-axis"
        transform={`translate(12 ${(top + bottom) / 2}) rotate(-90)`}
        textAnchor="middle"
      >
        Probabilidade
      </text>
      {[...SCALE].reverse().map((probability, row) =>
        SCALE.map((impact, column) => {
          const x = CELL.x + column * CELL.width;
          const y = top + row * CELL.height;
          const value = count(probability, impact);
          return (
            <g key={`${probability}-${impact}`}>
              <rect
                className={`exec-matrix-cell exec-matrix--${riskLevel(probability, impact)}`}
                x={x}
                y={y}
                width={CELL.width}
                height={CELL.height}
              />
              {value > 0 && (
                <text
                  className="exec-matrix-count"
                  x={x + CELL.width / 2}
                  y={y + CELL.height / 2 + 6}
                  textAnchor="middle"
                >
                  {value}
                </text>
              )}
            </g>
          );
        }),
      )}
      {SCALE.map((impact, column) => (
        <text
          key={impact}
          className="exec-chart-code"
          x={CELL.x + column * CELL.width + CELL.width / 2}
          y={bottom + 18}
          textAnchor="middle"
        >
          {impact}
        </text>
      ))}
      <text
        className="exec-chart-axis"
        x={CELL.x + (SCALE.length * CELL.width) / 2}
        y={bottom + 40}
        textAnchor="middle"
      >
        Impacto
      </text>
    </svg>
  );
}
