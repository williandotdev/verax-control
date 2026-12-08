import {
  type Risk,
  RISK_IMPACT_LABELS,
  RISK_LEVEL_LABELS,
  RISK_PROBABILITY_LABELS,
  type RiskLevel,
  riskLevel,
} from '@verax/shared';
import { SEVERITY_STYLES } from '@/design/severity';
import { cn } from '@/lib/cn';
import { cellKey, type MatrixCell } from './matrix-cells';

/** Os tons da matriz: os mesmos das severidades do painel, sempre com o rótulo do nível ao lado. */
const LEVEL_SURFACE: Readonly<Record<RiskLevel, string>> = {
  low: SEVERITY_STYLES.low.surface,
  medium: SEVERITY_STYLES.medium.surface,
  high: SEVERITY_STYLES.high.surface,
  critical: SEVERITY_STYLES.critical.surface,
};

const DESCENDING = [5, 4, 3, 2, 1] as const;
const ASCENDING = [1, 2, 3, 4, 5] as const;

/**
 * A matriz de calor 5×5 (probabilidade nas linhas, da mais alta para a mais baixa; impacto nas colunas): uma tabela de
 * verdade, para o leitor de tela anunciar a linha e a coluna de cada célula. Cada célula mostra o número de riscos em
 * aberto e o rótulo do nível, nunca só a cor; o tom é o da severidade, num fundo suave, com a tinta do texto neutra.
 * Clicar numa célula filtra a lista (o botão diz se está escolhido); clicar de novo tira o filtro.
 */
export function RiskMatrix({
  risks,
  selected,
  onSelect,
}: {
  risks: readonly Pick<Risk, 'probability' | 'impact' | 'status'>[];
  selected: MatrixCell | null;
  onSelect: (cell: MatrixCell | null) => void;
}) {
  const counts = new Map<string, number>();
  for (const risk of risks) {
    if (risk.status === 'closed') continue;
    const key = cellKey(risk);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return (
    <table className="w-full table-fixed border-separate border-spacing-1 text-center">
      <caption className="sr-only">Matriz de riscos em aberto: probabilidade por impacto</caption>
      <thead>
        <tr>
          <th scope="col" className="w-8 text-[11px] font-medium text-muted-foreground sm:w-24">
            <span aria-hidden>P \ I</span>
            <span className="sr-only">Probabilidade por impacto</span>
          </th>
          {ASCENDING.map((impact) => (
            <th key={impact} scope="col" className="text-xs font-medium text-muted-foreground">
              <span aria-hidden>{impact}</span>
              <span className="sr-only">
                Impacto {impact}, {RISK_IMPACT_LABELS[impact - 1]?.toLowerCase()}
              </span>
              <span aria-hidden className="hidden text-[11px] font-normal sm:block">
                {RISK_IMPACT_LABELS[impact - 1]}
              </span>
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {DESCENDING.map((probability) => (
          <tr key={probability}>
            <th scope="row" className="text-xs font-medium text-muted-foreground">
              <span aria-hidden>{probability}</span>
              <span className="sr-only">
                Probabilidade {probability}, {RISK_PROBABILITY_LABELS[probability - 1]?.toLowerCase()}
              </span>
              <span aria-hidden className="hidden text-[11px] font-normal sm:block">
                {RISK_PROBABILITY_LABELS[probability - 1]}
              </span>
            </th>
            {ASCENDING.map((impact) => {
              const cell = { probability, impact };
              const count = counts.get(cellKey(cell)) ?? 0;
              const level = riskLevel(probability, impact);
              const active = selected !== null && cellKey(selected) === cellKey(cell);
              return (
                <td key={impact} className="p-0">
                  <button
                    type="button"
                    data-cell={cellKey(cell)}
                    aria-pressed={active}
                    onClick={() => onSelect(active ? null : cell)}
                    className={cn(
                      'flex min-h-11 w-full flex-col items-center justify-center rounded-md border px-0.5 py-1 sm:min-h-14',
                      'focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring',
                      LEVEL_SURFACE[level],
                      active && 'ring-2 ring-foreground',
                    )}
                  >
                    <span
                      className={cn(
                        'text-base font-semibold tabular-nums',
                        count === 0 && 'text-muted-foreground',
                      )}
                    >
                      {count}
                    </span>
                    <span className="sr-only">{count === 1 ? ' risco, nível ' : ' riscos, nível '}</span>
                    <span className="text-[10px] leading-tight text-foreground sm:text-xs">
                      {RISK_LEVEL_LABELS[level]}
                    </span>
                  </button>
                </td>
              );
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
