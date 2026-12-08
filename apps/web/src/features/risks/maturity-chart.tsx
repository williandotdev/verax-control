import {
  compareMaturity,
  CSF_FUNCTION_CODES,
  CSF_FUNCTION_LABELS,
  type MaturityAssessment,
  maturityLevelLabel,
} from '@verax/shared';
import { ChartTable } from '@/components/charts/chart-table';
import { INK_RAMP } from '@/components/charts/chart-utils';
import { formatDelta, formatScore } from './format';

const WIDTH = 100;
const HEIGHT = 10;

/**
 * A nota de cada função do NIST CSF 2.0 (de 0 a 5) em barras horizontais, na tinta neutra dos gráficos (não é
 * severidade). Com a avaliação anterior, um traço marca onde a função estava e o texto diz a diferença. Cada barra é um
 * medidor (`role="meter"`) com o valor por extenso; os números estão também na tabela de "Ver tabela".
 */
export function MaturityChart({
  current,
  previous,
  previousLabel,
}: {
  current: Pick<MaturityAssessment, 'scores'>;
  previous: Pick<MaturityAssessment, 'scores'> | null;
  /** Como chamar a anterior na tabela ("Anterior", "Diagnóstico inicial"). */
  previousLabel?: string;
}) {
  const rows = compareMaturity(current, previous);
  return (
    <div>
      <ul className="space-y-3">
        {rows.map((row) => {
          const label = CSF_FUNCTION_LABELS[row.function];
          const level = maturityLevelLabel(row.current);
          return (
            <li key={row.function} className="space-y-1">
              <div className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
                <span className="font-medium">
                  {label}{' '}
                  <span className="text-xs font-normal text-muted-foreground">
                    {CSF_FUNCTION_CODES[row.function]}
                  </span>
                </span>
                <span className="tabular-nums">
                  <span className="font-semibold">{formatScore(row.current)}</span>
                  <span className="text-muted-foreground"> de 5 · {level}</span>
                  {row.delta !== null && (
                    <span className="ml-2 text-xs text-muted-foreground">
                      {formatDelta(row.delta)} desde a anterior
                    </span>
                  )}
                </span>
              </div>
              <svg
                role="meter"
                aria-label={label}
                aria-valuemin={0}
                aria-valuemax={5}
                aria-valuenow={row.current}
                aria-valuetext={`${formatScore(row.current)} de 5, ${level.toLowerCase()}${
                  row.previous === null ? '' : `; antes ${formatScore(row.previous)}`
                }`}
                viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
                preserveAspectRatio="none"
                className="block h-2.5 w-full"
              >
                <rect width={WIDTH} height={HEIGHT} rx={HEIGHT / 2} className="fill-foreground/10" />
                {row.current > 0 && (
                  <rect
                    width={Math.max(HEIGHT, (row.current / 5) * WIDTH)}
                    height={HEIGHT}
                    rx={HEIGHT / 2}
                    className={INK_RAMP[1].fill}
                  />
                )}
                {row.previous !== null && (
                  <rect
                    data-previous
                    x={Math.min(WIDTH - 1, Math.max(0, (row.previous / 5) * WIDTH - 0.5))}
                    width={1}
                    height={HEIGHT}
                    className="fill-foreground"
                  />
                )}
              </svg>
            </li>
          );
        })}
      </ul>
      {previous !== null && (
        <p className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
          <span aria-hidden className="inline-block h-3 w-px bg-foreground" />
          Traço: a nota na avaliação anterior.
        </p>
      )}
      <ChartTable
        title="Nota por função"
        headers={
          previous === null
            ? ['Função', 'Nota']
            : ['Função', 'Nota', previousLabel ?? 'Anterior', 'Diferença']
        }
        rows={rows.map((row) => ({
          key: row.function,
          cells:
            previous === null
              ? [CSF_FUNCTION_LABELS[row.function], formatScore(row.current)]
              : [
                  CSF_FUNCTION_LABELS[row.function],
                  formatScore(row.current),
                  row.previous === null ? '—' : formatScore(row.previous),
                  row.delta === null ? '—' : formatDelta(row.delta),
                ],
        }))}
      />
    </div>
  );
}
