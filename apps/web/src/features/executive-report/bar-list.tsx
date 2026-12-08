import { type ReactNode, useId } from 'react';
import { INK_RAMP } from '@/components/charts/chart-utils';
import { cn } from '@/lib/cn';
import { formatCount } from '@/lib/format';

/** Uma série das barras: o nome (na legenda e no texto falado) e o tom do preenchimento, forte ou suave. */
export interface BarSeries {
  key: string;
  label: string;
  tone: 'strong' | 'soft';
}

export interface BarRow {
  key: string;
  /** O rótulo na tela (pode ter marcação: o endereço em mono). */
  label: ReactNode;
  /** O rótulo em texto, para o nome falado e a dica quando ele é cortado. */
  name: string;
  /** Um valor por série, na ordem de `series`. */
  values: readonly number[];
  /** O número à direita; sem ele, a soma dos valores. */
  valueText?: string;
  /** Uma linha curta embaixo da barra (o motivo, o tempo até resolver). */
  detail?: ReactNode;
}

/** As tintas das séries, da rampa neutra validada dos gráficos. */
const SWATCH = { strong: INK_RAMP[0].swatch, soft: INK_RAMP[2].swatch } as const;
const swatchOf = (series: BarSeries | undefined) => (series ? SWATCH[series.tone] : undefined);

/**
 * Barras horizontais de um ranking (os top 10 do relatório executivo): o rótulo e o número numa linha e a barra embaixo,
 * na largura que sobra, do maior para o menor. Com duas séries, `stacked` soma as partes numa barra só (separadas por 2 px
 * da superfície) e `grouped` põe uma barra fina por série; a legenda aparece com mais de uma série. O número está sempre
 * escrito, então a cor nunca identifica sozinha; cada linha tem o texto falado com todas as séries.
 */
export function BarList({
  title,
  series,
  rows,
  layout = 'stacked',
  empty = 'Nada no período.',
  className,
}: {
  title: string;
  series: readonly BarSeries[];
  rows: readonly BarRow[];
  layout?: 'stacked' | 'grouped';
  empty?: string;
  className?: string;
}) {
  const titleId = useId();
  const sum = (row: BarRow) => row.values.reduce((total, value) => total + value, 0);
  const max = Math.max(
    1,
    ...rows.map((row) => (layout === 'stacked' ? sum(row) : Math.max(0, ...row.values))),
  );
  const width = (value: number) => `${(value / max) * 100}%`;
  return (
    <figure aria-labelledby={titleId} className={cn('min-w-0 space-y-3', className)}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <figcaption id={titleId} className="text-sm font-medium">
          {title}
        </figcaption>
        {series.length > 1 && rows.length > 0 && (
          <ul className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground" aria-hidden>
            {series.map((item) => (
              <li key={item.key} className="inline-flex items-center gap-1.5">
                <span className={cn('size-2.5 rounded-sm', SWATCH[item.tone])} />
                {item.label}
              </li>
            ))}
          </ul>
        )}
      </div>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">{empty}</p>
      ) : (
        <ol className="space-y-2.5">
          {rows.map((row) => {
            const spoken = series
              .map((item, index) => `${item.label}: ${formatCount(row.values[index] ?? 0)}`)
              .join(', ');
            return (
              <li key={row.key} className="min-w-0 text-sm">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="min-w-0 truncate" title={row.name}>
                    {row.label}
                  </span>
                  <span className="shrink-0 font-medium tabular-nums">
                    {row.valueText ?? formatCount(sum(row))}
                  </span>
                </div>
                {series.length > 1 && <span className="sr-only">{spoken}</span>}
                {layout === 'stacked' ? (
                  <div
                    aria-hidden
                    className="mt-1 flex h-2 gap-0.5 overflow-hidden rounded-full bg-foreground/10"
                  >
                    {row.values.map((value, index) =>
                      value > 0 ? (
                        <span
                          key={series[index]?.key ?? index}
                          className={cn(
                            'h-full min-w-0.5 first:rounded-l-full last:rounded-r-full',
                            swatchOf(series[index]),
                          )}
                          style={{ width: width(value) }}
                        />
                      ) : null,
                    )}
                  </div>
                ) : (
                  <div aria-hidden className="mt-1 space-y-0.5">
                    {row.values.map((value, index) => (
                      <div
                        key={series[index]?.key ?? index}
                        className="h-1.5 overflow-hidden rounded-full bg-foreground/10"
                      >
                        {value > 0 && (
                          <span
                            className={cn('block h-full rounded-full', swatchOf(series[index]))}
                            style={{ width: width(value) }}
                          />
                        )}
                      </div>
                    ))}
                  </div>
                )}
                {row.detail && <p className="mt-1 text-xs text-muted-foreground">{row.detail}</p>}
              </li>
            );
          })}
        </ol>
      )}
    </figure>
  );
}
