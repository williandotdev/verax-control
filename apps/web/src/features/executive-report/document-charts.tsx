import { FINDING_SEVERITIES, type FindingSeverity } from '@verax/shared';
import { countTicks } from '@/components/charts/chart-utils';
import { formatCount } from '@/lib/format';
import { type DailyAlerts, dayTotal } from './period-reports';

/**
 * Os gráficos do PDF do relatório executivo (08/12/2026: o load balancer, a resposta a incidentes e os alertas do período
 * em gráficos, com os top 10). SVG com classes (`executive-document.css`), como os da maturidade: escala com a página e
 * imprime igual em qualquer navegador. Os números vão escritos ao lado de cada barra.
 */

/** A tinta de cada série no PDF (`executive-document.css`). */
export type DocTone = 'main' | 'soft' | 'ink' | 'ok' | FindingSeverity;

export interface RankRow {
  key: string;
  label: string;
  /** Um valor por série (somados numa barra; com `grouped`, uma barra fina por série, cada uma com o número). */
  values: readonly number[];
  /** O número à direita (no `stacked`); sem ele, a soma. */
  valueText?: string;
  /** Um texto curto depois do número (o motivo, o tempo até resolver). */
  note?: string;
}

export interface RankColumns {
  /** A largura do rótulo, da barra, do número e da nota, nas unidades do desenho (cerca de 1 pt na página). */
  label: number;
  track: number;
  value: number;
  note?: number;
}

const ROW = 24;
const BAR = 11;
const GAP = 2;
/** Lado a lado (`grouped`): uma barra fina por série, cada uma com o próprio número. */
const THIN = 8;
const THIN_GAP = 5;
const LABEL_FONT = 12;
const NOTE_FONT = 11;

/** O texto cortado com reticências para caber na largura (a fonte proporcional média ou a mono). */
function fitText(text: string, width: number, fontSize: number, mono = false): string {
  const perChar = fontSize * (mono ? 0.62 : 0.56);
  const max = Math.max(4, Math.floor(width / perChar));
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/**
 * Barras horizontais de um ranking no PDF: o rótulo, a barra (as séries somadas ou lado a lado), o número e a nota.
 * Do maior para o menor, na ordem que vier.
 */
export function RankChart({
  rows,
  tones,
  columns,
  layout = 'stacked',
  mono = false,
  row = ROW,
}: {
  rows: readonly RankRow[];
  tones: readonly DocTone[];
  columns: RankColumns;
  layout?: 'stacked' | 'grouped';
  /** O rótulo em mono (endereços IP). */
  mono?: boolean;
  /** A altura de cada linha (no `stacked`). */
  row?: number;
}) {
  const sum = (row: RankRow) => row.values.reduce((total, value) => total + value, 0);
  const max = Math.max(
    1,
    ...rows.map((row) => (layout === 'stacked' ? sum(row) : Math.max(0, ...row.values))),
  );
  const rowHeight = layout === 'grouped' ? tones.length * (THIN + THIN_GAP) - THIN_GAP + 16 : row;
  const trackX = columns.label + 10;
  const valueX = trackX + columns.track + 10;
  const noteX = valueX + columns.value + 12;
  const width = noteX - 12 + (columns.note ? columns.note + 12 : 0);
  const length = (value: number) => (columns.track * value) / max;
  return (
    <svg className="exec-chart exec-rank" viewBox={`0 0 ${width} ${rows.length * rowHeight}`}>
      {rows.map((row, index) => {
        const y = index * rowHeight;
        const middle = y + rowHeight / 2;
        return (
          <g key={row.key}>
            <text
              className={mono ? 'exec-rank-label exec-rank-mono' : 'exec-rank-label'}
              x={0}
              y={middle + 4}
            >
              {fitText(row.label, columns.label, LABEL_FONT, mono)}
            </text>
            {layout === 'stacked' ? (
              <StackedBar
                x={trackX}
                y={middle - BAR / 2}
                track={columns.track}
                parts={row.values.map((value, part) => ({
                  length: length(value),
                  tone: tones[part] ?? 'main',
                }))}
              />
            ) : (
              row.values.map((value, part) => {
                const top =
                  middle - (tones.length * (THIN + THIN_GAP) - THIN_GAP) / 2 + part * (THIN + THIN_GAP);
                return (
                  <g key={part}>
                    <rect
                      className="exec-bar-track"
                      x={trackX}
                      y={top}
                      width={columns.track}
                      height={THIN}
                      rx={THIN / 2}
                    />
                    {value > 0 && (
                      <rect
                        className={`exec-tone--${tones[part] ?? 'main'}`}
                        x={trackX}
                        y={top}
                        width={Math.max(length(value), THIN)}
                        height={THIN}
                        rx={THIN / 2}
                      />
                    )}
                    <text
                      className="exec-rank-small"
                      x={valueX + columns.value}
                      y={top + THIN - 0.5}
                      textAnchor="end"
                    >
                      {formatCount(value)}
                    </text>
                  </g>
                );
              })
            )}
            {layout === 'stacked' && (
              <text className="exec-rank-value" x={valueX + columns.value} y={middle + 4} textAnchor="end">
                {row.valueText ?? formatCount(sum(row))}
              </text>
            )}
            {row.note && columns.note && (
              <text className="exec-rank-note" x={noteX} y={middle + 4}>
                {fitText(row.note, columns.note, NOTE_FONT)}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

/** Uma barra com as partes em sequência, separadas por 2 unidades da cor do cartão. */
function StackedBar({
  x,
  y,
  track,
  parts,
}: {
  x: number;
  y: number;
  track: number;
  parts: readonly { length: number; tone: DocTone }[];
}) {
  const drawn = parts.filter((part) => part.length > 0);
  // Cada parte começa onde a anterior terminou, 2 unidades depois; a parte pequena ainda aparece (2 unidades), e o
  // número está escrito ao lado.
  const segments = drawn.reduce<{ start: number; length: number; tone: DocTone }[]>((placed, part, index) => {
    const previous = placed[index - 1];
    const gap = index > 0 ? GAP : 0;
    const start = previous ? previous.start + previous.length + gap : x;
    placed.push({ start, length: Math.max(part.length - gap, 2), tone: part.tone });
    return placed;
  }, []);
  return (
    <>
      <rect className="exec-bar-track" x={x} y={y} width={track} height={BAR} rx={BAR / 2} />
      {segments.map((segment, index) => (
        <rect
          key={index}
          className={`exec-tone--${segment.tone}`}
          x={segment.start}
          y={y}
          width={segment.length}
          height={BAR}
          rx={segments.length === 1 ? BAR / 2 : 2}
        />
      ))}
    </>
  );
}

const COLUMNS = { width: 520, height: 230, left: 34, right: 16, bottom: 22, top: 8 };

/** O dia no eixo: "05/11". */
const dayLabel = (date: string) => `${date.slice(8, 10)}/${date.slice(5, 7)}`;

/**
 * Os alertas por dia do período em colunas, cada uma com as severidades empilhadas (a crítica no topo), sobre um eixo que
 * começa no zero. No mês, o eixo marca um dia a cada cinco; na semana, todos.
 */
export function DailyColumns({ rows }: { rows: readonly DailyAlerts[] }) {
  const ticks = countTicks(Math.max(1, ...rows.map(dayTotal)), 3);
  const top = ticks.at(-1) ?? 1;
  const plotBottom = COLUMNS.height - COLUMNS.bottom;
  // A sobra da direita: o rótulo do último dia, centrado na coluna, não sai do desenho.
  const plotWidth = COLUMNS.width - COLUMNS.left - COLUMNS.right;
  const slot = plotWidth / Math.max(1, rows.length);
  const bar = Math.min(28, Math.max(3, slot - 3));
  const y = (value: number) => plotBottom - ((plotBottom - COLUMNS.top) * value) / top;
  const labelled = (index: number) => rows.length <= 8 || index % 5 === 0 || index === rows.length - 1;
  // De baixo para cima: a baixa embaixo e a crítica no topo.
  const order = [...FINDING_SEVERITIES].reverse();
  return (
    <svg className="exec-chart exec-columns" viewBox={`0 0 ${COLUMNS.width} ${COLUMNS.height}`}>
      {ticks.map((tick) => (
        <g key={tick}>
          <line className="exec-grid" x1={COLUMNS.left} x2={COLUMNS.width} y1={y(tick)} y2={y(tick)} />
          <text className="exec-chart-code" x={COLUMNS.left - 6} y={y(tick) + 4} textAnchor="end">
            {formatCount(tick)}
          </text>
        </g>
      ))}
      {rows.map((row, index) => {
        const x = COLUMNS.left + index * slot + (slot - bar) / 2;
        let base = 0;
        return (
          <g key={row.date}>
            {order.map((severity) => {
              const value = row[severity];
              if (value === 0) return null;
              const from = base;
              base += value;
              const height = Math.max(y(from) - y(base) - (from > 0 ? 1 : 0), 1);
              return (
                <rect
                  key={severity}
                  className={`exec-tone--${severity}`}
                  x={x}
                  y={y(base)}
                  width={bar}
                  height={height}
                  rx={Math.min(2, bar / 3)}
                />
              );
            })}
            {labelled(index) && (
              <text
                className="exec-chart-code exec-day"
                x={x + bar / 2}
                y={COLUMNS.height - 4}
                textAnchor="middle"
              >
                {dayLabel(row.date)}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}
