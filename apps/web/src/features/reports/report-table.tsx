import { ChevronRight, Download } from 'lucide-react';
import { type ReactNode, useContext } from 'react';
import { Pagination, TableFrame } from '@/components/data-table';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';
import { PAGE_SIZE_OPTIONS, useClientPage } from '@/lib/use-client-page';
import { type CsvCell, downloadCsv, toCsv } from './csv';
import { ReportContext } from './report-context';

export interface ReportColumn<Row> {
  header: string;
  /** O que aparece na tela. */
  cell: (row: Row) => ReactNode;
  /** O que vai para o CSV (texto ou número cru, sem formatação de tela). Sem ele, a coluna fica fora do arquivo. */
  csv?: (row: Row) => CsvCell;
  align?: 'right';
}

/** Coluna do CSV: o cabeçalho e o valor cru da linha (texto ou número, sem formatação de tela). */
export interface CsvColumn<Row> {
  header: string;
  csv: (row: Row) => CsvCell;
}

/**
 * Bloco de relatório: o título e a exportação em CSV, com o conteúdo embaixo (a tabela ou um gráfico dos mesmos
 * números). O CSV é o mesmo nos dois casos, para o especialista levar à planilha ou a outra ferramenta.
 */
export function ReportSection<Row>({
  caption,
  file,
  rows,
  csv,
  children,
}: {
  caption: string;
  /** Nome do arquivo, sem o período (que vem dos próprios números) nem a extensão. */
  file: string;
  rows: readonly Row[];
  csv: readonly CsvColumn<Row>[];
  children: ReactNode;
}) {
  const { period, current } = useContext(ReportContext);
  const exportCsv = () =>
    downloadCsv(
      `verax-${file}-${period === 'custom' ? 'personalizado' : period}.csv`,
      toCsv(
        csv.map((column) => column.header),
        rows.map((row) => csv.map((column) => column.csv(row))),
      ),
    );
  return (
    // min-w-0: numa grade, o bloco encolhe até a tela e a tabela rola por dentro, em vez de alargar a página.
    <section className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{caption}</h3>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={exportCsv}
          disabled={rows.length === 0 || !current}
          aria-label={`Exportar ${caption} em CSV`}
        >
          <Download aria-hidden />
          CSV
        </Button>
      </div>
      {children}
    </section>
  );
}

/**
 * Tabela de relatório: o quadro de tabela de sempre (altura que encaixa na janela, rolagem por dentro e cabeçalho fixo),
 * paginada no navegador (a lista do relatório já vem inteira e limitada da API: os 50 principais IPs, as 40 famílias de
 * user agent) e exportação em CSV com todas as linhas, para o especialista levar à planilha ou a outra ferramenta. A
 * paginação só aparece quando a lista passa do menor tamanho de página.
 */
export function ReportTable<Row>({
  caption,
  columns,
  rows,
  rowKey,
  file,
  empty = 'Nada no período.',
  collapsed,
  csvExtra = [],
  rowProps,
  pageSize = 25,
  resetKey,
}: {
  caption: string;
  /**
   * Com um rótulo, a tabela fica atrás de um trecho que abre e fecha ("Ver tabela completa"), quando o gráfico e a lista
   * ao lado já dão a leitura (R-11). O CSV continua à vista.
   */
  collapsed?: string;
  columns: readonly ReportColumn<Row>[];
  rows: readonly Row[];
  rowKey: (row: Row, index: number) => string;
  /** Nome do arquivo, sem o período (que vem dos próprios números) nem a extensão. */
  file: string;
  empty?: string;
  /** Colunas a mais, só no CSV (o que a tela mostra no detalhe). */
  csvExtra?: readonly CsvColumn<Row>[];
  /** Atributos da linha (`data-*`), para achar a linha de um item. */
  rowProps?: (row: Row) => Record<`data-${string}`, string>;
  /** O tamanho inicial da página. */
  pageSize?: number;
  /** Mudou (o período, o filtro), volta à primeira página. Sem ele, o período do relatório. */
  resetKey?: string;
}) {
  const { period } = useContext(ReportContext);
  const paged = useClientPage(rows, { pageSize, resetKey: resetKey ?? period });
  const exported = [
    ...columns.flatMap((column) =>
      column.csv === undefined ? [] : [{ header: column.header, csv: column.csv }],
    ),
    ...csvExtra,
  ];
  const first = (paged.page - 1) * paged.pageSize;
  return (
    <ReportSection caption={caption} file={file} rows={rows} csv={exported}>
      {rows.length === 0 ? (
        <p className="rounded-field border p-3 text-sm text-muted-foreground">{empty}</p>
      ) : (
        <Collapsible label={collapsed}>
          <div className="space-y-2">
            <TableFrame label={`Tabela: ${caption}`} scrollKey={paged.page} className="rounded-field border">
              <table className="w-full text-sm">
                <caption className="sr-only">{caption}</caption>
                <thead className="text-left text-xs text-muted-foreground">
                  <tr>
                    {columns.map((column) => (
                      <th
                        key={column.header}
                        scope="col"
                        className={cn(
                          'px-3 py-2 font-medium whitespace-nowrap',
                          column.align === 'right' && 'text-right',
                        )}
                      >
                        {column.header}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {(paged.rows ?? []).map((row, index) => (
                    <tr key={rowKey(row, first + index)} {...rowProps?.(row)} className="border-t">
                      {columns.map((column) => (
                        <td
                          key={column.header}
                          className={cn(
                            'px-3 py-2 align-top',
                            column.align === 'right' && 'text-right tabular-nums',
                          )}
                        >
                          {column.cell(row)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
            {rows.length > (PAGE_SIZE_OPTIONS[0] ?? 10) && (
              <Pagination
                page={paged.page}
                pageSize={paged.pageSize}
                total={paged.total}
                onPageChange={paged.onPageChange}
                onPageSizeChange={paged.onPageSizeChange}
                pageSizeOptions={REPORT_PAGE_SIZES}
                touch
              />
            )}
          </div>
        </Collapsible>
      )}
    </ReportSection>
  );
}

/** Os tamanhos de página da tabela de relatório (a maior lista do relatório tem 50 linhas). */
const REPORT_PAGE_SIZES = [10, 25, 50] as const;

/** A tabela atrás de um trecho que abre e fecha, ou à vista (sem rótulo). Também na cobertura do MITRE. */
export function Collapsible({ label, children }: { label: string | undefined; children: ReactNode }) {
  if (label === undefined) return children;
  return (
    <details className="group">
      <summary className="inline-flex min-h-6 cursor-pointer list-none items-center gap-1 rounded py-1 text-sm font-medium text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring max-sm:min-h-11 [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden className="size-4 group-open:rotate-90 motion-safe:transition-transform" />
        {label}
      </summary>
      <div className="mt-2">{children}</div>
    </details>
  );
}
