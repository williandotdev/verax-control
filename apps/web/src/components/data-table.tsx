import { ChevronLeft, ChevronRight } from 'lucide-react';
import { type ComponentProps, type ReactNode, useEffect, useId, useRef } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';
import { PAGE_SIZE_OPTIONS } from '@/lib/use-client-page';
import { useMediaQuery } from '@/lib/use-media-query';
import { EmptyState, ErrorState, LoadingState } from './states';

export interface Column<T> {
  key: string;
  header: string;
  cell: (row: T) => ReactNode;
  className?: string;
  /**
   * No celular (abaixo de 768 px), a linha vira um cartão (E-05 da auditoria de UX): `title` vai em cima, inteiro;
   * `status` fica ao lado do título; as outras colunas vão embaixo, cada uma com o nome dela. Sem nenhuma coluna
   * `title`, a tabela continua tabela também no celular.
   */
  card?: 'title' | 'status';
  /** No cartão, esta coluna some nesta linha (o normal, como "Ativa", não ocupa espaço; o diferente aparece). */
  cardOmit?: (row: T) => boolean;
  /** No cartão, a coluna `status` mostra só isto ao lado do título (o selo curto)... */
  cardCell?: (row: T) => ReactNode;
  /** ...e isto embaixo do título, na largura toda (o motivo do estado). */
  cardDetail?: (row: T) => ReactNode;
}

/** Abaixo de 768 px: a largura em que as tabelas de cadastro viram cartões. */
export const CARD_LIST_QUERY = '(max-width: 47.98rem)';

export interface DataTableProps<T> {
  /** Descrição da tabela para leitor de tela. */
  caption: string;
  columns: Column<T>[];
  rows: T[] | undefined;
  rowKey: (row: T) => string;
  /**
   * A página recebida (paginação na API) ou cortada no navegador (`useClientPage`): a tabela só mostra a página e avisa
   * as mudanças.
   */
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  /** Com ele, a paginação oferece o tamanho da página ("Por página"). */
  onPageSizeChange?: (pageSize: number) => void;
  /** Filtros (campos controlados pelo chamador), numa linha acima da tabela. */
  filters?: ReactNode;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  emptyTitle?: string;
  emptyDescription?: string;
  onRowClick?: (row: T) => void;
}

const numberFormat = new Intl.NumberFormat('pt-BR');

export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  filters,
  loading = false,
  error,
  onRetry,
  emptyTitle = 'Nada encontrado',
  emptyDescription = 'Ajuste os filtros ou tente mais tarde.',
  onRowClick,
}: DataTableProps<T>) {
  const narrow = useMediaQuery(CARD_LIST_QUERY);
  const cards = narrow && columns.some((column) => column.card === 'title');
  let body: ReactNode;
  if (error) body = <ErrorState error={error} onRetry={onRetry} />;
  else if (loading || !rows) body = <LoadingState rows={Math.min(pageSize, 5)} />;
  else if (rows.length === 0) body = <EmptyState title={emptyTitle} description={emptyDescription} />;
  else if (cards)
    body = (
      <CardList
        caption={caption}
        columns={columns}
        rows={rows}
        rowKey={rowKey}
        onRowClick={onRowClick}
        page={page}
      />
    );
  else
    body = (
      <TableFrame
        label={`Tabela: ${caption}`}
        scrollKey={page}
        data-tour="tabela"
        className="glass rounded-panel"
      >
        <table className="w-full text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead className="text-left text-xs text-muted-foreground">
            <tr>
              {columns.map((column) => (
                <th key={column.key} scope="col" className={cn('px-4 py-3 font-medium', column.className)}>
                  {column.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="tabular-nums">
            {rows.map((row) => (
              <tr
                key={rowKey(row)}
                className={cn('border-t', onRowClick && 'cursor-pointer hover:bg-foreground/[0.04]')}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
              >
                {columns.map((column) => (
                  <td key={column.key} className={cn('px-4 py-2.5 align-top', column.className)}>
                    {column.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </TableFrame>
    );

  return (
    <div className="space-y-3">
      {filters && (
        <div data-tour="filtros" className="flex flex-wrap items-end gap-2">
          {filters}
        </div>
      )}
      {body}
      <Pagination
        page={page}
        pageSize={pageSize}
        total={total}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        busy={loading}
        touch
      />
    </div>
  );
}

/** O que conta como controle dentro do cartão: um toque nele não abre o item. */
const CONTROLS = 'a, button, input, select, textarea, summary, [role="button"]';

/**
 * As linhas como cartões, no celular (E-05): uma lista com o nome da tabela, um item por linha. O título vai inteiro em
 * cima (o identificador não quebra em pedaços), o estado fica ao lado, com o ícone e o rótulo que a coluna já traz, e o
 * resto embaixo, cada dado com o nome da coluna. O cartão inteiro é o alvo de toque: tocar fora de um controle aciona o
 * primeiro controle do título (o que abre o item), que continua sendo o caminho pelo teclado.
 */
function CardList<T>({
  caption,
  columns,
  rows,
  rowKey,
  onRowClick,
  page,
}: Pick<DataTableProps<T>, 'caption' | 'columns' | 'rowKey' | 'onRowClick' | 'page'> & { rows: T[] }) {
  const title = columns.find((column) => column.card === 'title');
  const status = columns.find((column) => column.card === 'status');
  const rest = columns.filter((column) => column.card === undefined);
  return (
    <TableFrame
      label={`Lista: ${caption}`}
      scrollKey={page}
      data-tour="tabela"
      className="glass rounded-panel"
    >
      <ul aria-label={caption} className="divide-y">
        {rows.map((row) => (
          <li
            key={rowKey(row)}
            className="min-h-11 space-y-1.5 p-3 text-sm"
            onClick={(event) => {
              if ((event.target as Element).closest(CONTROLS)) return;
              if (onRowClick) onRowClick(row);
              else
                event.currentTarget.querySelector<HTMLElement>(`[data-card-title] :is(${CONTROLS})`)?.click();
            }}
          >
            <div className="flex items-start justify-between gap-3">
              <div data-card-title className="min-w-0 flex-1 wrap-anywhere">
                {title?.cell(row)}
              </div>
              {status && !status.cardOmit?.(row) && (
                <div className="shrink-0 text-right">{(status.cardCell ?? status.cell)(row)}</div>
              )}
            </div>
            {status?.cardDetail && !status.cardOmit?.(row) && status.cardDetail(row)}
            {rest.length > 0 && (
              <dl className="space-y-0.5 text-xs">
                {rest
                  .filter((column) => !column.cardOmit?.(row))
                  .map((column) => (
                    <div key={column.key} className="flex flex-wrap gap-x-1">
                      <dt className="text-muted-foreground">{column.header}:</dt>
                      <dd className="min-w-0 wrap-anywhere">{column.cell(row)}</dd>
                    </div>
                  ))}
              </dl>
            )}
          </li>
        ))}
      </ul>
    </TableFrame>
  );
}

/**
 * O quadro de toda tabela do painel (pedido do responsável de 08/12/2026: a tabela não cresce com o conteúdo). A classe
 * `table-frame`, da base visual (a mesma do console), dá a altura máxima que encaixa na janela, a rolagem por dentro nos
 * dois sentidos e o cabeçalho fixo. O quadro tem o nome da tabela e recebe foco, para rolar pelo teclado; ao trocar de
 * página (`scrollKey`), volta ao topo. `relative`: o texto só para leitor de tela (posição absoluta) fica preso ao quadro
 * e não alarga a página.
 */
export function TableFrame({
  label,
  scrollKey,
  className,
  children,
  ...props
}: Omit<ComponentProps<'div'>, 'role' | 'tabIndex' | 'aria-label' | 'ref'> & {
  /** O nome da área que rola ("Tabela: Principais IPs"). */
  label: string;
  /** Mudou (a página, o filtro), a rolagem volta ao topo. */
  scrollKey?: unknown;
}) {
  const frame = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (frame.current) frame.current.scrollTop = 0;
  }, [scrollKey]);
  return (
    <div
      {...props}
      ref={frame}
      role="region"
      aria-label={label}
      tabIndex={0}
      className={cn('table-frame relative focus-visible:outline-2 focus-visible:outline-ring', className)}
    >
      {children}
    </div>
  );
}

/**
 * A paginação padrão do painel, na API ou no navegador: "1–25 de 134", o tamanho da página ("Por página", com
 * `onPageSizeChange`) e os botões de página anterior e seguinte, com "Página 1 de 6".
 */
export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = PAGE_SIZE_OPTIONS,
  busy = false,
  touch = false,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  /** Com ele, o seletor do tamanho da página; a troca volta à primeira página (quem chama decide). */
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: readonly number[];
  busy?: boolean;
  /** Abaixo de 768 px, os botões com 44 px, a regra de toque do painel (E-11). Ligado nas tabelas de cadastro. */
  touch?: boolean;
}) {
  const sizeId = useId();
  const lastPage = Math.max(1, Math.ceil(total / pageSize));
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);
  const loading = busy;
  const sizes = pageSizeOptions.includes(pageSize)
    ? pageSizeOptions
    : [...pageSizeOptions, pageSize].sort((a, b) => a - b);
  return (
    <nav
      aria-label="Paginação"
      className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 text-sm text-muted-foreground"
    >
      <span aria-live="polite">
        {numberFormat.format(first)}–{numberFormat.format(last)} de {numberFormat.format(total)}
      </span>
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {onPageSizeChange && (
          <span className="flex items-center gap-1.5">
            <label htmlFor={sizeId}>Por página</label>
            <select
              id={sizeId}
              value={pageSize}
              disabled={loading}
              onChange={(event) => onPageSizeChange(Number(event.target.value))}
              className={cn(
                'h-8 rounded-full border border-border-strong bg-surface-raised px-2 text-sm text-foreground',
                touch && 'max-md:h-11',
              )}
            >
              {sizes.map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </span>
        )}
        <span className="flex items-center gap-1">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onPageChange(page - 1)}
            disabled={page <= 1 || loading}
            aria-label="Página anterior"
            className={touch ? 'max-md:size-11' : undefined}
          >
            <ChevronLeft aria-hidden />
          </Button>
          <span>
            Página {page} de {lastPage}
          </span>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onPageChange(page + 1)}
            disabled={page >= lastPage || loading}
            aria-label="Próxima página"
            className={touch ? 'max-md:size-11' : undefined}
          >
            <ChevronRight aria-hidden />
          </Button>
        </span>
      </span>
    </nav>
  );
}
