import { ChevronLeft, ChevronRight } from 'lucide-react';
import { type ComponentProps, type ReactNode, useEffect, useId, useRef } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';
import { PAGE_SIZE_OPTIONS, useClientPage } from '@/lib/use-client-page';

const numberFormat = new Intl.NumberFormat('pt-BR');

/**
 * O quadro de toda tabela do console, o mesmo desenho do painel (`apps/web/src/components/data-table.tsx`; pedido do
 * responsável de 08/12/2026: a tabela não cresce com o conteúdo). A classe `table-frame`, da base visual, dá a altura
 * máxima que encaixa na janela, a rolagem por dentro nos dois sentidos e o cabeçalho fixo. O quadro tem o nome da
 * tabela e recebe foco, para rolar pelo teclado; ao trocar de página (`scrollKey`), volta ao topo.
 */
export function TableFrame({
  label,
  scrollKey,
  className,
  children,
  ...props
}: Omit<ComponentProps<'div'>, 'role' | 'tabIndex' | 'aria-label' | 'ref'> & {
  /** O nome da área que rola ("Tabela: Clientes"). */
  label: string;
  /** Mudou (a página), a rolagem volta ao topo. */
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
      className={cn(
        'table-frame relative rounded-field border bg-surface focus-visible:outline-2 focus-visible:outline-ring',
        className,
      )}
    >
      {children}
    </div>
  );
}

/**
 * A paginação padrão, a mesma do painel: "1–25 de 134", o tamanho da página ("Por página") e os botões de página
 * anterior e seguinte, com "Página 1 de 6". Some quando a lista cabe no menor tamanho de página.
 */
export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
}) {
  const sizeId = useId();
  if (total <= PAGE_SIZE_OPTIONS[0]) return null;
  const lastPage = Math.max(1, Math.ceil(total / pageSize));
  const first = (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);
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
              onChange={(event) => onPageSizeChange(Number(event.target.value))}
              className="h-8 rounded-full border border-border-strong bg-surface-raised px-2 text-sm text-foreground"
            >
              {PAGE_SIZE_OPTIONS.map((size) => (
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
            size="icon"
            className="size-8"
            onClick={() => onPageChange(page - 1)}
            disabled={page <= 1}
            aria-label="Página anterior"
          >
            <ChevronLeft aria-hidden />
          </Button>
          <span>
            Página {page} de {lastPage}
          </span>
          <Button
            variant="ghost"
            size="icon"
            className="size-8"
            onClick={() => onPageChange(page + 1)}
            disabled={page >= lastPage}
            aria-label="Próxima página"
          >
            <ChevronRight aria-hidden />
          </Button>
        </span>
      </span>
    </nav>
  );
}

/**
 * A tabela que cresce com a lista (os clientes, as versões, os nós): o quadro que rola por dentro e a paginação no
 * navegador, 25 por página. `children` recebe as linhas da página e devolve a `<table>`.
 */
export function PagedTable<T>({
  label,
  rows,
  className,
  children,
}: {
  label: string;
  rows: readonly T[];
  className?: string;
  children: (rows: T[]) => ReactNode;
}) {
  const paged = useClientPage(rows);
  return (
    <div className="space-y-2">
      <TableFrame label={label} scrollKey={paged.page} className={className}>
        {children(paged.rows)}
      </TableFrame>
      <Pagination {...paged} />
    </div>
  );
}
