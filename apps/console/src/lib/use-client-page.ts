import { useState } from 'react';

/** Os tamanhos de página que a paginação oferece (os mesmos do painel). */
export const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

export interface ClientPage<T> {
  /** As linhas da página atual. */
  rows: T[];
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

/**
 * Paginação no navegador, o mesmo desenho do painel (`apps/web/src/lib/use-client-page.ts`): as listas do console vêm
 * inteiras do plano de controle e são limitadas pelo tamanho da frota (os clientes, as versões, os nós). Corta a página
 * atual, mantém a página dentro do total quando a lista encolhe e, com `resetKey`, volta à primeira página quando o
 * filtro muda.
 */
export function useClientPage<T>(
  rows: readonly T[],
  { pageSize: initialSize = 25, resetKey }: { pageSize?: number; resetKey?: string } = {},
): ClientPage<T> {
  const [state, setState] = useState({ key: resetKey, page: 1, pageSize: initialSize });
  const total = rows.length;
  const lastPage = Math.max(1, Math.ceil(total / state.pageSize));
  const page = state.key === resetKey ? Math.min(state.page, lastPage) : 1;
  return {
    rows: rows.slice((page - 1) * state.pageSize, page * state.pageSize),
    page,
    pageSize: state.pageSize,
    total,
    onPageChange: (next) => setState((previous) => ({ ...previous, key: resetKey, page: next })),
    onPageSizeChange: (size) => setState({ key: resetKey, page: 1, pageSize: size }),
  };
}
