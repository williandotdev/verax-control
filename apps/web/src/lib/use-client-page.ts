import { useState } from 'react';

/** Os tamanhos de página que a paginação oferece (o maior é o `MAX_PAGE_SIZE` da API). */
export const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

export interface ClientPage<T> {
  /** As linhas da página atual (undefined enquanto a lista carrega). */
  rows: T[] | undefined;
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

/**
 * Paginação no navegador, para a lista pequena e limitada que a API já devolve inteira (os 50 principais IPs, as 14
 * táticas, as últimas 20 revisões): corta a página atual e mantém a página dentro do total quando a lista encolhe. Com
 * `resetKey`, a troca de filtro ou de período volta à primeira página. O resultado vai direto para a `DataTable` ou
 * para a `Pagination`.
 */
export function useClientPage<T>(
  rows: readonly T[] | undefined,
  { pageSize: initialSize = 25, resetKey }: { pageSize?: number; resetKey?: string } = {},
): ClientPage<T> {
  const [state, setState] = useState({ key: resetKey, page: 1, pageSize: initialSize });
  const total = rows?.length ?? 0;
  const lastPage = Math.max(1, Math.ceil(total / state.pageSize));
  const page = state.key === resetKey ? Math.min(state.page, lastPage) : 1;
  return {
    rows: rows?.slice((page - 1) * state.pageSize, page * state.pageSize),
    page,
    pageSize: state.pageSize,
    total,
    onPageChange: (next) => setState((previous) => ({ ...previous, key: resetKey, page: next })),
    onPageSizeChange: (size) => setState({ key: resetKey, page: 1, pageSize: size }),
  };
}

/** O parâmetro da URL com o tamanho da página escolhido nas listas paginadas na API. */
export const PAGE_SIZE_PARAM = 'por_pagina';

/**
 * O tamanho da página guardado na URL (`por_pagina`), para um link levar à mesma visão. Fora dos tamanhos oferecidos,
 * o padrão da tela: a API recusaria um tamanho acima do máximo dela.
 */
export function pageSizeFrom(params: URLSearchParams, fallback: number): number {
  const value = Number(params.get(PAGE_SIZE_PARAM));
  return (PAGE_SIZE_OPTIONS as readonly number[]).includes(value) ? value : fallback;
}

/**
 * A URL com outra página (`pagina`) ou outro tamanho de página (`por_pagina`), sem perder o resto do endereço (o
 * tamanho escolhido continua ao passar de página). Trocar o tamanho volta à primeira página.
 */
export function withPaging(
  previous: URLSearchParams,
  change: { page: number } | { pageSize: number },
): URLSearchParams {
  const next = new URLSearchParams(previous);
  if ('page' in change) next.set('pagina', String(change.page));
  else {
    next.set(PAGE_SIZE_PARAM, String(change.pageSize));
    next.delete('pagina');
  }
  return next;
}
