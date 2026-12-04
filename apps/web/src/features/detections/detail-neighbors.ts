import type { DetectionSelection } from './url-state';

/** Um item da lista: o alerta, o caso ou o incidente. */
export type DetectionItem = NonNullable<DetectionSelection>;

/** O item aberto e os vizinhos dele na página da lista que está na tela, para passar de um a outro sem fechar. */
export interface DetailNeighbors {
  /** A posição do item aberto (a partir de 0) e quantos a página tem. */
  index: number;
  total: number;
  previous: DetectionItem | null;
  next: DetectionItem | null;
}

/**
 * Os vizinhos do item aberto na ordem da lista da tela. Fora dela (aberto pelo radar, por um link, ou um alerta de dentro do
 * caso) ou sozinho na página, nenhum: a janela fica sem "Anterior" e "Próximo".
 */
export function neighborsOf(
  order: readonly DetectionItem[],
  selection: DetectionSelection,
): DetailNeighbors | undefined {
  if (selection === null || order.length < 2) return undefined;
  const index = order.findIndex((item) => item.kind === selection.kind && item.id === selection.id);
  if (index < 0) return undefined;
  return {
    index,
    total: order.length,
    previous: order[index - 1] ?? null,
    next: order[index + 1] ?? null,
  };
}
