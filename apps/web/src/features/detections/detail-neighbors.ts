import { useState } from 'react';
import type { DetectionSelection } from './url-state';

/** Um item da lista: o alerta, o caso ou o incidente. */
export type DetectionItem = NonNullable<DetectionSelection>;

/** O item aberto e os vizinhos dele na página da lista que está na tela, para passar de um a outro sem fechar. */
export interface DetailNeighbors {
  /**
   * A posição do item aberto (a partir de 0) na página. `null` quando ele saiu da lista relida (decidido, triado, fora do
   * filtro de agora): os vizinhos são os do lugar que ele ocupava.
   */
  index: number | null;
  /** Quantos a página tem agora. */
  total: number;
  previous: DetectionItem | null;
  next: DetectionItem | null;
}

/** A última posição conhecida do item aberto na lista da tela. */
export interface KnownPosition {
  item: DetectionItem;
  index: number;
}

const sameItem = (a: DetectionItem, b: DetectionItem) => a.kind === b.kind && a.id === b.id;

/**
 * Os vizinhos do item aberto na ordem da página da lista que está na tela, venha ele de onde vier (a lista, o radar, um link).
 * Fora dela (a lista agrupada das vulnerabilidades, o alerta de dentro do caso, um item de outra página) ou sozinho na
 * página, nenhum: a janela fica sem "Anterior" e "Próximo".
 *
 * Com `last`, a posição que o item ocupava: se ele saiu da lista relida depois de uma decisão (a fila "a validar", os casos
 * pendentes), o próximo é o que ocupou o lugar dele e o anterior, o que vinha antes. Assim a triagem em sequência continua
 * sem fechar a janela.
 */
export function neighborsOf(
  order: readonly DetectionItem[],
  selection: DetectionSelection,
  last: KnownPosition | null = null,
): DetailNeighbors | undefined {
  if (selection === null) return undefined;
  const index = order.findIndex((item) => sameItem(item, selection));
  if (index >= 0) {
    if (order.length < 2) return undefined;
    return {
      index,
      total: order.length,
      previous: order[index - 1] ?? null,
      next: order[index + 1] ?? null,
    };
  }
  if (last === null || !sameItem(last.item, selection)) return undefined;
  const at = Math.min(last.index, order.length);
  const previous = order[at - 1] ?? null;
  const next = order[at] ?? null;
  if (previous === null && next === null) return undefined;
  return { index: null, total: order.length, previous, next };
}

/**
 * `neighborsOf` com a memória da última posição do item aberto: enquanto ele está na lista, a posição fica guardada; sem
 * nada aberto, ela é esquecida (reaberto depois pelo radar ou por um link, fora da lista, o item não ganha vizinhos velhos).
 */
export function useDetailNeighbors(
  order: readonly DetectionItem[],
  selection: DetectionSelection,
): DetailNeighbors | undefined {
  const [last, setLast] = useState<KnownPosition | null>(null);
  const index = selection === null ? -1 : order.findIndex((item) => sameItem(item, selection));
  const known = selection !== null && index >= 0 ? { item: selection, index } : null;
  // A posição da renderização anterior, atualizada durante a renderização (o padrão do React para guardar o que veio antes).
  const outdated =
    known !== null
      ? last === null || !sameItem(last.item, known.item) || last.index !== known.index
      : selection === null && last !== null;
  if (outdated) setLast(known);
  return neighborsOf(order, selection, known ?? last);
}
