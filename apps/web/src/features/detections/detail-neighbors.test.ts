import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { DetectionSelection } from './url-state';
import { type DetectionItem, neighborsOf, useDetailNeighbors } from './detail-neighbors';

const A = '018f2c1e-0000-7000-8000-00000000000a';
const B = '018f2c1e-0000-7000-8000-00000000000b';
const C = '018f2c1e-0000-7000-8000-00000000000c';
const D = '018f2c1e-0000-7000-8000-00000000000d';
const finding = (id: string): DetectionItem => ({ kind: 'finding', id });
const order: DetectionItem[] = [finding(A), finding(B), finding(C)];

describe('os vizinhos do item aberto na lista', () => {
  it('o do meio tem os dois; as pontas, só um', () => {
    expect(neighborsOf(order, finding(B))).toEqual({
      index: 1,
      total: 3,
      previous: finding(A),
      next: finding(C),
    });
    expect(neighborsOf(order, finding(A))).toMatchObject({ index: 0, previous: null });
    expect(neighborsOf(order, finding(C))).toMatchObject({ index: 2, next: null });
  });

  it('fora da página da lista (a lista agrupada, o alerta de dentro do caso, outra página), sozinho ou sem nada aberto: nenhum', () => {
    expect(neighborsOf(order, null)).toBeUndefined();
    expect(neighborsOf(order, { kind: 'case', id: A })).toBeUndefined();
    expect(neighborsOf(order, finding('018f2c1e-0000-7000-8000-0000000000ff'))).toBeUndefined();
    expect(neighborsOf(order.slice(0, 1), finding(A))).toBeUndefined();
    expect(neighborsOf([], finding(A))).toBeUndefined();
  });

  it('na lista de incidentes, o alerta fora de incidente também é vizinho', () => {
    const mixed: DetectionItem[] = [{ kind: 'incident', id: A }, finding(B)];
    expect(neighborsOf(mixed, { kind: 'incident', id: A })?.next).toEqual(finding(B));
  });

  it('o item que saiu da lista relida: os vizinhos do lugar que ele ocupava', () => {
    // B estava no meio (posição 1) e saiu: o próximo é C, que ocupou o lugar dele; o anterior, A.
    const reread = [finding(A), finding(C), finding(D)];
    expect(neighborsOf(reread, finding(B), { item: finding(B), index: 1 })).toEqual({
      index: null,
      total: 3,
      previous: finding(A),
      next: finding(C),
    });
    // Era o último: só o anterior. Era o primeiro: só o próximo.
    expect(neighborsOf([finding(A), finding(B)], finding(C), { item: finding(C), index: 2 })).toMatchObject({
      previous: finding(B),
      next: null,
    });
    expect(neighborsOf([finding(B)], finding(A), { item: finding(A), index: 0 })).toMatchObject({
      previous: null,
      next: finding(B),
    });
    // A posição guardada é de outro item, ou a página ficou vazia: nenhum.
    expect(neighborsOf(reread, finding(B), { item: finding(A), index: 0 })).toBeUndefined();
    expect(neighborsOf([], finding(B), { item: finding(B), index: 1 })).toBeUndefined();
  });
});

describe('useDetailNeighbors: a posição guardada enquanto a janela está aberta', () => {
  const render = (initial: { order: readonly DetectionItem[]; selection: DetectionSelection }) =>
    renderHook(({ order, selection }) => useDetailNeighbors(order, selection), { initialProps: initial });

  it('decidido, o item sai da lista relida e "Próximo" leva ao que ocupou o lugar dele', () => {
    const hook = render({ order, selection: finding(B) });
    expect(hook.result.current).toMatchObject({ index: 1, next: finding(C) });
    // A lista relida, sem B (a fila "a validar" depois de "Ainda não sei").
    const reread = [finding(A), finding(C), finding(D)];
    hook.rerender({ order: reread, selection: finding(B) });
    expect(hook.result.current).toEqual({ index: null, total: 3, previous: finding(A), next: finding(C) });
    // "Próximo": C, agora na posição 1 da lista relida.
    hook.rerender({ order: reread, selection: finding(C) });
    expect(hook.result.current).toMatchObject({ index: 1, previous: finding(A), next: finding(D) });
  });

  it('fechar esquece a posição: reaberto fora da lista (o radar, um link), o item não ganha vizinhos velhos', () => {
    const hook = render({ order, selection: finding(B) });
    hook.rerender({ order, selection: null });
    expect(hook.result.current).toBeUndefined();
    hook.rerender({ order: [finding(A), finding(C)], selection: finding(B) });
    expect(hook.result.current).toBeUndefined();
  });
});
