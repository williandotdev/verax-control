import { describe, expect, it } from 'vitest';
import { type DetectionItem, neighborsOf } from './detail-neighbors';

const A = '018f2c1e-0000-7000-8000-00000000000a';
const B = '018f2c1e-0000-7000-8000-00000000000b';
const C = '018f2c1e-0000-7000-8000-00000000000c';
const order: DetectionItem[] = [
  { kind: 'finding', id: A },
  { kind: 'finding', id: B },
  { kind: 'finding', id: C },
];

describe('os vizinhos do item aberto na lista', () => {
  it('o do meio tem os dois; as pontas, só um', () => {
    expect(neighborsOf(order, { kind: 'finding', id: B })).toEqual({
      index: 1,
      total: 3,
      previous: { kind: 'finding', id: A },
      next: { kind: 'finding', id: C },
    });
    expect(neighborsOf(order, { kind: 'finding', id: A })).toMatchObject({ index: 0, previous: null });
    expect(neighborsOf(order, { kind: 'finding', id: C })).toMatchObject({ index: 2, next: null });
  });

  it('fora da lista (o radar, um link, o alerta de dentro do caso), sozinho ou sem nada aberto: nenhum', () => {
    expect(neighborsOf(order, null)).toBeUndefined();
    expect(neighborsOf(order, { kind: 'case', id: A })).toBeUndefined();
    expect(
      neighborsOf(order, { kind: 'finding', id: '018f2c1e-0000-7000-8000-0000000000ff' }),
    ).toBeUndefined();
    expect(neighborsOf(order.slice(0, 1), { kind: 'finding', id: A })).toBeUndefined();
    expect(neighborsOf([], { kind: 'finding', id: A })).toBeUndefined();
  });

  it('na lista de incidentes, o alerta fora de incidente também é vizinho', () => {
    const mixed: DetectionItem[] = [
      { kind: 'incident', id: A },
      { kind: 'finding', id: B },
    ];
    expect(neighborsOf(mixed, { kind: 'incident', id: A })?.next).toEqual({ kind: 'finding', id: B });
  });
});
