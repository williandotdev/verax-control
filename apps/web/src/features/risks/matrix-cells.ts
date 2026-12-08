/** Uma célula da matriz 5×5: a probabilidade e o impacto. */
export interface MatrixCell {
  probability: number;
  impact: number;
}

export const cellKey = (cell: MatrixCell): string => `${cell.probability}-${cell.impact}`;

export function parseCellKey(value: string | null): MatrixCell | null {
  const match = /^([1-5])-([1-5])$/.exec(value ?? '');
  if (!match) return null;
  return { probability: Number(match[1]), impact: Number(match[2]) };
}
