import type { PostureOverview } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { comparisonLine, formatMinutes, periodPosture, periodTitle, previousName } from './model';

const account = (history: { date: string; score: number }[]) =>
  ({ history }) as unknown as PostureOverview['accounts'][number];

describe('relatório executivo: as contas do painel', () => {
  it('o nome do período e do anterior', () => {
    expect(periodTitle('month', '2026-11-01')).toBe('Novembro de 2026');
    expect(periodTitle('week', '2026-11-23')).toBe('Semana de 23/11 a 29/11/2026');
    expect(previousName('month', '2026-01-01')).toBe('dezembro');
    expect(previousName('week', '2026-11-23')).toBe('a semana de 16/11');
  });

  it('a comparação diz para que lado foi, sem dividir por zero', () => {
    expect(comparisonLine(110, 100, 'month', '2026-11-01')).toBe('10% a mais que em outubro');
    expect(comparisonLine(50, 100, 'week', '2026-11-23')).toBe('50% a menos que na semana de 16/11');
    expect(comparisonLine(7, 7, 'month', '2026-11-01')).toBe('Igual a outubro');
    expect(comparisonLine(7, 7, 'week', '2026-11-23')).toBe('Igual à semana de 16/11');
    expect(comparisonLine(3, 0, 'month', '2026-11-01')).toBe('Nenhum em outubro');
    expect(comparisonLine(3, undefined, 'month', '2026-11-01')).toBe('Sem o período anterior para comparar');
    expect(formatMinutes(null)).toBe('—');
    expect(formatMinutes(90)).toBe('1 h 30 min');
  });

  it('a nota do período: a média das contas por dia, só os dias do período', () => {
    const overview = {
      score: 80,
      warningBelow: 70,
      accounts: [
        account([
          { date: '2026-10-31', score: 10 },
          { date: '2026-11-01', score: 60 },
          { date: '2026-11-30', score: 70 },
        ]),
        account([
          { date: '2026-11-01', score: 80 },
          { date: '2026-11-30', score: 90 },
          { date: '2026-12-01', score: 100 },
        ]),
      ],
    } as PostureOverview;
    expect(periodPosture(overview, '2026-11-01', '2026-11-30')).toEqual({
      score: 80,
      change: 10,
      points: [
        { date: '2026-11-01', score: 70 },
        { date: '2026-11-30', score: 80 },
      ],
      warningBelow: 70,
    });
    expect(periodPosture(overview, '2026-09-01', '2026-09-30')).toBeNull();
    expect(periodPosture(undefined, '2026-11-01', '2026-11-30')).toBeNull();
  });
});
