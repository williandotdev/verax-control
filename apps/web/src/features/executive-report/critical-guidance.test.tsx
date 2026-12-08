import { render } from '@testing-library/react';
import type { CriticalGuidanceSummary } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { onTimeShare } from './critical-guidance';
import { criticalGuidancePages } from './critical-guidance-pages';
import { DurationValue } from './document-parts';

const guidance = (changes: Partial<CriticalGuidanceSummary>): CriticalGuidanceSummary => ({
  from: '2026-11-01T03:00:00.000Z',
  to: '2026-12-01T02:59:59.999Z',
  total: 0,
  met: 0,
  late: 0,
  open: 0,
  averageBusinessMs: null,
  ...changes,
});

describe('relatório executivo: o prazo dos críticos', () => {
  it('a parte no prazo é entre os que fecharam a conta (no prazo ou não)', () => {
    expect(onTimeShare(guidance({ total: 4, met: 3, late: 1 }))).toBe(75);
    expect(onTimeShare(guidance({ total: 1, open: 1 }))).toBeNull();
  });

  it('sem a rota ou sem crítico no período, a página não entra no PDF', () => {
    expect(criticalGuidancePages('month', null)).toEqual([]);
    expect(criticalGuidancePages('month', guidance({}))).toEqual([]);
    const [page] = criticalGuidancePages(
      'week',
      guidance({ total: 2, met: 1, late: 1, averageBusinessMs: 5_400_000 }),
    );
    expect(page?.key).toBe('prazo-dos-criticos');
    expect(page?.title).toBe('50% dos críticos orientados no prazo.');
    const [onlyOpen] = criticalGuidancePages('month', guidance({ total: 1, open: 1 }));
    expect(onlyOpen?.title).toBe('1 incidente crítico no mês.');
  });

  it('a duração no cartão: as unidades menores, o texto igual', () => {
    const { container } = render(<DurationValue text="1 h 30 min" />);
    expect(container.textContent).toBe('1 h 30 min');
    expect([...container.querySelectorAll('small')].map((item) => item.textContent)).toEqual([' h', ' min']);
    expect(render(<DurationValue text="—" />).container.innerHTML).toBe('—');
  });
});
