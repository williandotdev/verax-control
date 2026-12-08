import type { RiskMapSummary } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { riskMapPages } from './risk-map-pages';
import { formatMaturity } from './risk-map-summary';

const riskMap = (changes: Partial<RiskMapSummary>): RiskMapSummary => ({
  maturity: null,
  risks: { open: 0, byLevel: { low: 0, medium: 0, high: 0, critical: 0 }, cells: [] },
  review: { lastReviewedAt: null, dueAt: null, overdue: false },
  ...changes,
});

describe('relatório executivo: maturidade e mapa de riscos', () => {
  it('sem a rota, sem diagnóstico e sem risco em aberto, nenhuma página entra no PDF', () => {
    expect(riskMapPages(null)).toEqual([]);
    expect(riskMapPages(riskMap({}))).toEqual([]);
  });

  it('uma página para cada parte com dado: a maturidade e o mapa', () => {
    const scores = (['govern', 'identify', 'protect', 'detect', 'respond', 'recover'] as const).map(
      (item) => ({ function: item, score: 2.5 }),
    );
    const full = riskMap({
      maturity: { assessedAt: '2026-11-28T12:00:00.000Z', kind: 'reassessment', overall: 2.46, scores },
      risks: {
        open: 3,
        byLevel: { low: 1, medium: 0, high: 1, critical: 1 },
        cells: [{ probability: 5, impact: 5, count: 1 }],
      },
      review: {
        lastReviewedAt: '2026-10-29T12:00:00.000Z',
        dueAt: '2026-11-30T12:00:00.000Z',
        overdue: true,
      },
    });
    const pages = riskMapPages(full);
    expect(pages.map((page) => page.key)).toEqual(['maturidade', 'mapa-de-riscos']);
    expect(pages[0]?.title).toBe('Maturidade 2,5 de 5: repetível.');
    expect(pages[1]?.title).toBe('3 riscos em aberto.');
    expect(pages[1]?.subtitle).toContain('a revisão venceu em');
    expect(formatMaturity(3)).toBe('3,0');
  });
});
