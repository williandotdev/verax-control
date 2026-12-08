import type { AccessReviewStatusView } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { hasAccessReview } from './access-review';
import { accessReviewPages } from './access-review-pages';

const status = (changes: Partial<AccessReviewStatusView>): AccessReviewStatusView => ({
  state: 'never',
  lastCompletedAt: null,
  lastCompletedBy: null,
  dueAt: null,
  identities: 0,
  toRemove: 0,
  inProgress: null,
  ...changes,
});

describe('relatório executivo: a revisão de acessos', () => {
  it('sem a rota ou sem revisão nenhuma, a página não entra no PDF', () => {
    expect(hasAccessReview(null)).toBe(false);
    expect(accessReviewPages(null)).toEqual([]);
    expect(accessReviewPages(status({}))).toEqual([]);
  });

  it('com a última concluída, a página diz a situação e quando vence', () => {
    const [page] = accessReviewPages(
      status({
        state: 'overdue',
        lastCompletedAt: '2026-08-01T12:00:00.000Z',
        lastCompletedBy: { id: null, name: 'Marina Alves' },
        dueAt: '2026-10-30T12:00:00.000Z',
        identities: 12,
        toRemove: 2,
      }),
    );
    expect(page?.key).toBe('revisao-de-acessos');
    expect(page?.title).toBe('Acessos privilegiados: revisão vencida.');
    expect(page?.subtitle).toContain('por Marina Alves');
  });
});
