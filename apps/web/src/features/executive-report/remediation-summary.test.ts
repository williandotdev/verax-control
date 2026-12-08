import type { ExecutiveReport, RemediationAction, RemediationSummary } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { nextActions, remediationPages } from './remediation-pages';
import { hasRemediationPlan, periodRemediation, reportMonths } from './remediation-summary';

const action = (id: string, changes: Partial<RemediationAction> = {}): RemediationAction => ({
  id,
  title: `Ação ${id}`,
  description: '',
  priority: 'high',
  origin: { kind: 'manual', id: null, label: null },
  assignee: null,
  dueDate: '2026-12-15',
  targetMonth: '2026-12',
  status: 'todo',
  overdue: false,
  completedAt: null,
  createdBy: null,
  createdAt: '2026-11-01T12:00:00.000Z',
  updatedAt: '2026-11-01T12:00:00.000Z',
  ...changes,
});

const list = <T>(items: T[]) => ({ count: items.length, items });

const summary = (
  month: string,
  done: RemediationAction[],
  changes: Partial<RemediationSummary> = {},
): RemediationSummary => ({
  month,
  asOf: `${month}-28`,
  open: 2,
  done: list(done),
  overdue: list([]),
  upcoming: list([]),
  acceptances: list([]),
  ...changes,
});

// A semana de 30/11 a 06/12/2026, no horário de São Paulo (UTC-3).
const week = {
  kind: 'week',
  start: '2026-11-30',
  end: '2026-12-06',
  current: { from: '2026-11-30T03:00:00.000Z', to: '2026-12-07T02:59:59.999Z' },
} as unknown as ExecutiveReport;

describe('relatório executivo: o plano de correções do período', () => {
  it('a semana que vira o mês pede os dois meses; o mês, só ele', () => {
    expect(reportMonths(week)).toEqual(['2026-11', '2026-12']);
    expect(reportMonths({ start: '2026-11-01', end: '2026-11-30' })).toEqual(['2026-11']);
  });

  it('na semana, só as feitas dentro dela, dos dois meses e sem repetir', () => {
    const before = action('a', { status: 'done', completedAt: '2026-11-30T02:59:59.000Z' });
    const first = action('b', { status: 'done', completedAt: '2026-11-30T03:00:00.000Z' });
    const second = action('c', { status: 'done', completedAt: '2026-12-07T02:59:59.999Z' });
    const after = action('d', { status: 'done', completedAt: '2026-12-07T03:00:00.000Z' });
    const plan = periodRemediation(week, [
      summary('2026-11', [before, first]),
      summary('2026-12', [first, second, after]),
    ]);
    expect(plan?.done.items.map((item) => item.id)).toEqual(['b', 'c']);
    expect(plan?.done.count).toBe(2);
    expect(plan?.asOf).toBe('2026-12-28');
  });

  it('no mês, o resumo como vem; sem resumo, sem seção', () => {
    const month = { kind: 'month', current: week.current } as ExecutiveReport;
    const done = [action('a', { status: 'done', completedAt: '2026-11-10T12:00:00.000Z' })];
    expect(periodRemediation(month, [summary('2026-11', done)])?.done.count).toBe(1);
    expect(periodRemediation(month, [])).toBeNull();
    expect(hasRemediationPlan(null)).toBe(false);
    expect(hasRemediationPlan(periodRemediation(month, [summary('2026-11', [], { open: 0 })]))).toBe(false);
  });

  it('as páginas do PDF: sem dado, a página não entra; os próximos passos põem as atrasadas antes', () => {
    const month = { kind: 'month', current: week.current } as ExecutiveReport;
    const empty = periodRemediation(month, [summary('2026-11', [], { open: 0 })]);
    expect(remediationPages('month', empty)).toEqual([]);
    expect(remediationPages('month', null)).toEqual([]);

    const late = action('late', { overdue: true, dueDate: '2026-11-20' });
    const soon = action('soon');
    const plan = periodRemediation(month, [
      summary('2026-11', [], {
        overdue: list([late]),
        upcoming: list([soon, late]),
        acceptances: list([
          {
            id: '018f2c1e-0000-7000-8000-0000000000aa',
            subject: { kind: 'risk', id: 'r1', label: 'Banco sem réplica' },
            justification: 'Custo',
            acceptedBy: { id: 'u1', name: 'Ana' },
            acceptedAt: '2026-11-01T12:00:00.000Z',
            expiresAt: '2027-05-01T12:00:00.000Z',
            revokedAt: null,
            revokedBy: null,
            state: 'active',
          },
        ]),
      }),
    ]);
    expect(plan && nextActions(plan).map((item) => item.id)).toEqual(['late', 'soon']);
    expect(remediationPages('month', plan).map((page) => page.key)).toEqual([
      'correcoes',
      'proximos-passos',
      'riscos-aceitos',
    ]);
  });
});
