import type { IncidentsReport, SummaryReport } from '@verax/shared';
import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { alertsPages } from './alerts-pages';
import { dailyInPeriod, hasResponse, topAssignees, topSources } from './period-reports';
import { responsePages } from './response-pages';
import { ResponseCharts } from './response-section';

const day = (date: string, critical = 0, high = 0, medium = 0, low = 0) => ({
  date,
  critical,
  high,
  medium,
  low,
});

const summary = (changes: Partial<SummaryReport['findings']> = {}): SummaryReport => ({
  period: 'custom',
  from: '2026-11-23T03:00:00.000Z',
  to: '2026-11-30T02:59:59.999Z',
  findings: {
    total: 12,
    bySeverity: { critical: 1, high: 3, medium: 4, low: 4 },
    byStatus: { new: 5, investigating: 2, legitimate: 1, resolved: 4 },
    bySource: [
      { source: 'waf', count: 2 },
      { source: 'guardduty', count: 7 },
      { source: 'cloudtrail', count: 3 },
      { source: 'vpc', count: 0 },
    ],
    ...changes,
  },
  incidents: { opened: 2, resolved: 1, open: 1, bySeverity: { critical: 1, high: 1, medium: 0, low: 0 } },
  meanTimeToTriageMinutes: 30,
  meanTimeToResolveMinutes: 120,
  daily: [
    day('2026-11-23', 1, 1),
    day('2026-11-24', 0, 2, 4),
    day('2026-11-29', 0, 0, 0, 3),
    day('2026-11-30', 0, 0, 0, 1),
  ],
});

const author = (id: string, name: string) => ({ id, name });

const response = (changes: Partial<IncidentsReport> = {}): IncidentsReport => ({
  period: 'custom',
  from: '2026-11-01T03:00:00.000Z',
  to: '2026-12-01T02:59:59.999Z',
  bySeverity: [
    { severity: 'critical', opened: 2, resolved: 1, meanTimeToResolveMinutes: 200 },
    { severity: 'high', opened: 3, resolved: 3, meanTimeToResolveMinutes: 45 },
    { severity: 'medium', opened: 0, resolved: 0, meanTimeToResolveMinutes: null },
    { severity: 'low', opened: 1, resolved: 0, meanTimeToResolveMinutes: null },
  ],
  byAssignee: [
    { assignee: author('00000000-0000-4000-8000-000000000001', 'Ana'), open: 1, resolved: 3 },
    { assignee: null, open: 2, resolved: 0 },
    { assignee: author('00000000-0000-4000-8000-000000000002', 'Bruno'), open: 0, resolved: 1 },
  ],
  items: [],
  ...changes,
});

afterEach(cleanup);

describe('relatório executivo: os alertas do período (o Resumo que era aba de Detecções)', () => {
  it('por dia: o último dia em UTC (as três últimas horas do período em São Paulo) entra no último dia', () => {
    const rows = dailyInPeriod(summary().daily, '2026-11-23', '2026-11-29');
    expect(rows.map((row) => row.date)).toEqual(['2026-11-23', '2026-11-24', '2026-11-29']);
    expect(rows.at(-1)).toEqual(day('2026-11-29', 0, 0, 0, 4));
  });

  it('as fontes com alerta, da que mais gerou para a que menos, com o nome de tela', () => {
    expect(topSources(summary(), 2)).toEqual([
      { label: 'GuardDuty', count: 7 },
      { label: 'CloudTrail', count: 3 },
    ]);
  });

  it('a página do PDF: por dia, por status e por fonte; sem alerta (ou sem a rota), não entra', () => {
    expect(alertsPages('week', '2026-11-23', '2026-11-29', null)).toEqual([]);
    expect(alertsPages('week', '2026-11-23', '2026-11-29', summary({ total: 0 }))).toEqual([]);
    const [page] = alertsPages('week', '2026-11-23', '2026-11-29', summary());
    expect(page?.key).toBe('alertas');
    expect(page?.title).toBe('12 alertas na semana.');
    const { container } = render(<>{page?.body}</>);
    // Uma coluna por dia da semana com alerta; os status e as fontes em barras.
    expect([...container.querySelectorAll('.exec-day')].map((node) => node.textContent)).toEqual([
      '23/11',
      '24/11',
      '29/11',
    ]);
    const labels = [...container.querySelectorAll('.exec-rank-label')].map((node) => node.textContent);
    expect(labels).toEqual(['Novo', 'Em análise', 'Legítimo', 'Resolvido', 'GuardDuty', 'CloudTrail', 'WAF']);
  });
});

describe('relatório executivo: a resposta a incidentes (era aba de Detecções)', () => {
  it('os responsáveis com mais incidentes; sem responsável, "Ninguém"', () => {
    expect(topAssignees(response(), 2)).toEqual([
      { key: '00000000-0000-4000-8000-000000000001', name: 'Ana', open: 1, resolved: 3 },
      { key: 'ninguem', name: 'Ninguém', open: 2, resolved: 0 },
    ]);
  });

  it('sem nada no período (ou sem a rota), a parte não entra', () => {
    const empty = response({
      bySeverity: response().bySeverity.map((row) => ({ ...row, opened: 0, resolved: 0 })),
      byAssignee: [],
    });
    expect(hasResponse(null)).toBe(false);
    expect(hasResponse(empty)).toBe(false);
    expect(responsePages('month', empty)).toEqual([]);
    const { container } = render(<ResponseCharts response={empty} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('a página do PDF: abertos e resolvidos por severidade, com o tempo até resolver, e por responsável', () => {
    const [page] = responsePages('month', response());
    expect(page?.key).toBe('resposta-a-incidentes');
    expect(page?.title).toBe('4 incidentes resolvidos no mês.');
    const { container } = render(<>{page?.body}</>);
    const [bySeverity, byAssignee] = [...container.querySelectorAll('svg')];
    // Uma barra fina por série, cada uma com o número; a nota é o tempo médio até resolver.
    expect(
      [...(bySeverity?.querySelectorAll('.exec-rank-small') ?? [])].map((node) => node.textContent),
    ).toEqual(['2', '1', '3', '3', '0', '0', '1', '0']);
    expect(
      [...(bySeverity?.querySelectorAll('.exec-rank-note') ?? [])].map((node) => node.textContent),
    ).toEqual(['resolve em 3 h 20 min', 'resolve em 45 min']);
    expect(
      [...(byAssignee?.querySelectorAll('.exec-rank-label') ?? [])].map((node) => node.textContent),
    ).toEqual(['Ana', 'Ninguém', 'Bruno']);
  });

  it('na tela: as barras por severidade e por responsável, com os números escritos', () => {
    render(<ResponseCharts response={response()} />);
    const severity = screen.getByRole('figure', { name: 'Por severidade' });
    const [critical] = within(severity).getAllByRole('listitem');
    expect(critical).toHaveTextContent('2 abertos · 1 resolvido');
    expect(critical).toHaveTextContent('Tempo médio até resolver: 3 h 20 min');
    const people = screen.getByRole('figure', { name: 'Os 3 responsáveis com mais incidentes' });
    expect(within(people).getAllByRole('listitem')[0]).toHaveTextContent('Ana1 em aberto · 3 resolvidos');
  });
});
