import { describe, expect, it } from 'vitest';
import {
  currentPeriodStart,
  executiveFileName,
  executivePeriodChoices,
  executivePeriodLabel,
  executiveReport,
  executiveReportQuerySchema,
  executiveReportSchema,
  executiveWindow,
  isFuturePeriod,
  isoWeek,
  lastClosedPeriodStart,
  periodOverPeriod,
  previousPeriodStart,
  saoPauloDate,
} from './executive-report.js';
import {
  incidentsReport,
  mitreReport,
  type ReportFinding,
  type ReportIncident,
  summaryReport,
} from './reports.js';

// 01/12/2026 (terça) às 01:30 em São Paulo (04:30 UTC): em São Paulo já é dezembro.
const NOW = new Date('2026-12-01T04:30:00.000Z');

function finding(occurredAt: string, overrides: Partial<ReportFinding> = {}): ReportFinding {
  return {
    occurredAt,
    createdAt: occurredAt,
    triagedAt: null,
    severity: 'high',
    status: 'new',
    source: 'cloudtrail',
    ruleId: '80202',
    title: 'Trilha desligada',
    accountId: '111122223333',
    actorUser: 'deploy-bot',
    accessKeyId: null,
    sourceIp: '198.51.100.23',
    resource: null,
    mitreTactics: ['Defense Evasion'],
    mitreTechniques: ['T1562.008'],
    incidentId: null,
    exceptionId: null,
    ...overrides,
  };
}

function incident(firstSeenAt: string, overrides: Partial<ReportIncident> = {}): ReportIncident {
  return {
    id: '00000000-0000-4000-8000-000000000001',
    severity: 'critical',
    status: 'open',
    riskScore: 80,
    firstSeenAt,
    createdAt: firstSeenAt,
    resolvedAt: null,
    assignee: { id: 'u1', name: 'Ana Analista' },
    mitreTactics: ['Defense Evasion'],
    ...overrides,
  };
}

describe('relatório executivo: o período em São Paulo', () => {
  it('a data de um instante segue o fuso de São Paulo, não o UTC', () => {
    expect(saoPauloDate(NOW)).toBe('2026-12-01');
    expect(saoPauloDate(new Date('2026-12-01T02:59:59.999Z'))).toBe('2026-11-30');
    expect(saoPauloDate(new Date('2026-12-01T03:00:00.000Z'))).toBe('2026-12-01');
  });

  it('mês: o padrão é o último mês fechado, também na virada do ano', () => {
    expect(currentPeriodStart('month', NOW)).toBe('2026-12-01');
    expect(lastClosedPeriodStart('month', NOW)).toBe('2026-11-01');
    expect(lastClosedPeriodStart('month', new Date('2027-01-01T05:00:00.000Z'))).toBe('2026-12-01');
    // 31/12 às 23:00 em São Paulo, já 01/01 em UTC: o mês corrente ainda é dezembro.
    expect(currentPeriodStart('month', new Date('2027-01-01T02:00:00.000Z'))).toBe('2026-12-01');
    expect(previousPeriodStart('month', '2026-01-01')).toBe('2025-12-01');
  });

  it('semana: de segunda a domingo; o padrão é a última semana fechada, também na virada do mês e do ano', () => {
    // Terça, 01/12/2026: a semana corrente começou na segunda, 30/11.
    expect(currentPeriodStart('week', NOW)).toBe('2026-11-30');
    expect(lastClosedPeriodStart('week', NOW)).toBe('2026-11-23');
    // Domingo, 06/12 às 23:59 em São Paulo (segunda em UTC): ainda é a semana de 30/11.
    expect(currentPeriodStart('week', new Date('2026-12-07T02:59:00.000Z'))).toBe('2026-11-30');
    expect(currentPeriodStart('week', new Date('2026-12-07T03:00:00.000Z'))).toBe('2026-12-07');
    // Sexta, 01/01/2027: a semana começou na segunda, 28/12/2026.
    expect(currentPeriodStart('week', new Date('2027-01-01T15:00:00.000Z'))).toBe('2026-12-28');
    expect(previousPeriodStart('week', '2027-01-04')).toBe('2026-12-28');
  });

  it('a janela vai da meia-noite do primeiro dia ao último milissegundo do último; no período corrente, até agora', () => {
    expect(executiveWindow('month', '2026-11-01', NOW)).toEqual({
      period: 'custom',
      from: '2026-11-01T03:00:00.000Z',
      to: '2026-12-01T02:59:59.999Z',
      end: '2026-11-30',
      inProgress: false,
    });
    expect(executiveWindow('month', '2026-12-01', NOW)).toMatchObject({
      from: '2026-12-01T03:00:00.000Z',
      to: NOW.toISOString(),
      end: '2026-12-31',
      inProgress: true,
    });
    expect(executiveWindow('month', '2026-02-01', NOW).end).toBe('2026-02-28');
    expect(executiveWindow('week', '2026-12-28', new Date('2027-02-01T00:00:00.000Z'))).toMatchObject({
      from: '2026-12-28T03:00:00.000Z',
      to: '2027-01-04T02:59:59.999Z',
      end: '2027-01-03',
      inProgress: false,
    });
  });

  it('o seletor oferece o período corrente e os fechados; período futuro é recusado', () => {
    const months = executivePeriodChoices('month', NOW);
    expect(months).toHaveLength(13);
    expect(months.slice(0, 2)).toEqual(['2026-12-01', '2026-11-01']);
    expect(months.at(-1)).toBe('2025-12-01');
    expect(executivePeriodChoices('week', NOW).slice(0, 3)).toEqual([
      '2026-11-30',
      '2026-11-23',
      '2026-11-16',
    ]);
    expect(isFuturePeriod('month', '2027-01-01', NOW)).toBe(true);
    expect(isFuturePeriod('month', '2026-12-01', NOW)).toBe(false);
    expect(isFuturePeriod('week', '2026-12-07', NOW)).toBe(true);
  });

  it('o pedido aceita só o começo de um período: dia 1 no mês, segunda-feira na semana', () => {
    const parse = (query: Record<string, string>) => executiveReportQuerySchema.safeParse(query).success;
    expect(parse({})).toBe(true);
    expect(parse({ start: '2026-11-01' })).toBe(true);
    expect(parse({ kind: 'month', start: '2026-11-02' })).toBe(false);
    expect(parse({ kind: 'week', start: '2026-11-23' })).toBe(true);
    expect(parse({ kind: 'week', start: '2026-11-24' })).toBe(false);
    expect(parse({ kind: 'week', start: '2026-02-30' })).toBe(false);
    expect(parse({ kind: 'year' })).toBe(false);
    expect(parse({ period: '30d' })).toBe(false);
  });

  it('o nome do período e do arquivo: o mês por extenso; a semana pela ISO 8601', () => {
    expect(executivePeriodLabel('month', '2026-11-01')).toBe('novembro de 2026');
    expect(executivePeriodLabel('week', '2026-11-23')).toBe('23/11 a 29/11/2026');
    expect(executiveFileName('month', '2026-11-01')).toBe('Relatorio-Verax-2026-11');
    expect(executiveFileName('week', '2026-11-23')).toBe('Relatorio-Verax-2026-S48');
    // A semana de 28/12/2026 tem a quinta 31/12: é a 53 de 2026. A de 29/12/2025 é a 1 de 2026.
    expect(isoWeek('2026-12-28')).toEqual({ year: 2026, week: 53 });
    expect(isoWeek('2025-12-29')).toEqual({ year: 2026, week: 1 });
  });
});

describe('relatório executivo: os números', () => {
  const november = executiveWindow('month', '2026-11-01', NOW);
  const october = executiveWindow('month', '2026-10-01', NOW);
  const findings = [
    finding('2026-11-10T12:00:00.000Z', { severity: 'critical' }),
    finding('2026-11-20T12:00:00.000Z'),
    // 30/11 às 23:30 em São Paulo (já 01/12 em UTC): ainda é novembro.
    finding('2026-12-01T02:30:00.000Z', { severity: 'low', mitreTactics: ['Impact'] }),
    finding('2026-10-15T12:00:00.000Z'),
    // 01/12 às 00:30 em São Paulo: dezembro, fora.
    finding('2026-12-01T03:30:00.000Z'),
  ];
  const incidents = [
    incident('2026-11-10T12:00:00.000Z'),
    incident('2026-11-21T12:00:00.000Z', {
      id: '00000000-0000-4000-8000-000000000002',
      severity: 'high',
      status: 'resolved',
      riskScore: 40,
      resolvedAt: '2026-11-21T15:00:00.000Z',
      assignee: null,
    }),
    incident('2026-10-02T12:00:00.000Z', { id: '00000000-0000-4000-8000-000000000003' }),
  ];
  const report = executiveReport({
    tenantName: 'Cliente de exemplo',
    kind: 'month',
    start: '2026-11-01',
    end: november.end,
    inProgress: november.inProgress,
    current: summaryReport(findings, incidents, november),
    previous: summaryReport(findings, incidents, october),
    incidents: incidentsReport(incidents, november),
    mitre: mitreReport(findings, incidents, november),
  });

  it('conta só o período, compara com o anterior e segue o contrato', () => {
    expect(executiveReportSchema.safeParse(report).success).toBe(true);
    expect(report.current.findings.total).toBe(3);
    expect(report.current.findings.bySeverity).toEqual({ critical: 1, high: 1, medium: 0, low: 1 });
    expect(report.current.incidents).toEqual({
      opened: 2,
      resolved: 1,
      bySeverity: { critical: 1, high: 1, medium: 0, low: 0 },
    });
    expect(report.current.meanTimeToResolveMinutes).toBe(180);
    expect(report.current.cases).toBeNull();
    expect(report.previous?.findings.total).toBe(1);
    expect(report.previous?.incidents.opened).toBe(1);
  });

  it('os incidentes do período vêm da maior nota para a menor, com status e responsável', () => {
    expect(
      report.incidents.map((item) => [item.riskScore, item.status, item.assignee?.name ?? null]),
    ).toEqual([
      [80, 'open', 'Ana Analista'],
      [40, 'resolved', null],
    ]);
  });

  it('o MITRE do período traz as 14 táticas, com os alertas e incidentes dele', () => {
    expect(report.mitre).toHaveLength(14);
    expect(report.mitre.find((tactic) => tactic.name === 'Defense Evasion')).toMatchObject({
      findings: 2,
      incidents: 2,
    });
    expect(report.mitre.find((tactic) => tactic.name === 'Impact')?.findings).toBe(1);
  });

  it('a variação contra o período anterior não divide por zero', () => {
    expect(periodOverPeriod(3, 1)).toBe(200);
    expect(periodOverPeriod(1, 4)).toBe(-75);
    expect(periodOverPeriod(2, 0)).toBeNull();
    expect(periodOverPeriod(2, null)).toBeNull();
  });
});
