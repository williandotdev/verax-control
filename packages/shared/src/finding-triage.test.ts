import { describe, expect, it } from 'vitest';
import {
  closeReasonFits,
  compareSeverity,
  findingAssessmentSchema,
  higherSeverity,
  isClosingStatus,
} from './finding-triage.js';
import { findingStatusUpdateSchema } from './findings.js';
import { exceptionKey, qualityReport, type ReportFinding, type ReportWindow } from './reports.js';
import { triageOperationCreateSchema } from './triage-operations.js';

describe('motivo do fechamento', () => {
  it('só legítimo e resolvido fecham, e cada um tem os seus motivos', () => {
    expect(isClosingStatus('legitimate')).toBe(true);
    expect(isClosingStatus('investigating')).toBe(false);
    expect(closeReasonFits('legitimate', 'expected')).toBe(true);
    expect(closeReasonFits('legitimate', 'true_positive')).toBe(false);
    expect(closeReasonFits('resolved', 'contained')).toBe(true);
    expect(closeReasonFits('resolved', 'expected')).toBe(false);
    expect(closeReasonFits('new', 'false_positive')).toBe(false);
  });

  it('o pedido aceita o motivo, opcional no schema (quem o exige é a API)', () => {
    expect(
      findingStatusUpdateSchema.safeParse({ status: 'resolved', closeReason: 'contained' }).success,
    ).toBe(true);
    expect(findingStatusUpdateSchema.safeParse({ status: 'resolved' }).success).toBe(true);
    expect(findingStatusUpdateSchema.safeParse({ status: 'resolved', closeReason: 'outro' }).success).toBe(
      false,
    );
    const bulk = {
      action: 'status',
      status: 'legitimate',
      closeReason: 'false_positive',
      requestId: '018f2c1e-0000-7000-8000-000000000001',
      target: { findingIds: ['018f2c1e-0000-7000-8000-000000000002'] },
      expectedCount: 1,
    };
    expect(triageOperationCreateSchema.safeParse(bulk).success).toBe(true);
    expect(triageOperationCreateSchema.safeParse({ ...bulk, action: 'promote' }).success).toBe(false);
  });
});

describe('severidades', () => {
  it('compara e escolhe a mais grave', () => {
    expect(compareSeverity('critical', 'low')).toBeGreaterThan(0);
    expect(higherSeverity('medium', 'high')).toBe('high');
    expect(higherSeverity('high', 'medium')).toBe('high');
  });

  it('a avaliação é estrita: motivo com código desconhecido não passa', () => {
    const base = { severity: 'medium', baseSeverity: 'high', closeReason: null };
    expect(
      findingAssessmentSchema.safeParse({
        ...base,
        reasons: [{ code: 'waf_blocked', direction: 'down', text: 'barrou' }],
      }).success,
    ).toBe(true);
    expect(
      findingAssessmentSchema.safeParse({ ...base, reasons: [{ code: 'x', direction: 'down', text: 'y' }] })
        .success,
    ).toBe(false);
  });
});

describe('qualidade das regras', () => {
  const window: ReportWindow = {
    period: '30d',
    from: '2026-11-03T00:00:00.000Z',
    to: '2026-12-03T00:00:00.000Z',
  };
  function finding(overrides: Partial<ReportFinding> = {}): ReportFinding {
    return {
      occurredAt: '2026-12-01T10:00:00.000Z',
      createdAt: '2026-12-01T10:00:00.000Z',
      triagedAt: null,
      severity: 'high',
      status: 'new',
      source: 'waf',
      ruleId: '100510',
      title: 'Injeção barrada pelo WAF',
      accountId: '111111111111',
      actorUser: null,
      accessKeyId: null,
      sourceIp: '198.51.100.1',
      resource: null,
      mitreTactics: [],
      mitreTechniques: [],
      incidentId: null,
      exceptionId: null,
      ...overrides,
    };
  }
  const closed = (closeReason: ReportFinding['closeReason'], overrides: Partial<ReportFinding> = {}) =>
    finding({
      status: closeReason === 'true_positive' || closeReason === 'contained' ? 'resolved' : 'legitimate',
      closeReason,
      triagedAt: '2026-12-01T10:30:00.000Z',
      ...overrides,
    });

  it('as taxas só sobre o desfecho conhecido; o incidente conta como verdadeiro positivo', () => {
    const report = qualityReport(
      [
        closed('false_positive'),
        closed('false_positive'),
        closed('expected'),
        closed('contained'),
        finding({ incidentId: '018f2c1e-0000-7000-8000-000000000009' }),
        // Fechado antes dos motivos: fora das taxas.
        finding({ status: 'resolved', triagedAt: '2026-12-01T12:00:00.000Z' }),
        finding({ severity: 'medium', baseSeverity: 'high' }),
        finding({ severity: 'critical', baseSeverity: 'high' }),
        // Fora da janela.
        closed('false_positive', { occurredAt: '2026-10-01T00:00:00.000Z' }),
      ],
      window,
    );
    expect(report.items).toEqual([
      {
        ruleId: '100510',
        title: 'Injeção barrada pelo WAF',
        findings: 8,
        lowered: 1,
        raised: 1,
        decided: 5,
        falsePositive: 2,
        expected: 1,
        duplicate: 0,
        truePositive: 2,
        falsePositivePercent: 40,
        truePositivePercent: 40,
        medianMinutesToTriage: 30,
      },
    ]);
  });

  it('sugere a exceção a partir de 3 falsos positivos da mesma regra e entidade em 14 dias, sem repetir a que existe', () => {
    const fp = (ip: string, day: string, user: string | null = null) =>
      closed('false_positive', { sourceIp: ip, actorUser: user, occurredAt: `2026-${day}T10:00:00.000Z` });
    const findings = [
      fp('198.51.100.1', '12-01'),
      fp('198.51.100.1', '11-30'),
      fp('198.51.100.1', '11-25'),
      // Mais de 14 dias antes do fim da janela: não conta.
      fp('198.51.100.2', '12-01'),
      fp('198.51.100.2', '11-30'),
      fp('198.51.100.2', '11-10'),
      fp('198.51.100.3', '12-01', 'deploy-bot'),
      fp('198.51.100.4', '12-01', 'deploy-bot'),
      fp('198.51.100.5', '12-01', 'deploy-bot'),
    ];
    const report = qualityReport(findings, window);
    expect(
      report.suggestions.map(({ field, value, falsePositives }) => [field, value, falsePositives]),
    ).toEqual([
      ['ip', '198.51.100.1', 3],
      ['user', 'deploy-bot', 3],
    ]);
    const existing = new Set([exceptionKey('100510', 'ip', '198.51.100.1')]);
    expect(qualityReport(findings, window, existing).suggestions.map((item) => item.value)).toEqual([
      'deploy-bot',
    ]);
  });
});
