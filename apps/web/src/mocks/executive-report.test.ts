import { executiveReportSchema, lastClosedPeriodStart, MITRE_TACTICS } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { DEMO_TACTICS, demoExecutiveReport } from './executive-report';

const NOW = new Date('2026-12-08T12:00:00.000Z');

describe('relatório executivo da demonstração', () => {
  it('um mês fechado inteiro, no contrato e sempre igual para o mesmo mês', () => {
    const start = lastClosedPeriodStart('month', NOW);
    const report = demoExecutiveReport('month', start, NOW, 'Cliente de demonstração');
    expect(executiveReportSchema.safeParse(report).success).toBe(true);
    expect(report).toEqual(demoExecutiveReport('month', start, NOW, 'Cliente de demonstração'));
    expect(report.inProgress).toBe(false);
    expect(report.current.findings.total).toBeGreaterThan(500);
    expect(report.previous?.findings.total).toBeGreaterThan(500);
    expect(report.incidents.length).toBeGreaterThan(0);
    expect(report.current.cases?.opened).toBeGreaterThan(0);
    expect(report.mitre.some((tactic) => tactic.findings > 0)).toBe(true);
  });

  it('a semana fechada também, e o período corrente vai só até agora', () => {
    const week = demoExecutiveReport('week', lastClosedPeriodStart('week', NOW), NOW, 'Cliente');
    expect(executiveReportSchema.safeParse(week).success).toBe(true);
    expect(week.current.findings.total).toBeGreaterThan(100);
    const current = demoExecutiveReport('week', '2026-12-07', NOW, 'Cliente');
    expect(current.inProgress).toBe(true);
    expect(current.current.to).toBe(NOW.toISOString());
  });

  it('as táticas da demonstração existem no ATT&CK', () => {
    const names = new Set<string>(MITRE_TACTICS.map((tactic) => tactic.name));
    expect(DEMO_TACTICS.every((tactic) => names.has(tactic.name))).toBe(true);
  });
});
