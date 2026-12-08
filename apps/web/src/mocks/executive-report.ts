import {
  EXECUTIVE_PERIOD_KINDS,
  type ExecutivePeriodKind,
  type ExecutiveReport,
  executiveReport,
  executiveWindow,
  isPeriodStart,
  type FindingSeverity,
  type IncidentStatus,
  incidentsReport,
  mitreReport,
  previousPeriodStart,
  type ReportFinding,
  type ReportIncident,
  type ReportWindow,
  saoPauloDate,
  summaryReport,
} from '@verax/shared';

/**
 * O relatório executivo da demonstração: um período inteiro de dados fictícios (alertas, casos e incidentes), gerado do
 * começo do período, sempre igual para o mesmo período. Os números passam pelas mesmas funções da API. Nada aqui é de
 * cliente: nomes, contas e endereços são de exemplo.
 */

const MINUTE = 60_000;

/** Um gerador pseudoaleatório pequeno (mulberry32), com a semente do período: a mesma semana sai sempre igual. */
function random(seed: string): () => number {
  let state = [...seed].reduce((hash, char) => Math.imul(hash ^ char.charCodeAt(0), 2_654_435_761) >>> 0, 7);
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4_294_967_296;
  };
}

const pick = <T>(next: () => number, items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;

/** A severidade dos alertas da demonstração: muito baixo, pouco crítico. */
function severityOf(value: number): FindingSeverity {
  if (value < 0.02) return 'critical';
  if (value < 0.12) return 'high';
  if (value < 0.42) return 'medium';
  return 'low';
}

/** Táticas do ATT&CK (pelo nome, como nos alertas) e técnicas de exemplo. */
export const DEMO_TACTICS: readonly { name: string; techniques: readonly string[] }[] = [
  { name: 'Initial Access', techniques: ['T1078.004', 'T1190'] },
  { name: 'Credential Access', techniques: ['T1110.001', 'T1110.003'] },
  { name: 'Discovery', techniques: ['T1580', 'T1526'] },
  { name: 'Defense Evasion', techniques: ['T1562.008', 'T1078.004'] },
  { name: 'Persistence', techniques: ['T1098.001', 'T1136.003'] },
  { name: 'Privilege Escalation', techniques: ['T1098.003'] },
  { name: 'Impact', techniques: ['T1485', 'T1496'] },
  { name: 'Exfiltration', techniques: ['T1537'] },
];

const RULES = [
  { ruleId: '80202', title: 'Trilha do CloudTrail desligada' },
  { ruleId: '80255', title: 'Muitas falhas de login no console' },
  { ruleId: '80300', title: 'Chave de acesso criada para outro usuário' },
  { ruleId: '990406', title: 'Força bruta no login da aplicação' },
  { ruleId: '80410', title: 'Grupo de segurança aberto para a internet' },
] as const;

const ASSIGNEES = [
  { id: '018f2c1e-0000-7000-8000-0000000e0001', name: 'Ana Lima (Verax)' },
  { id: '018f2c1e-0000-7000-8000-0000000e0002', name: 'Bruno Costa' },
  { id: '018f2c1e-0000-7000-8000-0000000e0003', name: 'Carla Souza (Verax)' },
] as const;

/** Os alertas e incidentes fictícios de um período, do começo ao fim (ou até agora, no período corrente). */
function periodInputs(
  kind: ExecutivePeriodKind,
  start: string,
  window: ReportWindow,
): { findings: ReportFinding[]; incidents: ReportIncident[] } {
  const next = random(`${kind}:${start}`);
  const from = Date.parse(window.from);
  const span = Math.max(MINUTE, Date.parse(window.to) - from);
  const fullSpan = (kind === 'month' ? 30 : 7) * 24 * 60 * MINUTE;
  const base = kind === 'month' ? 1_100 : 260;
  const total = Math.round(base * (0.8 + next() * 0.4) * Math.min(1, span / fullSpan));
  const at = (offset: number) => new Date(from + Math.floor(offset * span)).toISOString();

  const incidentTotal = Math.max(
    span < fullSpan / 4 ? 0 : 1,
    Math.round((kind === 'month' ? 7 : 2) * (0.6 + next())),
  );
  const statuses: readonly IncidentStatus[] = ['resolved', 'resolved', 'resolved', 'investigating', 'open'];
  const incidents: ReportIncident[] = Array.from({ length: incidentTotal }, (_, index) => {
    const firstSeenAt = at(next() * 0.95);
    const status = pick(next, statuses);
    const severity: FindingSeverity =
      index === 0 ? 'critical' : pick(next, ['critical', 'high', 'high', 'medium'] as const);
    const tactic = pick(next, DEMO_TACTICS);
    return {
      id: `018f2c1e-0000-7000-8000-${(0xe1000000 + index + (kind === 'week' ? 0x100 : 0)).toString(16).padStart(12, '0')}`,
      severity,
      status,
      riskScore: Math.min(
        100,
        Math.round((severity === 'critical' ? 80 : severity === 'high' ? 58 : 35) + next() * 18),
      ),
      firstSeenAt,
      createdAt: firstSeenAt,
      resolvedAt:
        status === 'resolved'
          ? new Date(
              Math.min(Date.parse(firstSeenAt) + (90 + next() * 600) * MINUTE, Date.parse(window.to)),
            ).toISOString()
          : null,
      assignee: next() < 0.85 ? pick(next, ASSIGNEES) : null,
      mitreTactics: [tactic.name],
    };
  });

  const findings: ReportFinding[] = Array.from({ length: total }, (_, index) => {
    const occurredAt = at(next());
    const severity = severityOf(next());
    const tactic = pick(next, DEMO_TACTICS);
    const rule = pick(next, RULES);
    const triaged = next() < 0.93;
    const incident =
      severity === 'critical' || severity === 'high'
        ? incidents[index % Math.max(1, incidents.length)]
        : undefined;
    return {
      occurredAt,
      createdAt: occurredAt,
      triagedAt: triaged
        ? new Date(
            Math.min(Date.parse(occurredAt) + (4 + next() * 70) * MINUTE, Date.parse(window.to)),
          ).toISOString()
        : null,
      severity,
      status: triaged ? pick(next, ['resolved', 'resolved', 'legitimate', 'investigating'] as const) : 'new',
      source: pick(next, ['cloudtrail', 'guardduty', 'alb', 'cloudflare'] as const),
      ruleId: rule.ruleId,
      title: rule.title,
      accountId: '111122223333',
      actorUser: null,
      accessKeyId: null,
      sourceIp: null,
      resource: null,
      mitreTactics: [tactic.name],
      mitreTechniques: [pick(next, tactic.techniques)],
      incidentId: incident && next() < 0.3 ? incident.id : null,
      exceptionId: null,
    };
  });
  return { findings, incidents };
}

/** Os casos fictícios de um período: um caso junta em média 25 alertas iguais. */
function demoCases(kind: ExecutivePeriodKind, start: string, findings: number) {
  const next = random(`casos:${kind}:${start}`);
  const opened = Math.round(findings / 25);
  const pending = Math.min(opened, Math.round(opened * 0.06 * next()));
  return { opened, treated: opened - pending, pending, medianMinutesToTreat: Math.round(18 + next() * 40) };
}

export function demoExecutiveReport(
  kind: ExecutivePeriodKind,
  start: string,
  now: Date,
  tenantName: string,
): ExecutiveReport {
  const { inProgress, end, ...window } = executiveWindow(kind, start, now);
  const previousStart = previousPeriodStart(kind, start);
  const previousRange = executiveWindow(kind, previousStart, now);
  const previousWindow: ReportWindow = { period: 'custom', from: previousRange.from, to: previousRange.to };
  const current = periodInputs(kind, start, window);
  const previous = periodInputs(kind, previousStart, previousWindow);
  return executiveReport({
    tenantName,
    kind,
    start,
    end,
    inProgress,
    current: {
      ...summaryReport(current.findings, current.incidents, window),
      cases: demoCases(kind, start, current.findings.length),
    },
    previous: {
      ...summaryReport(previous.findings, previous.incidents, previousWindow),
      cases: demoCases(kind, previousStart, previous.findings.length),
    },
    incidents: incidentsReport(current.incidents, window),
    mitre: mitreReport(current.findings, current.incidents, window),
  });
}

/**
 * Os alertas e incidentes fictícios do período do relatório executivo que tem exatamente a janela `from`–`to`: o resumo e
 * a resposta a incidentes que o relatório pede com o intervalo dele (08/12/2026) saem dos mesmos dados dos números do
 * relatório, como na API. Outra janela (a tela Detecções): null.
 */
export function demoExecutiveInputs(
  from: string,
  to: string,
): { findings: ReportFinding[]; incidents: ReportIncident[] } | null {
  const start = saoPauloDate(new Date(from));
  for (const kind of EXECUTIVE_PERIOD_KINDS) {
    if (!isPeriodStart(kind, start)) continue;
    // A janela inteira do período; no corrente, o relatório pediu até o "agora" dele, e a mesma ponta vem aqui.
    const full = executiveWindow(kind, start, new Date(Date.parse(to) + 400 * 24 * 60 * MINUTE));
    if (full.from !== from || to > full.to) continue;
    return periodInputs(kind, start, { period: 'custom', from, to });
  }
  return null;
}
