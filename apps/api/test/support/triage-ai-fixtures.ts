import type { CaseSummary, Incident } from '@verax/shared';

/**
 * Casos e incidentes da lista para os testes da triagem com IA (sem banco): dados fictícios, das faixas de documentação
 * e da conta de exemplo.
 */

export function summary(id: string, overrides: Partial<CaseSummary> = {}): CaseSummary {
  return {
    id,
    queue: 'detection',
    family: 'web-login',
    title: 'Ataque ao login da aplicação',
    keyParts: [
      { name: 'balancer', value: 'app/alb-exemplo/0123' },
      { name: 'network', value: '203.0.113.0/24' },
    ],
    sources: ['alb'],
    severity: 'high',
    protected: false,
    pending: { critical: 0, high: 12, medium: 1, low: 0 },
    counts: { total: 15, new: 10, investigating: 3, legitimate: 1, resolved: 1, incident: 0 },
    sealedAt: null,
    sealReason: null,
    recurrence: 2,
    recurrenceTreated: 1,
    openedAt: '2026-12-13T10:00:00.000Z',
    firstSeenAt: '2026-12-13T10:00:00.000Z',
    lastSeenAt: '2026-12-14T09:00:00.000Z',
    lastAlertAt: '2026-12-14T09:01:00.000Z',
    preview: { accounts: ['111122223333'], actors: [], ips: ['203.0.113.7', '203.0.113.8'], resources: [] },
    mitreTactics: ['Credential Access'],
    ...overrides,
  };
}

export function incident(id: string, overrides: Partial<Incident> = {}): Incident {
  return {
    id,
    severity: 'high',
    status: 'open',
    riskScore: 70,
    findingCount: 4,
    firstSeenAt: '2026-12-13T08:00:00.000Z',
    lastSeenAt: '2026-12-14T08:00:00.000Z',
    keys: ['ip:203.0.113.7', 'user:alguem@exemplo.com.br'],
    accounts: ['111122223333'],
    resources: [],
    mitreTactics: ['Credential Access'],
    assignee: null,
    ...overrides,
  };
}

export const CASE_A = '0193c2a0-0000-7000-8000-00000000a1b2';
export const CASE_B = '0193c2a0-0000-7000-8000-00001100a1b2';
export const CASE_C = '0193c2a0-0000-7000-8000-0000000c0ffe';
export const INCIDENT_A = '0193c2a0-0000-7000-8000-0000000dead1';
