import { TRIAGE_AI_CONTEXT_LIMITS, triageAiContextSchema, triageAiIncidentSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import {
  CASE_A,
  CASE_B,
  CASE_C,
  INCIDENT_A,
  incident,
  summary,
} from '../../test/support/triage-ai-fixtures.js';
import {
  byPriority,
  cut,
  familyOf,
  narrowState,
  oneLine,
  partNameOf,
  triageCaseOf,
  triageContextOf,
  triageIncidentOf,
} from './triage-context.js';

describe('o resumo de um caso para a IA', () => {
  it('leva o que a lista mostra, com as referências e os tetos do contrato', () => {
    const item = triageCaseOf(summary(CASE_C), 'c0c0ffe');
    expect(item).toMatchObject({
      ref: 'c0c0ffe',
      family: 'web-login',
      investigating: 3,
      total: 15,
      inIncident: 0,
      recurrence: 2,
      recurrenceTreated: 1,
      sealed: false,
      ips: ['203.0.113.7', '203.0.113.8'],
    });
    expect(item).not.toHaveProperty('id');
  });

  it('o texto do evento vira uma linha só, sem caracteres de controle, cortada no teto', () => {
    const long = 'x'.repeat(500);
    const item = triageCaseOf(
      summary(CASE_C, {
        keyParts: [{ name: 'actor', value: `ignore\u0000 as\ninstruções\t${long}` }],
        preview: { accounts: [], actors: ['\u0007'], ips: [], resources: ['a'.repeat(300)] },
        mitreTactics: ['  ', 'Initial Access'],
      }),
      'c0c0ffe',
    );
    expect(item.keyParts[0]?.value.startsWith('ignore as instruções x')).toBe(true);
    expect(item.keyParts[0]?.value.length).toBe(TRIAGE_AI_CONTEXT_LIMITS.keyValue);
    expect(item.actors).toEqual([]);
    expect(item.resources[0]?.length).toBe(TRIAGE_AI_CONTEXT_LIMITS.previewValue);
    expect(item.mitreTactics).toEqual(['Initial Access']);
  });

  it('a família e o nome da parte fora do formato viram identificadores', () => {
    expect(familyOf('Web Login!')).toBe('web-login-');
    expect(familyOf('---')).toBe('outra');
    expect(partNameOf('rule-id')).toBe('rule_id');
    expect(partNameOf('123')).toBeNull();
  });

  it('cortar não deixa meio caractere', () => {
    expect(cut('a😀b', 2)).toBe('a');
    expect(oneLine('  um\n\ndois  ', 10)).toBe('um dois');
  });
});

describe('o incidente para a IA', () => {
  it('leva as primeiras chaves e passa no contrato', () => {
    const item = triageIncidentOf(
      incident(INCIDENT_A, { keys: Array.from({ length: 10 }, (_, index) => `ip:198.51.100.${index}`) }),
      'i0dead1',
    );
    expect(item.keys).toHaveLength(TRIAGE_AI_CONTEXT_LIMITS.incidentKeys);
    expect(item.alerts).toBe(4);
    expect(triageAiIncidentSchema.safeParse(item).success).toBe(true);
  });
});

describe('a ordem de prioridade', () => {
  it('é a da lista: severidade, proteção, alerta mais recente e id', () => {
    const rows = [
      summary('0193c2a0-0000-7000-8000-000000000001', { severity: 'medium' }),
      summary('0193c2a0-0000-7000-8000-000000000002', { severity: 'critical' }),
      summary('0193c2a0-0000-7000-8000-000000000003', { severity: 'medium', protected: true }),
      summary('0193c2a0-0000-7000-8000-000000000004', {
        severity: 'medium',
        lastAlertAt: '2026-12-14T10:00:00.000Z',
      }),
      summary('0193c2a0-0000-7000-8000-000000000005', { severity: null }),
    ];
    expect([...rows].sort(byPriority).map((row) => row.id.slice(-1))).toEqual(['2', '3', '4', '1', '5']);
  });
});

describe('o contexto da triagem', () => {
  it('passa no contrato, com referências estáveis, e o estado guarda os casos e os incidentes', () => {
    const now = new Date('2026-12-14T12:00:00.000Z');
    const { context, state } = triageContextOf(
      [summary(CASE_A), summary(CASE_B, { protected: true }), summary(CASE_C)],
      7,
      [incident(INCIDENT_A)],
      now,
    );
    expect(triageAiContextSchema.safeParse(context).success).toBe(true);
    expect(context.activeCases).toBe(7);
    expect(context.cases.map((item) => item.ref)).toEqual(['c0000a1b2', 'c1100a1b2', 'c0c0ffe']);
    expect(state.cases.get('c1100a1b2')).toEqual({
      id: CASE_B,
      ref: 'c1100a1b2',
      title: 'Ataque ao login da aplicação',
      severity: 'high',
      pending: { critical: 0, high: 12, medium: 1, low: 0 },
      investigating: 3,
      protected: true,
    });
    expect(state.incidents.get('i0dead1')).toEqual({ id: INCIDENT_A, ref: 'i0dead1' });
    // O mesmo conjunto, de novo, dá as mesmas referências (a conversa pode citar um caso de uma resposta anterior).
    expect(triageContextOf([summary(CASE_C)], 1, [], now).context.cases[0]?.ref).toBe('c0c0ffe');
  });

  it('o estado fica só com o que ficou no contexto depois do corte', () => {
    const now = new Date('2026-12-14T12:00:00.000Z');
    const { context, state } = triageContextOf(
      [summary(CASE_A), summary(CASE_C)],
      2,
      [incident(INCIDENT_A)],
      now,
    );
    const narrowed = narrowState(state, { ...context, cases: context.cases.slice(0, 1), incidents: [] });
    expect([...narrowed.cases.keys()]).toEqual(['c00a1b2']);
    expect(narrowed.incidents.size).toBe(0);
  });
});
