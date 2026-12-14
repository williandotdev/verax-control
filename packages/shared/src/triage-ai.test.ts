import { describe, expect, it } from 'vitest';
import {
  parseTriageAiEvent,
  parseTriageAiPanelEvent,
  TRIAGE_AI_TEXT_REF,
  triageAiContextSchema,
  triageAiProposalSchema,
  triageAiReasonFits,
  triageAiShownProposalSchema,
  triageRefs,
} from './triage-ai.js';

const A = '0193c2a0-0000-7000-8000-00000000a1b2';
const B = '0193c2a0-0000-7000-8000-00001100a1b2';
const C = '0193c2a0-0000-7000-8000-0000000c0ffe';

const aCase = (ref: string) => ({
  ref,
  queue: 'detection',
  family: 'alb-login',
  title: 'Ataque ao login da aplicação',
  keyParts: [{ name: 'network', value: '203.0.113.0/24' }],
  sources: ['alb'],
  severity: 'high',
  protected: false,
  pending: { critical: 0, high: 12, medium: 0, low: 0 },
  investigating: 0,
  total: 12,
  inIncident: 0,
  recurrence: 0,
  recurrenceTreated: 0,
  firstSeenAt: '2026-12-13T10:00:00.000Z',
  lastSeenAt: '2026-12-14T09:00:00.000Z',
  sealed: false,
  accounts: [],
  actors: [],
  ips: ['203.0.113.7'],
  resources: [],
  mitreTactics: ['Credential Access'],
});

describe('referências da triagem', () => {
  it('usa o fim do id e alonga só os que colidem', () => {
    const refs = triageRefs('c', [A, B, C]);
    expect(refs.get(C)).toBe('c0c0ffe');
    // A e B terminam ambos em "00a1b2": com 8 dígitos já se separam.
    expect(refs.get(A)).toBe('c0000a1b2');
    expect(refs.get(B)).toBe('c1100a1b2');
  });

  it('a mesma lista dá as mesmas referências', () => {
    expect([...triageRefs('i', [A, C]).values()]).toEqual([...triageRefs('i', [A, C]).values()]);
  });

  it('o texto da IA cita as referências entre colchetes', () => {
    const found = [...'Encerre [c0c0ffe] e [c0000a1b2]; anexe a [i00a1b2].'.matchAll(TRIAGE_AI_TEXT_REF)].map(
      (match) => match[1],
    );
    expect(found).toEqual(['c0c0ffe', 'c0000a1b2', 'i00a1b2']);
  });
});

describe('contexto da triagem', () => {
  it('aceita casos e incidentes com referências distintas', () => {
    const parsed = triageAiContextSchema.safeParse({
      generatedAt: '2026-12-14T12:00:00.000Z',
      activeCases: 2,
      cases: [aCase('c0c0ffe'), aCase('c00a1b2')],
      incidents: [],
    });
    expect(parsed.success).toBe(true);
  });

  it('recusa referência repetida', () => {
    const parsed = triageAiContextSchema.safeParse({
      generatedAt: '2026-12-14T12:00:00.000Z',
      activeCases: 2,
      cases: [aCase('c0c0ffe'), aCase('c0c0ffe')],
      incidents: [],
    });
    expect(parsed.success).toBe(false);
  });
});

describe('propostas da triagem', () => {
  const base = { caseRefs: ['c0c0ffe'], incidentRef: null, rationale: 'Bloqueado pelo WAF.' };

  it('fechar pede um motivo que cabe no status', () => {
    expect(
      triageAiProposalSchema.safeParse({ ...base, action: 'resolved', closeReason: 'contained' }).success,
    ).toBe(true);
    expect(triageAiProposalSchema.safeParse({ ...base, action: 'resolved', closeReason: null }).success).toBe(
      false,
    );
    expect(
      triageAiProposalSchema.safeParse({ ...base, action: 'legitimate', closeReason: 'contained' }).success,
    ).toBe(false);
    expect(triageAiReasonFits('legitimate', 'expected')).toBe(true);
  });

  it('as outras ações não levam motivo', () => {
    expect(triageAiProposalSchema.safeParse({ ...base, action: 'promote', closeReason: null }).success).toBe(
      true,
    );
    expect(
      triageAiProposalSchema.safeParse({ ...base, action: 'investigating', closeReason: 'expected' }).success,
    ).toBe(false);
  });

  it('só anexar leva o incidente', () => {
    expect(
      triageAiProposalSchema.safeParse({
        ...base,
        action: 'attach',
        closeReason: null,
        incidentRef: 'i00a1b2',
      }).success,
    ).toBe(true);
    expect(triageAiProposalSchema.safeParse({ ...base, action: 'attach', closeReason: null }).success).toBe(
      false,
    );
    expect(
      triageAiProposalSchema.safeParse({
        ...base,
        action: 'promote',
        closeReason: null,
        incidentRef: 'i00a1b2',
      }).success,
    ).toBe(false);
  });

  it('recusa caso repetido e mais de 50', () => {
    expect(
      triageAiProposalSchema.safeParse({
        ...base,
        caseRefs: ['c0c0ffe', 'c0c0ffe'],
        action: 'promote',
        closeReason: null,
      }).success,
    ).toBe(false);
    const many = Array.from({ length: 51 }, (_, index) => `c${index.toString(16).padStart(6, '0')}`);
    expect(
      triageAiProposalSchema.safeParse({ ...base, caseRefs: many, action: 'promote', closeReason: null })
        .success,
    ).toBe(false);
  });

  it('a proposta do painel leva os casos e o incidente deste nó', () => {
    const shown = {
      action: 'attach',
      cases: [
        {
          id: C,
          ref: 'c0c0ffe',
          title: 'Ataque ao login da aplicação',
          severity: 'high',
          pending: { critical: 0, high: 3, medium: 0, low: 0 },
          investigating: 0,
          protected: false,
        },
      ],
      closeReason: null,
      incident: { id: A, ref: 'i00a1b2' },
      rationale: 'Mesma rede de origem do incidente.',
    };
    expect(triageAiShownProposalSchema.safeParse(shown).success).toBe(true);
    expect(triageAiShownProposalSchema.safeParse({ ...shown, incident: null }).success).toBe(false);
  });
});

describe('eventos da triagem', () => {
  it('confere cada linha pelo protocolo', () => {
    expect(parseTriageAiEvent('{"type":"text","text":"Olá"}')).toEqual({ type: 'text', text: 'Olá' });
    expect(parseTriageAiEvent('{"type":"refs","cases":[],"incidents":[]}')).toBeNull();
    expect(parseTriageAiPanelEvent('{"type":"refs","cases":[],"incidents":[]}')).toEqual({
      type: 'refs',
      cases: [],
      incidents: [],
    });
    expect(parseTriageAiPanelEvent('não é json')).toBeNull();
    expect(parseTriageAiPanelEvent('')).toBeNull();
    // O teto é em bytes: 8 mil "á" ocupam 16 mil bytes; com o espaço depois, a linha tem ~25 mil caracteres e ~33 mil bytes.
    const accented = JSON.stringify({ type: 'text', text: 'á'.repeat(8000) });
    expect(parseTriageAiPanelEvent(`${accented}${' '.repeat(1000)}`)).not.toBeNull();
    expect(parseTriageAiPanelEvent(`${accented}${' '.repeat(17_000)}`)).toBeNull();
  });
});
