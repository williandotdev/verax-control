import {
  TRIAGE_AI_MAX_REQUEST_BYTES,
  TRIAGE_AI_REFS_PER_EVENT,
  type TriageAiProposal,
  triageAiPanelEventSchema,
} from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { CASE_A, CASE_C, INCIDENT_A, incident, summary } from '../../test/support/triage-ai-fixtures.js';
import { triageContextOf } from './triage-context.js';
import { checkTriageProposal, fitTriageRequest, refsEvents } from './triage-proposals.js';

const NOW = new Date('2026-12-14T12:00:00.000Z');
const built = () => triageContextOf([summary(CASE_A), summary(CASE_C)], 2, [incident(INCIDENT_A)], NOW);
const proposal = (overrides: Partial<TriageAiProposal> = {}): TriageAiProposal => ({
  action: 'resolved',
  caseRefs: ['c0c0ffe', 'c00a1b2'],
  closeReason: 'contained',
  incidentRef: null,
  rationale: 'O WAF bloqueou todas as tentativas.',
  ...overrides,
});
const id = (index: number) => `0193c2a0-0000-7000-8000-${index.toString(16).padStart(12, '0')}`;

describe('a conferência das propostas da triagem', () => {
  it('troca as referências pelos casos deste nó, na ordem da proposta', () => {
    const shown = checkTriageProposal(proposal(), built().state);
    expect(shown).toMatchObject({
      action: 'resolved',
      closeReason: 'contained',
      incident: null,
      rationale: 'O WAF bloqueou todas as tentativas.',
    });
    expect(shown?.cases.map((item) => item.id)).toEqual([CASE_C, CASE_A]);
  });

  it('descarta a proposta com um caso fora do contexto', () => {
    expect(checkTriageProposal(proposal({ caseRefs: ['c0c0ffe', 'cabcdef'] }), built().state)).toBeNull();
  });

  it('o anexar leva o incidente aberto do contexto; um fora dele descarta a proposta', () => {
    const attach = proposal({ action: 'attach', closeReason: null, incidentRef: 'i0dead1' });
    expect(checkTriageProposal(attach, built().state)?.incident).toEqual({ id: INCIDENT_A, ref: 'i0dead1' });
    expect(checkTriageProposal({ ...attach, incidentRef: 'i123456' }, built().state)).toBeNull();
  });
});

describe('as referências para o painel', () => {
  it('vão em partes de até 50, cada uma no contrato do painel', () => {
    const cases = Array.from({ length: 120 }, (_, index) => summary(id(index + 1)));
    const { state } = triageContextOf(cases, 120, [incident(INCIDENT_A)], NOW);
    const events = refsEvents(state);
    expect(events.map((event) => [event.cases.length, event.incidents.length])).toEqual([
      [TRIAGE_AI_REFS_PER_EVENT, 1],
      [TRIAGE_AI_REFS_PER_EVENT, 0],
      [20, 0],
    ]);
    for (const event of events) expect(triageAiPanelEventSchema.safeParse(event).success).toBe(true);
    expect(events[0]?.cases[0]).toEqual({ ref: 'c000001', id: id(1), title: 'Ataque ao login da aplicação' });
  });

  it('nenhuma parte com o contexto vazio', () => {
    expect(refsEvents(triageContextOf([], 0, [], NOW).state)).toEqual([]);
  });
});

describe('o corte do pedido da triagem', () => {
  const request = (cases: number, messages = 1) => {
    const { context } = triageContextOf(
      Array.from({ length: cases }, (_, index) => summary(id(index + 1))),
      cases,
      Array.from({ length: 3 }, (_, index) => incident(id(1000 + index))),
      NOW,
    );
    return {
      messages: Array.from({ length: messages }, (_, index) => ({
        role: index % 2 === 0 ? ('user' as const) : ('assistant' as const),
        text: `fala ${index} ${'x'.repeat(3000)}`,
      })),
      context,
    };
  };

  it('o que cabe vai inteiro', () => {
    const small = request(5, 3);
    expect(fitTriageRequest(small)).toEqual(small);
  });

  it('tira primeiro os casos do fim, depois os incidentes, depois as trocas mais antigas', () => {
    const big = request(10, 5);
    const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
    // Um teto em que nem todos os casos cabem.
    const fitted = fitTriageRequest(big, bytes(big) - 2000);
    expect(fitted?.messages).toHaveLength(5);
    expect(fitted?.context.incidents).toHaveLength(3);
    expect(fitted?.context.cases.length).toBeLessThan(10);
    expect(fitted?.context.cases.map((item) => item.ref)).toEqual(
      big.context.cases.slice(0, fitted?.context.cases.length).map((item) => item.ref),
    );
    // Sem casos e sem incidentes, saem as trocas mais antigas; a última pergunta fica.
    const onlyTalk = fitTriageRequest(
      big,
      bytes({ ...big, context: { ...big.context, cases: [], incidents: [] } }) - 100,
    );
    expect(onlyTalk?.context.cases).toEqual([]);
    expect(onlyTalk?.context.incidents).toEqual([]);
    expect(onlyTalk?.messages).toEqual(big.messages.slice(2));
    expect(fitTriageRequest(big, 100)).toBeNull();
  });

  it('o padrão é o limite do corpo, com folga', () => {
    const fitted = fitTriageRequest(request(150, 1));
    expect(fitted).not.toBeNull();
    expect(Buffer.byteLength(JSON.stringify(fitted))).toBeLessThanOrEqual(TRIAGE_AI_MAX_REQUEST_BYTES - 2048);
  });
});
