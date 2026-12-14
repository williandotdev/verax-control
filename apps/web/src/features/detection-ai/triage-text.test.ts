import { TRIAGE_REASON_MAX, type TriageAiShownProposal } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { loadTriage, mergeRefs, NO_REFS, triageEventOf, triageSummary } from './triage-ai-api';
import { suggestedReason, triageCardTitle, triageSegments } from './triage-text';

const CASE_A = '0193c2a0-0000-7000-8000-0000000c0ffe';
const CASE_B = '0193c2a0-0000-7000-8000-00001100a1b2';
const INCIDENT = '0193c2a0-0000-7000-8000-0000000beef0';

const shownCase = (id: string, ref: string) => ({
  id,
  ref,
  title: 'Ataque ao login da aplicação',
  severity: 'high' as const,
  pending: { critical: 0, high: 3, medium: 0, low: 0 },
  investigating: 0,
  protected: false,
});

const proposal = (overrides: Partial<TriageAiShownProposal>): TriageAiShownProposal => ({
  action: 'promote',
  cases: [shownCase(CASE_A, 'c0c0ffe')],
  closeReason: null,
  incident: null,
  rationale: 'Mesma origem.',
  ...overrides,
});

describe('o texto da triagem com IA', () => {
  const refs = mergeRefs(NO_REFS, {
    type: 'refs',
    cases: [{ ref: 'c0c0ffe', id: CASE_A, title: 'Ataque ao login da aplicação' }],
    incidents: [{ ref: 'i0beef0', id: INCIDENT }],
  });

  it('troca as referências conhecidas; a desconhecida fica como texto', () => {
    expect(triageSegments('Encerre [c0c0ffe] e [c999999]; veja [i0beef0].', refs)).toEqual([
      { kind: 'text', text: 'Encerre ' },
      { kind: 'case', ref: 'c0c0ffe', id: CASE_A, title: 'Ataque ao login da aplicação' },
      { kind: 'text', text: ' e [c999999]; veja ' },
      { kind: 'incident', ref: 'i0beef0', id: INCIDENT },
      { kind: 'text', text: '.' },
    ]);
    expect(triageSegments('Sem referência.', NO_REFS)).toEqual([{ kind: 'text', text: 'Sem referência.' }]);
  });

  it('as referências de um evento novo se juntam às de antes', () => {
    const more = mergeRefs(refs, {
      type: 'refs',
      cases: [{ ref: 'c1100a1b2', id: CASE_B, title: 'Login fora do horário' }],
      incidents: [],
    });
    expect(Object.keys(more.cases)).toEqual(['c0c0ffe', 'c1100a1b2']);
    expect(more.incidents).toEqual(refs.incidents);
  });

  it('o título do cartão diz a ação, quantos casos e o motivo', () => {
    expect(triageCardTitle(proposal({ action: 'investigating' }))).toBe('Pôr 1 caso em análise');
    expect(
      triageCardTitle(
        proposal({
          action: 'resolved',
          closeReason: 'contained',
          cases: [shownCase(CASE_A, 'c0c0ffe'), shownCase(CASE_B, 'c1100a1b2')],
        }),
      ),
    ).toBe('Encerrar 2 casos como resolvidos — contido');
    expect(triageCardTitle(proposal({ action: 'legitimate', closeReason: 'expected' }))).toBe(
      'Encerrar 1 caso como legítimo — esperado ou autorizado',
    );
    expect(triageCardTitle(proposal({}))).toBe('Abrir um incidente com 1 caso');
    expect(triageCardTitle(proposal({ action: 'attach', incident: { id: INCIDENT, ref: 'i0beef0' } }))).toBe(
      'Anexar 1 caso a um incidente aberto',
    );
  });

  it('o motivo sugerido cabe no campo e não corta um caractere ao meio', () => {
    expect(suggestedReason(' Mesma origem. ')).toBe('Sugestão da IA: Mesma origem.');
    const long = suggestedReason('a'.repeat(TRIAGE_REASON_MAX - 17) + '😀😀');
    expect(long.length).toBeLessThanOrEqual(TRIAGE_REASON_MAX);
    expect(/[\uD800-\uDBFF]$/.test(long)).toBe(false);
  });

  it('o histórico leva o resumo de cada sugestão', () => {
    expect(triageSummary(proposal({ action: 'attach', incident: { id: INCIDENT, ref: 'i0beef0' } }))).toBe(
      '[Proposta: attach em [c0c0ffe] no [i0beef0]]',
    );
    expect(triageSummary(proposal({ action: 'resolved', closeReason: 'duplicate' }))).toBe(
      '[Proposta: resolved (duplicate) em [c0c0ffe]]',
    );
  });

  it('cada linha é conferida; a sugestão fora do contrato vira descartada', () => {
    expect(triageEventOf('{"type":"text","text":"Oi"}')).toEqual({ type: 'text', text: 'Oi' });
    expect(triageEventOf('{"type":"proposal","id":"p0","proposal":{"action":"apagar"}}')).toEqual({
      type: 'proposal_rejected',
    });
    expect(triageEventOf('{"type":"desconhecido"}')).toBeNull();
    expect(triageEventOf('não é json')).toBeNull();
  });

  it('a conversa guardada fora do formato começa vazia', () => {
    window.sessionStorage.setItem('verax.ia.triagem.teste', '{"turns":"x"}');
    expect(loadTriage('verax.ia.triagem.teste')).toEqual({ turns: [], refs: NO_REFS });
    window.sessionStorage.removeItem('verax.ia.triagem.teste');
  });
});
