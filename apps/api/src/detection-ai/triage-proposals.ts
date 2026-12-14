import {
  TRIAGE_AI_MAX_REQUEST_BYTES,
  TRIAGE_AI_REFS_PER_EVENT,
  type TriageAiPanelEvent,
  type TriageAiProposal,
  type TriageAiRequest,
  type TriageAiShownCase,
  type TriageAiShownProposal,
  triageAiShownProposalSchema,
} from '@verax/shared';
import type { TriageState } from './triage-context.js';

const bytesOf = (request: TriageAiRequest): number => Buffer.byteLength(JSON.stringify(request));

/**
 * O pedido da triagem ao plano de controle dentro do limite do corpo (`TRIAGE_AI_MAX_REQUEST_BYTES`, com folga): tira
 * primeiro os casos do fim (os de menor prioridade), depois os incidentes do fim, depois as trocas mais antigas da conversa
 * (fica a última pergunta). Null quando nem assim cabe.
 */
export function fitTriageRequest(
  request: TriageAiRequest,
  maxBytes = TRIAGE_AI_MAX_REQUEST_BYTES - 2048,
): TriageAiRequest | null {
  const context = {
    ...request.context,
    cases: [...request.context.cases],
    incidents: [...request.context.incidents],
  };
  let messages = [...request.messages];
  const current = (): TriageAiRequest => ({ messages, context });
  const shrinkers: (() => boolean)[] = [
    () => context.cases.pop() !== undefined,
    () => context.incidents.pop() !== undefined,
    () => {
      // A conversa alterna e termina na pessoa: sai o par mais antigo (pessoa e IA).
      if (messages.length < 3) return false;
      messages = messages.slice(2);
      return true;
    },
  ];
  for (const shrink of shrinkers) {
    while (bytesOf(current()) > maxBytes) {
      if (!shrink()) break;
    }
  }
  return bytesOf(current()) > maxBytes ? null : current();
}

/**
 * Confere de novo, contra o contexto que foi à IA nesta resposta, uma proposta que o plano de controle já conferiu pela
 * forma: cada caso citado está no contexto (os casos ativos deste cliente, lidos agora) e o incidente do anexar está entre
 * os abertos do contexto. Devolve a proposta como vai ao painel, com os casos e o incidente deste nó, ou null (o painel
 * diz que uma foi descartada). Nada aqui grava: quem aplica é a pessoa, pela triagem em massa de sempre.
 */
export function checkTriageProposal(
  proposal: TriageAiProposal,
  state: TriageState,
): TriageAiShownProposal | null {
  const cases: TriageAiShownCase[] = [];
  for (const ref of proposal.caseRefs) {
    const found = state.cases.get(ref);
    if (found === undefined) return null;
    cases.push(found);
  }
  let incident: { id: string; ref: string } | null = null;
  if (proposal.incidentRef !== null) {
    const found = state.incidents.get(proposal.incidentRef);
    if (found === undefined) return null;
    incident = found;
  }
  const parsed = triageAiShownProposalSchema.safeParse({
    action: proposal.action,
    cases,
    closeReason: proposal.closeReason,
    incident,
    rationale: proposal.rationale,
  });
  return parsed.success ? parsed.data : null;
}

/**
 * As referências do contexto que foi à IA, para o painel trocar `[c1a2b3c]` no texto por um link: em partes de até
 * `TRIAGE_AI_REFS_PER_EVENT` casos e incidentes cada. Nenhuma parte quando o contexto está vazio.
 */
export function refsEvents(state: TriageState): Extract<TriageAiPanelEvent, { type: 'refs' }>[] {
  const cases = [...state.cases.values()].map(({ ref, id, title }) => ({ ref, id, title }));
  const incidents = [...state.incidents.values()].map(({ ref, id }) => ({ ref, id }));
  const parts = Math.max(
    Math.ceil(cases.length / TRIAGE_AI_REFS_PER_EVENT),
    Math.ceil(incidents.length / TRIAGE_AI_REFS_PER_EVENT),
  );
  return Array.from({ length: parts }, (_, index) => {
    const from = index * TRIAGE_AI_REFS_PER_EVENT;
    return {
      type: 'refs' as const,
      cases: cases.slice(from, from + TRIAGE_AI_REFS_PER_EVENT),
      incidents: incidents.slice(from, from + TRIAGE_AI_REFS_PER_EVENT),
    };
  });
}
