import { TRIAGE_AI_TEXT_REF, TRIAGE_REASON_MAX, type TriageAiShownProposal } from '@verax/shared';
import { CLOSE_REASON_LABELS } from '@/features/findings/labels';
import { caseCount } from '@/features/cases/labels';
import type { TriageRefs } from './triage-ai-api';

/** O título do cartão de uma proposta, em uma linha. */
export function triageCardTitle(proposal: TriageAiShownProposal): string {
  const count = proposal.cases.length;
  const cases = caseCount(count);
  const reason =
    proposal.closeReason === null ? '' : ` — ${lowerFirst(CLOSE_REASON_LABELS[proposal.closeReason].label)}`;
  switch (proposal.action) {
    case 'investigating':
      return `Pôr ${cases} em análise`;
    case 'legitimate':
      return `Encerrar ${cases} como ${count === 1 ? 'legítimo' : 'legítimos'}${reason}`;
    case 'resolved':
      return `Encerrar ${cases} como ${count === 1 ? 'resolvido' : 'resolvidos'}${reason}`;
    case 'promote':
      return `Abrir um incidente com ${cases}`;
    case 'attach':
      return `Anexar ${cases} a um incidente aberto`;
  }
}

const lowerFirst = (text: string): string => text.charAt(0).toLowerCase() + text.slice(1);

/** O motivo que a confirmação já traz: "Sugestão da IA: ...", no teto do campo, sem cortar um caractere ao meio. */
export function suggestedReason(rationale: string): string {
  let text = `Sugestão da IA: ${rationale.trim()}`.slice(0, TRIAGE_REASON_MAX);
  const last = text.charCodeAt(text.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) text = text.slice(0, -1);
  return text;
}

/** Um pedaço do texto da IA: texto, ou uma referência conhecida (o caso com o título, ou o incidente). */
export type TriageSegment =
  | { kind: 'text'; text: string }
  | { kind: 'case'; ref: string; id: string; title: string }
  | { kind: 'incident'; ref: string; id: string };

/**
 * O texto da IA em pedaços: cada `[c…]` ou `[i…]` que o servidor mandou nas referências vira o caso ou o incidente; a
 * referência que ninguém mandou fica como estava (texto).
 */
export function triageSegments(text: string, refs: TriageRefs): TriageSegment[] {
  // O split não usa o lastIndex nem o g: a mesma expressão do contrato serve.
  const parts = text.split(TRIAGE_AI_TEXT_REF);
  const segments: TriageSegment[] = [];
  const push = (piece: string) => {
    if (piece.length === 0) return;
    const last = segments.at(-1);
    if (last?.kind === 'text') last.text += piece;
    else segments.push({ kind: 'text', text: piece });
  };
  parts.forEach((part, index) => {
    if (index % 2 === 0) {
      push(part);
      return;
    }
    const known = part.startsWith('c') ? refs.cases[part] : undefined;
    const incident = part.startsWith('i') ? refs.incidents[part] : undefined;
    if (known !== undefined) segments.push({ kind: 'case', ref: part, id: known.id, title: known.title });
    else if (incident !== undefined) segments.push({ kind: 'incident', ref: part, id: incident.id });
    else push(`[${part}]`);
  });
  return segments;
}

/** A referência como a pessoa lê, sem a letra: "#0c0ffe". */
export const shortRef = (ref: string): string => `#${ref.slice(1)}`;
