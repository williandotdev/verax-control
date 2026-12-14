import {
  DETECTION_AI_ERROR_CODES,
  type DetectionAiErrorCode,
  type DetectionAiMessage,
  detectionAiStatusSchema,
  parseTriageAiPanelEvent,
  TRIAGE_AI_PANEL_PATH,
  TRIAGE_AI_STATUS_PATH,
  TRIAGE_CASE_REF_PATTERN,
  TRIAGE_INCIDENT_REF_PATTERN,
  type TriageAiPanelEvent,
  type TriageAiShownProposal,
  triageAiShownProposalSchema,
} from '@verax/shared';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';
import { messagesFromTurns, streamAiEvents } from './detection-ai-api';

/**
 * A triagem com IA na tela Casos (`/v1/detection-ai/triage`): a mesma IA, a mesma sessão e o mesmo limite da conversa nos
 * casos de uso; o que muda é o contexto (os casos ativos, que o servidor monta) e as propostas (ações da triagem em massa,
 * que a pessoa aplica pela confirmação de sempre). A conversa vive só nesta aba (sessionStorage).
 */

export const TRIAGE_AI_STATUS_KEY = ['triage-ai-status'] as const;

/**
 * A barra aparece? O status da triagem é de quem faz triagem (o analista também, que não vê a tela "Casos de uso");
 * a leitura recebe 403 e o nó de antes 404: nos dois, sem barra.
 */
export const useTriageAiStatus = (enabled: boolean) =>
  useQuery({
    queryKey: TRIAGE_AI_STATUS_KEY,
    queryFn: () => api.get(TRIAGE_AI_STATUS_PATH, detectionAiStatusSchema),
    enabled,
    retry: (count, error) => !(error instanceof ApiRequestError && error.status < 500) && count < 2,
    staleTime: 60_000,
  });

/** A pergunta do botão "Analisar casos ativos". */
export const TRIAGE_QUESTION =
  'Analise os casos ativos: ligue os que parecem o mesmo fato e diga o que fazer, em ordem de prioridade.';

export const TRIAGE_STORAGE_PREFIX = 'verax.ia.triagem.';
export const MAX_TRIAGE_TURNS = 40;
/** As referências guardadas da conversa (as de cada resposta se juntam). */
const MAX_STORED_REFS = 1_000;

/** Uma proposta na tela: o id da resposta e se a pessoa já a aplicou. */
export interface TriageShown {
  id: string;
  proposal: TriageAiShownProposal;
  applied: boolean;
}

export interface TriageTurn {
  role: 'user' | 'assistant';
  text: string;
  proposals: TriageShown[];
  rejected: number;
  error: DetectionAiErrorCode | null;
  stop: 'refusal' | 'max_tokens' | null;
}

/** As referências que o servidor mandou, de toda a conversa: o caso (id e título) e o incidente (id) de cada uma. */
export interface TriageRefs {
  cases: Readonly<Record<string, { id: string; title: string }>>;
  incidents: Readonly<Record<string, { id: string }>>;
}
export const NO_REFS: TriageRefs = { cases: {}, incidents: {} };

/** Junta as referências de um evento `refs` às que a conversa já tem (a de agora vale mais). */
export function mergeRefs(
  current: TriageRefs,
  event: Extract<TriageAiPanelEvent, { type: 'refs' }>,
): TriageRefs {
  const cases = { ...current.cases };
  for (const item of event.cases) cases[item.ref] = { id: item.id, title: item.title };
  const incidents = { ...current.incidents };
  for (const item of event.incidents) incidents[item.ref] = { id: item.id };
  return { cases, incidents };
}

/** O resumo de uma proposta, para o histórico que volta à IA (ela vê o que já propôs). */
export function triageSummary(proposal: TriageAiShownProposal): string {
  const action =
    proposal.closeReason === null ? proposal.action : `${proposal.action} (${proposal.closeReason})`;
  const cases = proposal.cases.map((item) => `[${item.ref}]`).join(', ');
  const incident = proposal.incident === null ? '' : ` no [${proposal.incident.ref}]`;
  return `[Proposta: ${action} em ${cases}${incident}]`;
}

export const triageMessages = (turns: readonly TriageTurn[]): DetectionAiMessage[] =>
  messagesFromTurns(turns, (turn) => turn.proposals.map((item) => triageSummary(item.proposal)));

/**
 * Uma linha da resposta: o evento conferido pelo contrato; a proposta fora dele vira descartada (não derruba a conversa);
 * qualquer outra coisa, null.
 */
export function triageEventOf(line: string): TriageAiPanelEvent | null {
  const event = parseTriageAiPanelEvent(line);
  if (event !== null) return event;
  try {
    const value = JSON.parse(line) as unknown;
    if (typeof value === 'object' && value !== null && (value as { type?: unknown }).type === 'proposal') {
      return { type: 'proposal_rejected' };
    }
  } catch {
    // Não é JSON: null abaixo.
  }
  return null;
}

export const streamTriageAi = (
  messages: DetectionAiMessage[],
  onEvent: (event: TriageAiPanelEvent) => void,
  signal: AbortSignal,
): Promise<void> =>
  streamAiEvents(TRIAGE_AI_PANEL_PATH, messages, triageEventOf, onEvent, signal, {
    type: 'error',
    code: 'unavailable',
  });

/** A conversa guardada na aba, conferida ao ler (fora do formato, começa vazia). */
const storedSchema = z.object({
  turns: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        text: z.string().max(600_000),
        proposals: z
          .array(
            z.object({ id: z.string().max(8), proposal: triageAiShownProposalSchema, applied: z.boolean() }),
          )
          .max(50),
        rejected: z.int().min(0).max(1000),
        error: z.enum(DETECTION_AI_ERROR_CODES).nullable(),
        stop: z.enum(['refusal', 'max_tokens']).nullable(),
      }),
    )
    .max(MAX_TRIAGE_TURNS),
  refs: z.object({
    cases: z.record(
      z.string().regex(TRIAGE_CASE_REF_PATTERN),
      z.object({ id: z.uuid(), title: z.string().max(200) }),
    ),
    incidents: z.record(z.string().regex(TRIAGE_INCIDENT_REF_PATTERN), z.object({ id: z.uuid() })),
  }),
});

export interface TriageConversation {
  turns: TriageTurn[];
  refs: TriageRefs;
}

export function loadTriage(key: string): TriageConversation {
  try {
    const raw = window.sessionStorage.getItem(key);
    if (raw === null) return { turns: [], refs: NO_REFS };
    const parsed = storedSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : { turns: [], refs: NO_REFS };
  } catch {
    return { turns: [], refs: NO_REFS };
  }
}

export function saveTriage(key: string, conversation: TriageConversation): void {
  const keep = <T>(record: Readonly<Record<string, T>>) =>
    Object.fromEntries(Object.entries(record).slice(-MAX_STORED_REFS));
  try {
    window.sessionStorage.setItem(
      key,
      JSON.stringify({
        turns: conversation.turns.slice(-MAX_TRIAGE_TURNS),
        refs: { cases: keep(conversation.refs.cases), incidents: keep(conversation.refs.incidents) },
      }),
    );
  } catch {
    // Sem espaço na aba: a conversa segue só na tela.
  }
}
