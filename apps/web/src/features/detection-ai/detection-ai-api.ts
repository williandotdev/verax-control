import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type CoverageNewCase,
  coverageNewCaseResultSchema,
  DETECTION_AI_MAX_BODY_BYTES,
  DETECTION_AI_MAX_MESSAGE_LENGTH,
  DETECTION_AI_MAX_MESSAGES,
  DETECTION_AI_PANEL_CHAT_PATH,
  DETECTION_AI_STATUS_PATH,
  type DetectionAiErrorCode,
  type DetectionAiEvent,
  type DetectionAiMessage,
  type DetectionAiProposal,
  detectionAiStatusSchema,
  LOGIN_TUNING_GROUPS,
  type LoginTuning,
  parseDetectionAiEvent,
} from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * A conversa com a IA na tela "Casos de uso" (`/v1/detection-ai`). O servidor de antes responde 404 ao status, e a tela fica
 * sem a barra; com a IA desligada para o cliente, também. A conversa vive só nesta aba (sessionStorage), e vai inteira a
 * cada pergunta, só como texto. A IA só propõe: quem aplica é a pessoa, pelo formulário de sempre.
 */

export const DETECTION_AI_STATUS_KEY = ['detection-ai-status'] as const;

export const useDetectionAiStatus = (enabled: boolean) =>
  useQuery({
    queryKey: DETECTION_AI_STATUS_KEY,
    queryFn: () => api.get(DETECTION_AI_STATUS_PATH, detectionAiStatusSchema),
    enabled,
    retry: (count, error) => !(error instanceof ApiRequestError && error.status < 500) && count < 2,
    staleTime: 60_000,
  });

/** A recusa do servidor do cliente antes do fluxo (404: o servidor de antes; o resto, como na API). */
export function requestErrorCode(error: unknown): DetectionAiErrorCode {
  if (!(error instanceof ApiRequestError)) return 'unavailable';
  if (error.status === 404) return 'ai_disabled';
  if (error.status === 400 || error.status === 413) return 'invalid_request';
  if (error.status === 429) return 'rate_limited';
  return 'unavailable';
}

/** Uma proposta na tela, com o id que veio na resposta. */
export interface ShownProposal {
  id: string;
  proposal: DetectionAiProposal;
}

/** Uma fala na tela: a da pessoa, ou a da IA com o texto, as propostas e o desfecho. */
export interface ChatTurn {
  role: 'user' | 'assistant';
  text: string;
  proposals: ShownProposal[];
  /** Propostas que não passaram na conferência (do plano de controle ou do servidor do cliente). */
  rejected: number;
  error: DetectionAiErrorCode | null;
  /** A IA recusou ou a resposta foi cortada. */
  stop: 'refusal' | 'max_tokens' | null;
}

/** Um parâmetro mudado, como a pessoa lê no cartão e no histórico. */
const changeText = ({ group, param, value }: { group: string; param: string; value: number }) =>
  `${group}.${param}=${value}`;

/** O resumo de uma proposta, para o histórico que volta à IA (ela vê o que já propôs, sem repetir o JSON). */
export function proposalSummary(proposal: DetectionAiProposal): string {
  switch (proposal.kind) {
    case 'tuning':
      return `[Proposta: parâmetros de ${proposal.scenarioId}: ${proposal.changes.map(changeText).join(', ')}]`;
    case 'rule':
      return `[Proposta: regra "${proposal.rule.name}" (${proposal.rule.kind})]`;
    case 'list':
      return proposal.targetListId === null
        ? `[Proposta: lista "${proposal.list.name}" com ${proposal.entries.length} valores]`
        : `[Proposta: ${proposal.entries.length} valores na lista ${proposal.targetListId}]`;
    case 'new_case':
      return `[Proposta: caso novo "${proposal.title}"]`;
  }
}

const bytesOf = (messages: readonly DetectionAiMessage[]): number =>
  new TextEncoder().encode(JSON.stringify({ messages })).byteLength;

/** Uma fala, como vai ao servidor: o texto e, na da IA, o resumo do que ela propôs. */
interface SpokenTurn {
  role: 'user' | 'assistant';
  text: string;
}

/**
 * A conversa como vai ao servidor: as falas alternadas (a da IA com o resumo das propostas, `summaries`, cortada no
 * teto), as 20 últimas, e menos se passar do teto do corpo (saem as trocas mais antigas; a última pergunta fica). Serve às
 * duas barras (casos de uso e triagem).
 */
export function messagesFromTurns<T extends SpokenTurn>(
  turns: readonly T[],
  summaries: (turn: T) => readonly string[],
): DetectionAiMessage[] {
  let messages: DetectionAiMessage[] = turns.map((turn) => {
    if (turn.role === 'user')
      return { role: 'user', text: turn.text.slice(0, DETECTION_AI_MAX_MESSAGE_LENGTH) };
    const text = [turn.text.trim(), ...summaries(turn)].filter((part) => part.length > 0).join('\n');
    return {
      role: 'assistant',
      text: (text.length > 0 ? text : '(sem resposta)').slice(0, DETECTION_AI_MAX_MESSAGE_LENGTH),
    };
  });
  // Termina na pessoa e começa nela: a conversa alterna.
  while (
    messages.length > DETECTION_AI_MAX_MESSAGES ||
    (messages.length > 1 && messages[0]?.role !== 'user')
  ) {
    messages = messages.slice(messages[0]?.role === 'user' ? 2 : 1);
  }
  while (messages.length > 2 && bytesOf(messages) > DETECTION_AI_MAX_BODY_BYTES) messages = messages.slice(2);
  return messages;
}

/** A conversa dos casos de uso como vai ao servidor (`messagesFromTurns`). */
export const messagesForRequest = (turns: readonly ChatTurn[]): DetectionAiMessage[] =>
  messagesFromTurns(turns, (turn) => turn.proposals.map((item) => proposalSummary(item.proposal)));

/** Os valores do formulário dos parâmetros com as mudanças propostas (o servidor já conferiu que existem). */
export function tunedValues(
  base: LoginTuning,
  changes: readonly { group: string; param: string; value: number }[],
) {
  const values = structuredClone(base) as Record<string, Record<string, number>>;
  for (const { group, param, value } of changes) {
    const target = (LOGIN_TUNING_GROUPS as readonly string[]).includes(group) ? values[group] : undefined;
    if (target !== undefined && Object.hasOwn(target, param)) target[param] = value;
  }
  return values as LoginTuning;
}

/**
 * Uma linha da resposta: o evento conferido pelo contrato; a proposta fora do contrato vira descartada (não derruba a
 * conversa); qualquer outra coisa, null.
 */
export function eventOf(line: string): DetectionAiEvent | null {
  const event = parseDetectionAiEvent(line);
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

/**
 * Manda a conversa a `path` e entrega cada evento da resposta (NDJSON) à medida que chega, conferido por `parse`. Uma
 * linha fora do protocolo ou a resposta que acaba sem o fim (`done` ou `error`) viram `unavailable`. O `signal` para a
 * leitura (o botão "Parar"). Serve às duas barras.
 */
export async function streamAiEvents<E extends { type: string }>(
  path: string,
  messages: DetectionAiMessage[],
  parse: (line: string) => E | null,
  onEvent: (event: E) => void,
  signal: AbortSignal,
  unavailable: E,
): Promise<void> {
  const response = await api.postStream(path, { messages }, 'application/x-ndjson', signal);
  const reader = response.body?.getReader();
  if (reader === undefined) {
    onEvent(unavailable);
    return;
  }
  const decoder = new TextDecoder();
  let pending = '';
  const handle = (line: string): boolean => {
    if (line.trim().length === 0) return false;
    const event = parse(line);
    onEvent(event ?? unavailable);
    return event === null || event.type === 'done' || event.type === 'error';
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      pending += decoder.decode(value, { stream: true });
      let newline = pending.indexOf('\n');
      while (newline >= 0) {
        const line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        if (handle(line)) return;
        newline = pending.indexOf('\n');
      }
    }
    if (handle(pending + decoder.decode())) return;
    onEvent(unavailable);
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/** A conversa dos casos de uso (`streamAiEvents` com o protocolo dela). */
export const streamDetectionAiChat = (
  messages: DetectionAiMessage[],
  onEvent: (event: DetectionAiEvent) => void,
  signal: AbortSignal,
): Promise<void> =>
  streamAiEvents(DETECTION_AI_PANEL_CHAT_PATH, messages, eventOf, onEvent, signal, {
    type: 'error',
    code: 'unavailable',
  });

/** O pedido de um caso de uso novo à Verax (a proposta da IA que precisa de lógica nova no motor). */
export const useRequestNewCase = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (newCase: CoverageNewCase) =>
      api.post('/v1/detection-coverage/requests', { newCase }, coverageNewCaseResultSchema),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['detection-coverage'] }),
  });
};
