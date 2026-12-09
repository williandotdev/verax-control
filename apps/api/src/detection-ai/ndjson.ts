import {
  DETECTION_AI_ERROR_CODES,
  DETECTION_AI_MAX_EVENT_BYTES,
  DETECTION_AI_MAX_REQUEST_BYTES,
  DETECTION_AI_MAX_RESPONSE_BYTES,
  type DetectionAiChatRequest,
  type DetectionAiErrorCode,
  type DetectionAiEvent,
} from '@verax/shared';

/** A resposta do plano de controle passou de um teto (a linha ou o total): a conversa para ali. */
export class NdjsonLimitError extends Error {
  constructor() {
    super('resposta da IA maior que o limite');
    this.name = 'NdjsonLimitError';
  }
}

/**
 * As linhas de uma resposta NDJSON, sem a quebra, à medida que chegam: uma linha maior que `maxLine` bytes ou o total
 * acima de `maxTotal` param a leitura com `NdjsonLimitError` (o resto não é lido). A linha vazia é pulada.
 */
export async function* ndjsonLines(
  body: ReadableStream<Uint8Array>,
  { maxLine = DETECTION_AI_MAX_EVENT_BYTES, maxTotal = DETECTION_AI_MAX_RESPONSE_BYTES } = {},
): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let pending = '';
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxTotal) throw new NdjsonLimitError();
      pending += decoder.decode(value, { stream: true });
      let newline = pending.indexOf('\n');
      while (newline >= 0) {
        const line = pending.slice(0, newline).replace(/\r$/, '');
        pending = pending.slice(newline + 1);
        if (Buffer.byteLength(line) > maxLine) throw new NdjsonLimitError();
        if (line.length > 0) yield line;
        newline = pending.indexOf('\n');
      }
      if (Buffer.byteLength(pending) > maxLine) throw new NdjsonLimitError();
    }
    const last = (pending + decoder.decode()).replace(/\r$/, '');
    if (Buffer.byteLength(last) > maxLine) throw new NdjsonLimitError();
    if (last.length > 0) yield last;
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/** Uma linha NDJSON de evento do protocolo. */
export const eventLine = (event: DetectionAiEvent): string => `${JSON.stringify(event)}\n`;

/** O código de uma recusa do plano de controle: o do corpo, se for do protocolo; senão, pelo status. */
export function errorCodeOf(status: number, body: unknown): DetectionAiErrorCode {
  const code = typeof body === 'object' && body !== null && 'code' in body ? body.code : null;
  if (typeof code === 'string' && (DETECTION_AI_ERROR_CODES as readonly string[]).includes(code)) {
    return code as DetectionAiErrorCode;
  }
  if (status === 401) return 'unauthenticated';
  if (status === 403) return 'ai_disabled';
  if (status === 429) return 'rate_limited';
  if (status === 400) return 'invalid_request';
  if (status === 422) return 'refused';
  return 'unavailable';
}

const bytesOf = (request: DetectionAiChatRequest): number => Buffer.byteLength(JSON.stringify(request));

/**
 * O pedido ao plano de controle dentro do limite do corpo (`DETECTION_AI_MAX_REQUEST_BYTES`, com folga): tira primeiro
 * as amostras, depois a atividade das regras menos frequentes, depois as trocas mais antigas da conversa (fica a última
 * pergunta), depois as regras e os casos de uso do fim. Null quando nem assim cabe.
 */
export function fitChatRequest(
  request: DetectionAiChatRequest,
  maxBytes = DETECTION_AI_MAX_REQUEST_BYTES - 2048,
): DetectionAiChatRequest | null {
  const context = {
    ...request.context,
    samples: [...request.context.samples],
    activity: [...request.context.activity],
    rules: [...request.context.rules],
    scenarios: [...request.context.scenarios],
  };
  let messages = [...request.messages];
  const current = (): DetectionAiChatRequest => ({ messages, context });
  const shrinkers: (() => boolean)[] = [
    () => context.samples.pop() !== undefined,
    () => context.activity.pop() !== undefined,
    () => {
      // A conversa alterna e termina na pessoa: sai o par mais antigo (pessoa e IA).
      if (messages.length < 3) return false;
      messages = messages.slice(2);
      return true;
    },
    () => context.rules.pop() !== undefined,
    () => context.scenarios.pop() !== undefined,
  ];
  for (const shrink of shrinkers) {
    while (bytesOf(current()) > maxBytes) {
      if (!shrink()) break;
    }
  }
  return bytesOf(current()) > maxBytes ? null : current();
}
