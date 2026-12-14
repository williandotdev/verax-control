import { Injectable } from '@nestjs/common';
import { type DetectionAiErrorCode } from '@verax/shared';
import { errorCodeOf, ndjsonLines } from './ndjson.js';

/** Até a resposta começar (o plano de controle confere o limite e abre o fluxo antes de chamar a IA). */
export const DETECTION_AI_CONNECT_MS = 20_000;
/** A conversa inteira, do pedido ao fim da resposta. */
export const DETECTION_AI_TOTAL_MS = 300_000;
/** Conversas ao mesmo tempo por cliente neste processo (o plano de controle tem o mesmo teto), somando as duas barras. */
export const DETECTION_AI_CONCURRENT = 2;

/** Uma linha NDJSON (os eventos dos dois protocolos da IA são objetos JSON de uma linha). */
export const jsonLine = (event: object): string => `${JSON.stringify(event)}\n`;
export const errorLine = (code: DetectionAiErrorCode): string => jsonLine({ type: 'error', code });

/** O que fazer com cada evento conferido: as linhas que ele vira e, se ele fecha a resposta, o desfecho (para o log). */
export interface RelayStep {
  lines: readonly string[];
  end?: string;
}

export interface RelayOptions<E> {
  fetchImpl: typeof fetch;
  url: string;
  token: string;
  body: string;
  /** A pessoa saiu (a conexão do painel caiu). */
  signal: AbortSignal;
  /** Uma linha do plano de controle, conferida pelo protocolo; null fora dele. */
  parse: (line: string) => E | null;
  handle: (event: E) => RelayStep;
  /** O desfecho, no fim (o `done`, o `error` ou `unavailable`), para o log de contagens. */
  finish: (outcome: string) => void;
}

/**
 * A resposta do plano de controle, linha a linha: cada linha conferida pelo protocolo (`parse`) vira o que `handle`
 * disser. Uma linha fora do protocolo, um teto passado, a rede ou a resposta que acaba sem o fim viram `error`
 * (`unavailable`); a recusa antes do fluxo vira o `error` com o código dela. O token só vai no cabeçalho, e nunca para o
 * log. O mesmo para a conversa nos casos de uso e para a triagem dos casos.
 */
export async function* relayFromControlPlane<E>(options: RelayOptions<E>): AsyncGenerator<string> {
  const connect = new AbortController();
  const connectTimer = setTimeout(() => connect.abort(), DETECTION_AI_CONNECT_MS);
  const signal = AbortSignal.any([
    options.signal,
    connect.signal,
    AbortSignal.timeout(DETECTION_AI_TOTAL_MS),
  ]);
  let outcome = 'unavailable';
  try {
    let response: Response;
    try {
      response = await options.fetchImpl(options.url, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${options.token}`,
          'content-type': 'application/json',
          accept: 'application/x-ndjson',
        },
        body: options.body,
        redirect: 'error',
        cache: 'no-store',
        signal,
      });
    } catch {
      yield errorLine('unavailable');
      return;
    } finally {
      clearTimeout(connectTimer);
    }
    if (response.status !== 200 || response.body === null) {
      const errorBody: unknown = await response.json().catch(() => null);
      const code = errorCodeOf(response.status, errorBody);
      outcome = code;
      yield errorLine(code);
      return;
    }
    try {
      for await (const raw of ndjsonLines(response.body)) {
        const event = options.parse(raw);
        if (event === null) break;
        const step = options.handle(event);
        for (const line of step.lines) yield line;
        if (step.end !== undefined) {
          outcome = step.end;
          return;
        }
      }
    } catch {
      // O teto da resposta, a rede ou a pessoa que saiu: o fim abaixo.
    }
    outcome = 'unavailable';
    yield errorLine('unavailable');
  } finally {
    options.finish(outcome);
  }
}

/**
 * As vagas de conversa com a IA por cliente neste processo, somando a conversa nos casos de uso e a triagem dos casos.
 * A vaga é tomada só quando a resposta começa a sair (o fluxo que nunca é lido não prende a vaga) e solta no fim.
 */
@Injectable()
export class DetectionAiSlots {
  private readonly active = new Map<string, number>();

  run(
    tenantId: string,
    events: AsyncIterable<string>,
    limit = DETECTION_AI_CONCURRENT,
  ): AsyncGenerator<string> {
    const active = this.active;
    return (async function* () {
      const running = active.get(tenantId) ?? 0;
      if (running >= limit) {
        yield errorLine('rate_limited');
        return;
      }
      active.set(tenantId, running + 1);
      try {
        yield* events;
      } finally {
        const left = (active.get(tenantId) ?? 1) - 1;
        if (left <= 0) active.delete(tenantId);
        else active.set(tenantId, left);
      }
    })();
  }

  /** Quantas conversas do cliente estão em curso (para os testes). */
  running(tenantId: string): number {
    return this.active.get(tenantId) ?? 0;
  }
}
