import type { DetectionAiChatRequest, DetectionAiErrorCode, TriageAiRequest } from '@verax/shared';
import type { IdTokenSource } from '../status/id-token.js';
import { isDetectionAiErrorCode } from './ai-errors.js';
import { DETECTION_AI_INTERNAL_PATH, TRIAGE_AI_INTERNAL_PATH } from './internal-detection-ai.controller.js';

/**
 * O caminho do cp-public até o cp-worker na IA (a conversa nos casos de uso e a triagem dos casos): o mesmo desenho da
 * sincronização (o token interno do cp-public, `redirect: 'error'`), com a diferença de que a resposta aceita é um fluxo
 * NDJSON repassado sem ler.
 */
export class DetectionAiGatewayError extends Error {
  constructor(readonly code: DetectionAiErrorCode) {
    super(`conversa recusada: ${code}`);
    this.name = 'DetectionAiGatewayError';
  }
}

export interface DetectionAiGateway {
  /** O fluxo NDJSON do cp-worker; `DetectionAiGatewayError` numa recusa. */
  chat(
    token: string,
    request: DetectionAiChatRequest,
    requestId?: string,
  ): Promise<ReadableStream<Uint8Array>>;
  /** A triagem dos casos, pelo mesmo caminho. */
  triage(token: string, request: TriageAiRequest, requestId?: string): Promise<ReadableStream<Uint8Array>>;
}

export const DETECTION_AI_GATEWAY = Symbol('DETECTION_AI_GATEWAY');

/** A espera da primeira resposta do cp-worker (as conferências; a IA ainda não foi chamada). */
const CONNECT_TIMEOUT_MS = 20_000;

function codeOf(text: string): unknown {
  try {
    return (JSON.parse(text) as { code?: unknown } | null)?.code;
  } catch {
    return undefined;
  }
}

export class WorkerDetectionAiGateway implements DetectionAiGateway {
  constructor(
    private readonly workerUrl: string,
    private readonly idTokens: IdTokenSource,
    private readonly fetchFn: typeof fetch = fetch,
  ) {}

  chat(
    token: string,
    request: DetectionAiChatRequest,
    requestId?: string,
  ): Promise<ReadableStream<Uint8Array>> {
    return this.open(DETECTION_AI_INTERNAL_PATH, token, request, requestId);
  }

  triage(token: string, request: TriageAiRequest, requestId?: string): Promise<ReadableStream<Uint8Array>> {
    return this.open(TRIAGE_AI_INTERNAL_PATH, token, request, requestId);
  }

  private async open(
    path: string,
    token: string,
    request: DetectionAiChatRequest | TriageAiRequest,
    requestId: string | undefined,
  ): Promise<ReadableStream<Uint8Array>> {
    const identity = await this.idTokens.get(this.workerUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CONNECT_TIMEOUT_MS);
    let response: Response;
    try {
      response = await this.fetchFn(new URL(path, this.workerUrl), {
        method: 'POST',
        headers: {
          authorization: `Bearer ${identity}`,
          'content-type': 'application/json',
          ...(requestId === undefined ? {} : { 'x-request-id': requestId }),
        },
        body: JSON.stringify({ token, request }),
        redirect: 'error',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (response.status !== 200 || response.body === null) {
      const code = codeOf(await response.text());
      throw new DetectionAiGatewayError(isDetectionAiErrorCode(code) ? code : 'unavailable');
    }
    return response.body;
  }
}

export class UnconfiguredDetectionAiGateway implements DetectionAiGateway {
  chat(): Promise<never> {
    return Promise.reject(new DetectionAiGatewayError('unavailable'));
  }

  triage(): Promise<never> {
    return Promise.reject(new DetectionAiGatewayError('unavailable'));
  }
}
