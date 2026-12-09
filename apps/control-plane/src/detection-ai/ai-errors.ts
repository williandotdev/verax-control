import { HttpStatus } from '@nestjs/common';
import { DETECTION_AI_ERROR_CODES, type DetectionAiErrorCode } from '@verax/shared';
import { ApiError } from '../common/http/api-error.js';

/** O código do protocolo como resposta HTTP genérica, igual no cp-worker e no cp-public. */
const STATUS: Readonly<Record<DetectionAiErrorCode, [HttpStatus, string]>> = {
  ai_disabled: [HttpStatus.FORBIDDEN, 'A IA não está ligada para este cliente'],
  limit_reached: [HttpStatus.FORBIDDEN, 'O limite de uso da IA deste mês acabou'],
  rate_limited: [HttpStatus.TOO_MANY_REQUESTS, 'Muitas tentativas. Tente novamente mais tarde.'],
  unauthenticated: [HttpStatus.UNAUTHORIZED, 'Não autenticado'],
  unavailable: [HttpStatus.SERVICE_UNAVAILABLE, 'Indisponível'],
  refused: [HttpStatus.UNPROCESSABLE_ENTITY, 'Pedido recusado'],
  invalid_request: [HttpStatus.BAD_REQUEST, 'Pedido inválido'],
};

export function detectionAiError(code: DetectionAiErrorCode): ApiError {
  const [status, message] = STATUS[code];
  return new ApiError(status, message, code);
}

export function isDetectionAiErrorCode(value: unknown): value is DetectionAiErrorCode {
  return typeof value === 'string' && (DETECTION_AI_ERROR_CODES as readonly string[]).includes(value);
}

export const NDJSON_HEADERS: Readonly<Record<string, string>> = {
  'content-type': 'application/x-ndjson; charset=utf-8',
  'cache-control': 'no-store',
  'x-accel-buffering': 'no',
};
