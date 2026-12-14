import { Body, Controller, Post, Req, Res, UseGuards } from '@nestjs/common';
import {
  DETECTION_AI_TOKEN_PATTERN,
  detectionAiChatRequestSchema,
  triageAiRequestSchema,
} from '@verax/shared';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { WorkerCallerGuard, WorkerCallers } from '../internal/worker-caller.js';
import { type AiEvent, type AiStart, DetectionAiChatService } from './ai-chat.service.js';
import { detectionAiError, NDJSON_HEADERS } from './ai-errors.js';

export const DETECTION_AI_INTERNAL_PATH = '/internal/node-ai/chat';
export const TRIAGE_AI_INTERNAL_PATH = '/internal/node-ai/triage';

export const internalDetectionAiSchema = z.strictObject({
  token: z.string().regex(DETECTION_AI_TOKEN_PATTERN),
  request: detectionAiChatRequestSchema,
});
export const internalTriageAiSchema = z.strictObject({
  token: z.string().regex(DETECTION_AI_TOKEN_PATTERN),
  request: triageAiRequestSchema,
});

/** O token da sessão do nó, guardado como segredo vivo do log enquanto a resposta não fecha (antes de conferir a forma). */
function guardToken(body: unknown, res: Response): void {
  const token = (body as { token?: unknown } | null)?.token;
  if (typeof token === 'string') {
    registerLiveSecret(token);
    res.on('close', () => forgetLiveSecret(token));
  }
}

function requestIdOf(req: Request): string | undefined {
  const id = (req as Request & { id?: unknown }).id;
  return typeof id === 'string' ? id : undefined;
}

/**
 * A IA no cp-worker, que só o cp-public chama (com o token interno dele), repassando o token da sessão do nó e o pedido:
 * a conversa nos casos de uso (`chat`) e a triagem dos casos (`triage`). As recusas saem antes de qualquer byte (o código
 * HTTP e o código do protocolo); aceita, a resposta é NDJSON, uma linha por evento, até o `done` ou o `error`.
 */
@Controller('internal/node-ai')
@UseGuards(WorkerCallerGuard)
@WorkerCallers('public')
export class InternalDetectionAiController {
  constructor(private readonly ai: DetectionAiChatService) {}

  @Post('chat')
  async converse(@Body() body: unknown, @Req() req: Request, @Res() res: Response): Promise<void> {
    guardToken(body, res);
    const parsed = internalDetectionAiSchema.safeParse(body);
    if (!parsed.success) throw detectionAiError('invalid_request');
    const started = await this.ai.start(parsed.data.token, parsed.data.request, requestIdOf(req));
    await respond(started, res);
  }

  @Post('triage')
  async triage(@Body() body: unknown, @Req() req: Request, @Res() res: Response): Promise<void> {
    guardToken(body, res);
    const parsed = internalTriageAiSchema.safeParse(body);
    if (!parsed.success) throw detectionAiError('invalid_request');
    const started = await this.ai.startTriage(parsed.data.token, parsed.data.request, requestIdOf(req));
    await respond(started, res);
  }
}

/** A recusa como resposta HTTP; aceita, o fluxo NDJSON até o fim. */
async function respond<P>(started: AiStart<P>, res: Response): Promise<void> {
  if (!started.ok) throw detectionAiError(started.code);
  res.status(200);
  for (const [name, value] of Object.entries(NDJSON_HEADERS)) res.setHeader(name, value);
  res.flushHeaders();
  const emit = (event: AiEvent<P>): void => {
    if (!res.writableEnded && !res.destroyed) res.write(`${JSON.stringify(event)}\n`);
  };
  // A resposta vai até o fim mesmo que quem pediu desista: o custo dela precisa entrar no gasto do mês.
  await started.run(emit);
  if (!res.writableEnded) res.end();
}
