import { Body, Controller, Post, Req, Res, UseGuards } from '@nestjs/common';
import {
  DETECTION_AI_TOKEN_PATTERN,
  detectionAiChatRequestSchema,
  type DetectionAiEvent,
} from '@verax/shared';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { WorkerCallerGuard, WorkerCallers } from '../internal/worker-caller.js';
import { DetectionAiChatService } from './ai-chat.service.js';
import { detectionAiError, NDJSON_HEADERS } from './ai-errors.js';

export const DETECTION_AI_INTERNAL_PATH = '/internal/node-ai/chat';

export const internalDetectionAiSchema = z.strictObject({
  token: z.string().regex(DETECTION_AI_TOKEN_PATTERN),
  request: detectionAiChatRequestSchema,
});

function requestIdOf(req: Request): string | undefined {
  const id = (req as Request & { id?: unknown }).id;
  return typeof id === 'string' ? id : undefined;
}

/**
 * A conversa no cp-worker, que só o cp-public chama (com o token interno dele), repassando o token da sessão do nó e
 * o pedido. As recusas saem antes de qualquer byte (o código HTTP e o código do protocolo); aceita, a resposta é NDJSON,
 * uma linha por evento, até o `done` ou o `error`.
 */
@Controller('internal/node-ai')
@UseGuards(WorkerCallerGuard)
@WorkerCallers('public')
export class InternalDetectionAiController {
  constructor(private readonly chat: DetectionAiChatService) {}

  @Post('chat')
  async converse(@Body() body: unknown, @Req() req: Request, @Res() res: Response): Promise<void> {
    const token = (body as { token?: unknown } | null)?.token;
    if (typeof token === 'string') {
      registerLiveSecret(token);
      res.on('close', () => forgetLiveSecret(token));
    }
    const parsed = internalDetectionAiSchema.safeParse(body);
    if (!parsed.success) throw detectionAiError('invalid_request');
    const started = await this.chat.start(parsed.data.token, parsed.data.request, requestIdOf(req));
    if (!started.ok) throw detectionAiError(started.code);
    res.status(200);
    for (const [name, value] of Object.entries(NDJSON_HEADERS)) res.setHeader(name, value);
    res.flushHeaders();
    const emit = (event: DetectionAiEvent): void => {
      if (!res.writableEnded && !res.destroyed) res.write(`${JSON.stringify(event)}\n`);
    };
    // A conversa vai até o fim mesmo que quem pediu desista: o custo da resposta precisa entrar no gasto do mês.
    await started.run(emit);
    if (!res.writableEnded) res.end();
  }
}
