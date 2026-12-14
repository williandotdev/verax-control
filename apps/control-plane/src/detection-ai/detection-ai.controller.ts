import { Body, Controller, HttpStatus, Inject, Post, Req, Res } from '@nestjs/common';
import {
  DETECTION_AI_MAX_RESPONSE_BYTES,
  DETECTION_AI_TOKEN_PATTERN,
  detectionAiChatRequestSchema,
  triageAiRequestSchema,
} from '@verax/shared';
import type { Request, Response } from 'express';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { CLOCK, type Clock } from '../common/clock.js';
import { ApiError } from '../common/http/api-error.js';
import { rateLimitKey, type RateLimitRule, TokenBucketLimiter } from '../common/http/rate-limiter.js';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { detectionAiError, NDJSON_HEADERS } from './ai-errors.js';
import {
  DETECTION_AI_GATEWAY,
  type DetectionAiGateway,
  DetectionAiGatewayError,
} from './detection-ai-gateway.js';

/**
 * Respostas da IA por IP por hora na rota pública (cada nó sai por um IP; folga para várias pessoas do mesmo cliente).
 * A conversa e a triagem tiram do mesmo balde: as duas gastam o mesmo limite do cliente.
 */
export const DETECTION_AI_PER_IP: RateLimitRule = { capacity: 120, windowMs: 60 * 60_000 };
/** O teto de uma conversa inteira repassada (a IA pensa e escreve; o cp-worker tem o teto dele). */
export const DETECTION_AI_RELAY_MS = 300_000;

export class DetectionAiRateLimits {
  readonly chat: TokenBucketLimiter;

  constructor(clock: Clock) {
    this.chat = new TokenBucketLimiter(DETECTION_AI_PER_IP, clock);
  }
}

export const DETECTION_AI_RATE_LIMITS = Symbol('DETECTION_AI_RATE_LIMITS');

export const DETECTION_AI_RATE_LIMITS_PROVIDER = {
  provide: DETECTION_AI_RATE_LIMITS,
  useFactory: (clock: Clock) => new DetectionAiRateLimits(clock),
  inject: [CLOCK],
};

function requestIdOf(req: Request): string | undefined {
  const id = (req as Request & { id?: unknown }).id;
  return typeof id === 'string' ? id : undefined;
}

function bearer(header: string | undefined): string | undefined {
  const match = /^Bearer (\S+)$/.exec(header ?? '');
  const token = match?.[1];
  return token !== undefined && DETECTION_AI_TOKEN_PATTERN.test(token) ? token : undefined;
}

/**
 * `POST /v1/node-ai/chat` (a conversa nos casos de uso) e `POST /v1/node-ai/triage` (a triagem dos casos) no cp-public:
 * o servidor do cliente fala com a IA com o token curto que recebeu na sincronização. Aqui só o ritmo por IP, a forma do
 * token e do pedido; o resto (o token, o cliente, a ligação e o limite) o cp-worker confere. A resposta do cp-worker passa
 * adiante sem ser lida, com teto de bytes e de tempo.
 */
@Controller('node-ai')
export class DetectionAiController {
  constructor(
    @Inject(DETECTION_AI_GATEWAY) private readonly gateway: DetectionAiGateway,
    @Inject(DETECTION_AI_RATE_LIMITS) private readonly limits: DetectionAiRateLimits,
    @InjectPinoLogger(DetectionAiController.name) private readonly logger: PinoLogger,
  ) {}

  @Post('chat')
  async chat(@Body() body: unknown, @Req() req: Request, @Res() res: Response): Promise<void> {
    const credential = this.admit(req, res);
    const parsed = detectionAiChatRequestSchema.safeParse(body);
    if (!parsed.success) throw detectionAiError('invalid_request');
    const requestId = requestIdOf(req);
    await this.forward(() => this.gateway.chat(credential, parsed.data, requestId), res);
  }

  @Post('triage')
  async triage(@Body() body: unknown, @Req() req: Request, @Res() res: Response): Promise<void> {
    const credential = this.admit(req, res);
    const parsed = triageAiRequestSchema.safeParse(body);
    if (!parsed.success) throw detectionAiError('invalid_request');
    const requestId = requestIdOf(req);
    await this.forward(() => this.gateway.triage(credential, parsed.data, requestId), res);
  }

  /** O ritmo por IP, o JSON e o token no formato; devolve o token, já guardado como segredo vivo do log. */
  private admit(req: Request, res: Response): string {
    const decision = this.limits.chat.take(`ip:${rateLimitKey(req.ip)}`);
    if (!decision.allowed) {
      res.setHeader('Retry-After', String(decision.retryAfterSeconds));
      throw detectionAiError('rate_limited');
    }
    if (req.is('application/json') !== 'application/json') {
      throw new ApiError(HttpStatus.UNSUPPORTED_MEDIA_TYPE, 'Envie JSON', 'unsupported_media_type');
    }
    const credential = bearer(req.headers.authorization);
    if (credential === undefined) throw detectionAiError('unauthenticated');
    registerLiveSecret(credential);
    res.on('close', () => forgetLiveSecret(credential));
    return credential;
  }

  /** Abre o fluxo no cp-worker e o repassa; a recusa dele sai antes de qualquer byte. */
  private async forward(open: () => Promise<ReadableStream<Uint8Array>>, res: Response): Promise<void> {
    const stream = await this.open(open);
    res.status(200);
    for (const [name, value] of Object.entries(NDJSON_HEADERS)) res.setHeader(name, value);
    res.flushHeaders();
    await this.relay(stream, res);
  }

  private async open(open: () => Promise<ReadableStream<Uint8Array>>): Promise<ReadableStream<Uint8Array>> {
    try {
      return await open();
    } catch (error) {
      if (error instanceof DetectionAiGatewayError) throw detectionAiError(error.code);
      this.logger.error(
        { event: 'detection_ai_worker_failed', reason: error instanceof Error ? error.name : 'unknown' },
        'o cp-worker não respondeu à conversa com a IA',
      );
      throw detectionAiError('unavailable');
    }
  }

  /** Copia o fluxo até o fim, o teto de bytes ou o de tempo; quem pediu desistir só para a cópia. */
  private async relay(stream: ReadableStream<Uint8Array>, res: Response): Promise<void> {
    const reader = stream.getReader();
    const timer = setTimeout(() => void reader.cancel().catch(() => undefined), DETECTION_AI_RELAY_MS);
    let sent = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        sent += value.byteLength;
        if (sent > DETECTION_AI_MAX_RESPONSE_BYTES) {
          await reader.cancel();
          break;
        }
        if (!res.destroyed) res.write(value);
      }
    } catch {
      this.logger.warn({ event: 'detection_ai_relay_failed' }, 'a conversa com a IA terminou antes do fim');
    } finally {
      clearTimeout(timer);
      if (!res.writableEnded) res.end();
    }
  }
}
