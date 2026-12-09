import { randomBytes } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { DetectionAiChatRequest } from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  type DetectionAiGateway,
  DetectionAiGatewayError,
} from '../src/detection-ai/detection-ai-gateway.js';
import { createApp } from './support/create-app.js';
import { LogCapture } from './support/log-capture.js';

const TENANT = '01ARZ3NDEKTSV4RRFFQ69G5FAV';
const token = (): string => `vxai_${TENANT}_${randomBytes(32).toString('base64url')}`;

const BODY: DetectionAiChatRequest = {
  messages: [{ role: 'user', text: 'Oi' }],
  context: {
    generatedAt: '2026-12-09T12:00:00.000Z',
    scenarios: [],
    rules: [],
    lists: [],
    activity: [],
    samples: [],
  },
};

/** O cp-public só repassa: o dublê do caminho até o cp-worker grava o que recebeu e devolve um fluxo fixo. */
describe('cp-public: POST /v1/node-ai/chat', () => {
  const capture = new LogCapture();
  const received: { token: string; request: DetectionAiChatRequest }[] = [];
  let refuse: DetectionAiGatewayError | undefined;
  let app: NestExpressApplication;

  const gateway: DetectionAiGateway = {
    chat(tokenValue, body) {
      received.push({ token: tokenValue, request: body });
      if (refuse !== undefined) return Promise.reject(refuse);
      const lines = [
        '{"type":"text","text":"Olá"}\n',
        '{"type":"done","stopReason":"end_turn","limitReached":false}\n',
      ];
      return Promise.resolve(
        new ReadableStream<Uint8Array>({
          start(controller) {
            for (const line of lines) controller.enqueue(new TextEncoder().encode(line));
            controller.close();
          },
        }),
      );
    },
  };

  beforeAll(async () => {
    app = await createApp({ role: 'public', capture, detectionAiGateway: gateway });
    await app.listen(0, '127.0.0.1');
  });

  afterAll(async () => {
    await app.close();
  });

  function post(body: unknown, authorization?: string): request.Test {
    const call = request(app.getHttpServer())
      .post('/v1/node-ai/chat')
      .set('Content-Type', 'application/json');
    return (authorization === undefined ? call : call.set('Authorization', authorization)).send(
      JSON.stringify(body),
    );
  }

  it('repassa o fluxo NDJSON do cp-worker sem ler', async () => {
    refuse = undefined;
    const value = token();
    const response = await post(BODY, `Bearer ${value}`);
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    expect(response.text.split('\n').filter(Boolean)).toHaveLength(2);
    expect(received.at(-1)?.token).toBe(value);
    expect(capture.text).not.toContain(value);
  });

  it('sem token no formato, com corpo fora do protocolo ou recusado pelo cp-worker: o código genérico', async () => {
    refuse = undefined;
    const before = received.length;
    expect((await post(BODY)).status).toBe(401);
    expect((await post(BODY, 'Bearer vxai_curto')).status).toBe(401);
    expect((await post({ ...BODY, extra: true }, `Bearer ${token()}`)).status).toBe(400);
    expect(received.length).toBe(before);
    refuse = new DetectionAiGatewayError('limit_reached');
    const limited = await post(BODY, `Bearer ${token()}`);
    expect(limited.status).toBe(403);
    expect(limited.body).toMatchObject({ code: 'limit_reached' });
    refuse = new DetectionAiGatewayError('ai_disabled');
    expect((await post(BODY, `Bearer ${token()}`)).body).toMatchObject({ code: 'ai_disabled' });
  });
});
