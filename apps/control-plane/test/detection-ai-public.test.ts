import { randomBytes } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  DETECTION_AI_MAX_REQUEST_BYTES,
  type DetectionAiChatRequest,
  TRIAGE_AI_MAX_REQUEST_BYTES,
  type TriageAiRequest,
} from '@verax/shared';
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

const TRIAGE: TriageAiRequest = {
  messages: [{ role: 'user', text: 'Analise os casos ativos.' }],
  context: {
    generatedAt: '2026-12-14T12:00:00.000Z',
    activeCases: 0,
    cases: [],
    incidents: [],
  },
};

/** O fluxo fixo que o dublê do cp-worker devolve. */
function fixedStream(): ReadableStream<Uint8Array> {
  const lines = [
    '{"type":"text","text":"Olá"}\n',
    '{"type":"done","stopReason":"end_turn","limitReached":false}\n',
  ];
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const line of lines) controller.enqueue(new TextEncoder().encode(line));
      controller.close();
    },
  });
}

/** O cp-public só repassa: o dublê do caminho até o cp-worker grava o que recebeu e devolve um fluxo fixo. */
describe('cp-public: POST /v1/node-ai/chat e /v1/node-ai/triage', () => {
  const capture = new LogCapture();
  const received: { token: string; request: DetectionAiChatRequest }[] = [];
  const triaged: { token: string; request: TriageAiRequest }[] = [];
  let refuse: DetectionAiGatewayError | undefined;
  let app: NestExpressApplication;

  const gateway: DetectionAiGateway = {
    chat(tokenValue, body) {
      received.push({ token: tokenValue, request: body });
      if (refuse !== undefined) return Promise.reject(refuse);
      return Promise.resolve(fixedStream());
    },
    triage(tokenValue, body) {
      triaged.push({ token: tokenValue, request: body });
      if (refuse !== undefined) return Promise.reject(refuse);
      return Promise.resolve(fixedStream());
    },
  };

  beforeAll(async () => {
    app = await createApp({ role: 'public', capture, detectionAiGateway: gateway });
    await app.listen(0, '127.0.0.1');
  });

  afterAll(async () => {
    await app.close();
  });

  function post(body: unknown, authorization?: string, path = '/v1/node-ai/chat'): request.Test {
    const call = request(app.getHttpServer()).post(path).set('Content-Type', 'application/json');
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

  it('triagem: o teto do corpo é o dela, maior que o da conversa (150 casos cabem)', async () => {
    refuse = undefined;
    const cases = Array.from({ length: 150 }, (_, index) => ({
      ref: `c${index.toString(16).padStart(6, '0')}`,
      queue: 'detection' as const,
      family: 'alb-login',
      title: 'Ataque ao login da aplicação',
      keyParts: [{ name: 'network', value: `203.0.113.0/24 ${'x'.repeat(100)}` }],
      sources: ['alb' as const],
      severity: 'high' as const,
      protected: false,
      pending: { critical: 0, high: 12, medium: 0, low: 0 },
      investigating: 0,
      total: 12,
      inIncident: 0,
      recurrence: 0,
      recurrenceTreated: 0,
      firstSeenAt: '2026-12-13T10:00:00.000Z',
      lastSeenAt: '2026-12-14T09:00:00.000Z',
      sealed: false,
      accounts: ['123456789012'],
      actors: ['usuario@exemplo.example'],
      ips: ['203.0.113.7', '203.0.113.8', '203.0.113.9'],
      resources: ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/exemplo/0'],
      mitreTactics: ['Credential Access'],
    }));
    const big: TriageAiRequest = { ...TRIAGE, context: { ...TRIAGE.context, activeCases: 150, cases } };
    const bytes = Buffer.byteLength(JSON.stringify(big));
    expect(bytes).toBeGreaterThan(DETECTION_AI_MAX_REQUEST_BYTES);
    expect(bytes).toBeLessThan(TRIAGE_AI_MAX_REQUEST_BYTES);
    const response = await post(big, `Bearer ${token()}`, '/v1/node-ai/triage');
    expect(response.status).toBe(200);
    expect(triaged.at(-1)?.request.context.cases).toHaveLength(150);
  });

  it('triagem: repassa o fluxo do cp-worker pelo mesmo caminho, sem ler', async () => {
    refuse = undefined;
    const value = token();
    const response = await post(TRIAGE, `Bearer ${value}`, '/v1/node-ai/triage');
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    expect(response.text.split('\n').filter(Boolean)).toHaveLength(2);
    expect(triaged.at(-1)).toEqual({ token: value, request: TRIAGE });
    expect(capture.text).not.toContain(value);
  });

  it('triagem: token fora do formato, pedido fora do protocolo, corpo acima do teto ou recusa do cp-worker', async () => {
    refuse = undefined;
    const before = triaged.length;
    expect((await post(TRIAGE, undefined, '/v1/node-ai/triage')).status).toBe(401);
    expect((await post(TRIAGE, 'Bearer vxai_curto', '/v1/node-ai/triage')).status).toBe(401);
    // O pedido da conversa não é o da triagem.
    expect((await post(BODY, `Bearer ${token()}`, '/v1/node-ai/triage')).status).toBe(400);
    // Acima do teto do corpo da triagem: o leitor recusa antes do controlador.
    const huge = { ...TRIAGE, messages: [{ role: 'user', text: 'x'.repeat(TRIAGE_AI_MAX_REQUEST_BYTES) }] };
    expect((await post(huge, `Bearer ${token()}`, '/v1/node-ai/triage')).status).toBe(413);
    expect(triaged.length).toBe(before);
    refuse = new DetectionAiGatewayError('limit_reached');
    const limited = await post(TRIAGE, `Bearer ${token()}`, '/v1/node-ai/triage');
    expect(limited.status).toBe(403);
    expect(limited.body).toMatchObject({ code: 'limit_reached' });
  });
});
