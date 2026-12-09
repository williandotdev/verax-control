import {
  DETECTION_AI_MAX_REQUEST_BYTES,
  type DetectionAiChatRequest,
  detectionAiChatRequestSchema,
} from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { errorCodeOf, fitChatRequest, NdjsonLimitError, ndjsonLines } from './ndjson.js';

const streamOf = (chunks: string[]): ReadableStream<Uint8Array> => {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
};

const collect = async (body: ReadableStream<Uint8Array>, limits = {}) => {
  const lines: string[] = [];
  for await (const line of ndjsonLines(body, limits)) lines.push(line);
  return lines;
};

describe('linhas NDJSON da resposta do plano de controle', () => {
  it('junta os pedaços, separa as linhas e pula as vazias', async () => {
    expect(await collect(streamOf(['{"a":', '1}\n\n{"b":2}\r\n{"c"', ':3}']))).toEqual([
      '{"a":1}',
      '{"b":2}',
      '{"c":3}',
    ]);
  });

  it('para na linha grande demais e no total acima do teto', async () => {
    await expect(collect(streamOf(['x'.repeat(20), '\n']), { maxLine: 10 })).rejects.toBeInstanceOf(
      NdjsonLimitError,
    );
    await expect(collect(streamOf(['a\n', 'b\n', 'c\n']), { maxTotal: 4 })).rejects.toBeInstanceOf(
      NdjsonLimitError,
    );
  });

  it('o código da recusa vem do corpo, se for do protocolo; senão, do status', () => {
    expect(errorCodeOf(403, { code: 'limit_reached' })).toBe('limit_reached');
    expect(errorCodeOf(403, { code: 'outro' })).toBe('ai_disabled');
    expect(errorCodeOf(401, null)).toBe('unauthenticated');
    expect(errorCodeOf(429, null)).toBe('rate_limited');
    expect(errorCodeOf(502, 'html')).toBe('unavailable');
  });
});

describe('o pedido ao plano de controle dentro do limite', () => {
  const request = (samples: number, pairs: number): DetectionAiChatRequest =>
    detectionAiChatRequestSchema.parse({
      messages: [
        ...Array.from({ length: pairs }, (_, index) => [
          { role: 'user', text: `pergunta ${index} ${'ç'.repeat(3900)}` },
          { role: 'assistant', text: `resposta ${index} ${'ã'.repeat(3900)}` },
        ]).flat(),
        { role: 'user', text: 'a última pergunta' },
      ],
      context: {
        generatedAt: '2026-12-09T12:00:00.000Z',
        scenarios: [],
        rules: [],
        lists: [],
        activity: [],
        samples: Array.from({ length: samples }, () => ({ ruleId: '990405', evidence: 'e'.repeat(1200) })),
      },
    });

  it('o pedido pequeno passa igual', () => {
    const small = request(2, 1);
    expect(fitChatRequest(small)).toEqual(small);
  });

  it('tira as amostras e as trocas mais antigas; a última pergunta fica', () => {
    const big = request(12, 9);
    expect(Buffer.byteLength(JSON.stringify(big))).toBeGreaterThan(DETECTION_AI_MAX_REQUEST_BYTES);
    const fitted = fitChatRequest(big);
    expect(fitted).not.toBeNull();
    expect(Buffer.byteLength(JSON.stringify(fitted))).toBeLessThanOrEqual(DETECTION_AI_MAX_REQUEST_BYTES);
    expect(fitted?.context.samples).toEqual([]);
    expect(fitted?.messages.at(-1)?.text).toBe('a última pergunta');
    expect(fitted?.messages[0]?.role).toBe('user');
    expect(detectionAiChatRequestSchema.safeParse(fitted).success).toBe(true);
  });
});
