import { parseDetectionAiEvent } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { DetectionAiSlots, errorLine, jsonLine, relayFromControlPlane } from './relay.js';

const TOKEN = `vxai_01JF0000000000000000000001_${'A'.repeat(43)}`;
const ndjson = (events: unknown[]): Response =>
  new Response(events.map((event) => `${JSON.stringify(event)}\n`).join(''), { status: 200 });

async function collect(source: AsyncIterable<string>): Promise<unknown[]> {
  const lines: string[] = [];
  for await (const line of source) lines.push(line);
  return lines
    .join('')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as unknown);
}

function relay(fetchImpl: typeof fetch, outcomes: string[] = []) {
  return relayFromControlPlane({
    fetchImpl,
    url: 'https://conta.exemplo.com.br/v1/node-ai/triage',
    token: TOKEN,
    body: '{}',
    signal: new AbortController().signal,
    parse: parseDetectionAiEvent,
    handle: (event) => {
      const lines = [jsonLine(event)];
      if (event.type === 'done') return { lines, end: event.stopReason };
      if (event.type === 'error') return { lines, end: event.code };
      return { lines };
    },
    finish: (outcome) => outcomes.push(outcome),
  });
}

describe('a resposta do plano de controle', () => {
  it('passa os eventos até o fim, com o token só no cabeçalho e sem seguir redirecionamento', async () => {
    const seen: RequestInit[] = [];
    const outcomes: string[] = [];
    const events = await collect(
      relay((_url, init) => {
        seen.push(init ?? {});
        return Promise.resolve(
          ndjson([
            { type: 'text', text: 'Oi' },
            { type: 'done', stopReason: 'end_turn', limitReached: false },
            { type: 'text', text: 'depois do fim' },
          ]),
        );
      }, outcomes),
    );
    expect(events).toEqual([
      { type: 'text', text: 'Oi' },
      { type: 'done', stopReason: 'end_turn', limitReached: false },
    ]);
    expect(outcomes).toEqual(['end_turn']);
    expect(new Headers(seen[0]?.headers).get('authorization')).toBe(`Bearer ${TOKEN}`);
    expect(seen[0]?.redirect).toBe('error');
    expect(seen[0]?.body).not.toContain(TOKEN);
  });

  it('a recusa antes do fluxo vira o erro com o código dela', async () => {
    const outcomes: string[] = [];
    const events = await collect(
      relay(() => Promise.resolve(Response.json({ code: 'limit_reached' }, { status: 403 })), outcomes),
    );
    expect(events).toEqual([{ type: 'error', code: 'limit_reached' }]);
    expect(outcomes).toEqual(['limit_reached']);
  });

  it('a rede fora, a linha fora do protocolo e o fluxo sem fim viram indisponível', async () => {
    expect(await collect(relay(() => Promise.reject(new Error('rede'))))).toEqual([
      { type: 'error', code: 'unavailable' },
    ]);
    expect(
      await collect(relay(() => Promise.resolve(ndjson([{ type: 'text', text: 'a' }, { type: 'outro' }])))),
    ).toEqual([
      { type: 'text', text: 'a' },
      { type: 'error', code: 'unavailable' },
    ]);
    const outcomes: string[] = [];
    expect(
      await collect(relay(() => Promise.resolve(ndjson([{ type: 'text', text: 'b' }])), outcomes)),
    ).toEqual([
      { type: 'text', text: 'b' },
      { type: 'error', code: 'unavailable' },
    ]);
    expect(outcomes).toEqual(['unavailable']);
  });
});

describe('as vagas por cliente', () => {
  it('a terceira resposta ao mesmo tempo recebe "ocupado" e a vaga volta no fim', async () => {
    const slots = new DetectionAiSlots();
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    async function* slow() {
      yield 'a\n';
      await held;
    }
    const first = slots.run('cliente', slow());
    const second = slots.run('cliente', slow());
    await first.next();
    await second.next();
    expect(slots.running('cliente')).toBe(2);
    expect(await collect(slots.run('cliente', slow()))).toEqual([{ type: 'error', code: 'rate_limited' }]);
    // Outro cliente não divide as vagas.
    expect(
      await collect(
        slots.run(
          'outro',
          (async function* () {
            yield await Promise.resolve(errorLine('refused'));
          })(),
        ),
      ),
    ).toEqual([{ type: 'error', code: 'refused' }]);
    release();
    await first.next();
    await second.next();
    expect(slots.running('cliente')).toBe(0);
  });
});
