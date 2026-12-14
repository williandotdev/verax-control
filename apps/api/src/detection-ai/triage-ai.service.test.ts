import type { Readable } from 'node:stream';
import { type TriageAiRequest, triageAiPanelEventSchema, triageAiRequestSchema } from '@verax/shared';
import type { PinoLogger } from 'nestjs-pino';
import { describe, expect, it } from 'vitest';
import { CASE_A, CASE_C, INCIDENT_A, incident, summary } from '../../test/support/triage-ai-fixtures.js';
import type { AuditContext } from '../common/audit/audit-context.service.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { DetectionAiSlots } from './relay.js';
import { TRIAGE_AI_ACTION, TriageAiService } from './triage-ai.service.js';
import { type TriageAiContextBuilder, triageContextOf } from './triage-context.js';

const TENANT = '0193c2a0-0000-7000-8000-00000000aaaa';
const ORIGIN = 'https://conta.exemplo.com.br';
const TOKEN = `vxai_01JF0000000000000000000001_${'A'.repeat(43)}`;
const SECRET = 'pergunta-que-nao-vai-para-o-log';
const NOW = new Date('2026-12-14T12:00:00.000Z');

const ndjson = (events: unknown[]): Response =>
  new Response(events.map((event) => `${JSON.stringify(event)}\n`).join(''), { status: 200 });

async function eventsOf(stream: Readable): Promise<unknown[]> {
  let data = '';
  for await (const chunk of stream) data += String(chunk);
  return data
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as unknown);
}

/** O serviço com tudo falso (nenhum teste chama a IA nem o banco): a sessão, o contexto e o plano de controle. */
function harness(options: {
  session?: Record<string, unknown> | null;
  reply?: () => Response;
  build?: TriageAiContextBuilder['build'];
}) {
  const calls: { url: string; authorization: string | null; body: TriageAiRequest; raw: string }[] = [];
  const described: unknown[] = [];
  const logs: string[] = [];
  const session =
    options.session === null
      ? null
      : {
          token: TOKEN,
          expiresAt: new Date(NOW.getTime() + 100 * 60_000).toISOString(),
          limitReached: false,
          tenantId: TENANT,
          origin: ORIGIN,
          ...options.session,
        };
  const prisma = {
    scopeTenantId: () => TENANT,
    db: () => ({ controlPlaneSync: { findUnique: () => Promise.resolve({ detectionAi: session }) } }),
  } as unknown as PrismaService;
  const audit = { describe: (details: unknown) => described.push(details) } as unknown as AuditContext;
  const contexts = {
    build:
      options.build ??
      (() =>
        Promise.resolve(triageContextOf([summary(CASE_A), summary(CASE_C)], 9, [incident(INCIDENT_A)], NOW))),
  } as unknown as TriageAiContextBuilder;
  const fetchImpl: typeof fetch = (input, init) => {
    const raw = init?.body as string;
    calls.push({
      url: input instanceof Request ? input.url : input instanceof URL ? input.href : input,
      authorization: new Headers(init?.headers).get('authorization'),
      body: triageAiRequestSchema.parse(JSON.parse(raw)),
      raw,
    });
    return Promise.resolve(
      (options.reply ?? (() => ndjson([{ type: 'done', stopReason: 'end_turn', limitReached: false }])))(),
    );
  };
  const logger = {
    info: (fields: unknown, message: string) => logs.push(JSON.stringify({ fields, message })),
    error: (fields: unknown, message: string) => logs.push(JSON.stringify({ fields, message })),
  } as unknown as PinoLogger;
  const service = new TriageAiService(
    prisma,
    audit,
    contexts,
    new DetectionAiSlots(),
    { CASES_MODE: 'on' },
    fetchImpl,
    logger,
  );
  const triage = () =>
    service.triage({ messages: [{ role: 'user', text: SECRET }] }, new AbortController().signal, NOW);
  return { service, triage, calls, described, logs };
}

describe('a triagem com IA no nó', () => {
  it('sem a sessão da IA, ou com o limite do mês, o erro vem no fluxo sem chamar o plano de controle', async () => {
    const off = harness({ session: null });
    expect(await eventsOf(await off.triage())).toEqual([{ type: 'error', code: 'ai_disabled' }]);
    expect(off.described).toEqual([
      { action: TRIAGE_AI_ACTION, resourceType: 'tenant', resourceId: TENANT, after: { messages: 1 } },
    ]);
    const limit = harness({ session: { limitReached: true } });
    expect(await eventsOf(await limit.triage())).toEqual([{ type: 'error', code: 'limit_reached' }]);
    const other = harness({ session: { tenantId: '0193c2a0-0000-7000-8000-00000000bbbb' } });
    expect(await eventsOf(await other.triage())).toEqual([{ type: 'error', code: 'ai_disabled' }]);
    const expiring = harness({ session: { expiresAt: new Date(NOW.getTime() + 5 * 60_000).toISOString() } });
    expect(await eventsOf(await expiring.triage())).toEqual([{ type: 'error', code: 'ai_disabled' }]);
    expect([...off.calls, ...limit.calls, ...other.calls, ...expiring.calls]).toHaveLength(0);
  });

  it('manda o contexto, devolve as referências, o texto e só as propostas que valem neste nó', async () => {
    const run = harness({
      reply: () =>
        ndjson([
          { type: 'text', text: 'Os dois casos são a mesma rede: [c0c0ffe] e [c00a1b2].' },
          {
            type: 'proposal',
            id: 'p0',
            proposal: {
              action: 'attach',
              caseRefs: ['c0c0ffe', 'c00a1b2'],
              closeReason: null,
              incidentRef: 'i0dead1',
              rationale: 'A mesma rede do incidente.',
            },
          },
          {
            type: 'proposal',
            id: 'p1',
            proposal: {
              action: 'resolved',
              caseRefs: ['cabcdef'],
              closeReason: 'contained',
              incidentRef: null,
              rationale: 'Um caso que não está no contexto.',
            },
          },
          { type: 'done', stopReason: 'end_turn', limitReached: false },
        ]),
    });
    const events = await eventsOf(await run.triage());
    for (const event of events) expect(triageAiPanelEventSchema.safeParse(event).success).toBe(true);
    expect(events.map((event) => (event as { type: string }).type)).toEqual([
      'refs',
      'text',
      'proposal',
      'proposal_rejected',
      'done',
    ]);
    expect(events[0]).toEqual({
      type: 'refs',
      cases: [
        { ref: 'c00a1b2', id: CASE_A, title: 'Ataque ao login da aplicação' },
        { ref: 'c0c0ffe', id: CASE_C, title: 'Ataque ao login da aplicação' },
      ],
      incidents: [{ ref: 'i0dead1', id: INCIDENT_A }],
    });
    expect(events[2]).toMatchObject({
      type: 'proposal',
      id: 'p0',
      proposal: { action: 'attach', incident: { id: INCIDENT_A, ref: 'i0dead1' } },
    });
    expect(
      (events[2] as { proposal: { cases: { id: string }[] } }).proposal.cases.map((item) => item.id),
    ).toEqual([CASE_C, CASE_A]);

    expect(run.calls).toHaveLength(1);
    const [call] = run.calls;
    expect(call?.url).toBe(`${ORIGIN}/v1/node-ai/triage`);
    expect(call?.authorization).toBe(`Bearer ${TOKEN}`);
    expect(call?.raw).not.toContain(TOKEN);
    // A IA não vê os ids dos casos: só as referências curtas.
    expect(call?.raw).not.toContain(CASE_A);
    expect(call?.raw).not.toContain(INCIDENT_A);
    expect(call?.body.context.activeCases).toBe(9);
    expect(call?.body.messages).toEqual([{ role: 'user', text: SECRET }]);
    // A trilha leva o tamanho do pedido; o log, só contagens.
    expect(run.described.at(-1)).toMatchObject({ after: { messages: 1, cases: 2, incidents: 1 } });
    expect(run.logs.join('\n')).not.toContain(SECRET);
    expect(run.logs.join('\n')).not.toContain(TOKEN);
    expect(run.logs.join('\n')).toContain('"proposals":1');
  });

  it('um contexto fora do contrato (defeito nosso) vira indisponível, sem chamar o plano de controle', async () => {
    const run = harness({
      build: () => {
        const built = triageContextOf([summary(CASE_A)], 1, [], NOW);
        const [first] = built.context.cases;
        if (first === undefined) throw new Error('sem caso');
        return Promise.resolve({ ...built, context: { ...built.context, cases: [first, first] } });
      },
    });
    expect(await eventsOf(await run.triage())).toEqual([{ type: 'error', code: 'unavailable' }]);
    expect(run.calls).toHaveLength(0);
    expect(run.logs.join('\n')).toContain('triage_ai_context_invalid');
  });

  it('o status diz se a barra aparece e se quem vê pode aplicar', async () => {
    const { service } = harness({});
    const admin = { role: 'admin_cliente' } as Parameters<TriageAiService['status']>[0];
    const reader = { role: 'leitura' } as Parameters<TriageAiService['status']>[0];
    expect(await service.status(admin, NOW)).toEqual({
      enabled: true,
      limitReached: false,
      canImplement: true,
    });
    expect(await service.status(reader, NOW)).toEqual({
      enabled: true,
      limitReached: false,
      canImplement: false,
    });
    expect(await harness({ session: null }).service.status(admin, NOW)).toMatchObject({ enabled: false });
  });
});
