import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  type DetectionAiChatRequest,
  type DetectionAiEvent,
  type NodeSyncRequest,
  nodeSyncResponseSchema,
  parseDetectionAiEvent,
  parseTriageAiEvent,
  type TriageAiEvent,
  type TriageAiRequest,
} from '@verax/shared';
import { sealAiKey } from '@verax/vault-envelope';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/audit.service.js';
import type {
  AiClientFactory,
  AiMessage,
  AiStreamEvent,
  AiStreamParams,
} from '../src/detection-ai/ai-client.js';
import { AI_KEY_VAULT_VERSION } from '../src/detection-ai/ai-key-vault.js';
import {
  AI_KEY_DOC,
  NODE_AI_SESSION_DOC,
  NODE_AI_SETTINGS_DOC,
  nodeAiUsageSchema,
  usageDocId,
  usageMonth,
} from '../src/detection-ai/detection-ai.schema.js';
import { enrollmentHash, newEnrollmentSecret } from '../src/enrollment/enrollment.js';
import { COLLECTIONS } from '../src/firestore/collections.js';
import { MemoryDocumentStore } from '../src/firestore/memory-document-store.js';
import { TenantStore } from '../src/tenants/tenant-store.js';
import type { TenantRecord } from '../src/tenants/tenant.schema.js';
import { TestGoogleIdentity } from './support/access-fakes.js';
import { createApp } from './support/create-app.js';
import { FakeClock, MINUTE_MS } from './support/fake-clock.js';
import { LogCapture } from './support/log-capture.js';
import { nodeSyncRequest } from './support/node-sync-fixtures.js';
import { demoTenant } from './support/tenant-store-contract.js';

const WORKER_URL = 'https://cp-worker-123456789012.southamerica-east1.run.app';
const INVOKER = 'cp-invoker@projeto-exemplo.iam.gserviceaccount.com';
const PUBLIC_SA = 'cp-public@projeto-exemplo.iam.gserviceaccount.com';
const OWNER = 'responsavel@exemplo.example';
const START = new Date(Date.now() - 24 * 60 * MINUTE_MS);

/** A chave da API do teste: gerada na hora, só no formato (nenhuma chave real). */
const API_KEY = `sk-ant-api99-${randomBytes(40).toString('base64url')}`;
const vault = generateKeyPairSync('rsa', { modulusLength: 3072 });
const PRIVATE_PEM = vault.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

/** O que a IA de mentira responde na próxima conversa: os eventos e a mensagem final. */
interface Script {
  text: string[];
  final: Record<string, unknown> & { content: unknown[] };
  fail?: Error;
}

const CONTEXT: DetectionAiChatRequest['context'] = {
  generatedAt: '2026-12-09T12:00:00.000Z',
  scenarios: [
    {
      id: 'SC-0002',
      title: 'Login: falhas seguidas de sucesso',
      summary: 'Tentativas de login com erro e depois acerto.',
      tunable: true,
      enabled: true,
      params: [
        {
          group: 'bruteForce',
          param: 'failures',
          label: 'Falhas na janela',
          value: 10,
          default: 10,
          min: 3,
          max: 100,
        },
      ],
    },
  ],
  rules: [],
  lists: [],
  activity: [
    {
      ruleId: '990401',
      title: 'Força bruta no login',
      days: [{ day: '2026-12-08', alerts: 40, falsePositives: 35, incidents: 0 }],
    },
  ],
  samples: [{ ruleId: '990401', evidence: '{"ip":"203.0.113.x","path":"/login"}' }],
};

function chatBody(text = 'Tem falso positivo demais no login. O que ajustar?'): DetectionAiChatRequest {
  return { messages: [{ role: 'user', text }], context: CONTEXT };
}

const TRIAGE_CONTEXT: TriageAiRequest['context'] = {
  generatedAt: '2026-12-14T12:00:00.000Z',
  activeCases: 2,
  cases: [
    {
      ref: 'c0c0ffe',
      queue: 'detection',
      family: 'alb-login',
      title: 'Ataque ao login da aplicação',
      keyParts: [{ name: 'network', value: '203.0.113.0/24' }],
      sources: ['alb'],
      severity: 'high',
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
      accounts: [],
      actors: ['ator-secreto-do-teste'],
      ips: ['203.0.113.7'],
      resources: [],
      mitreTactics: ['Credential Access'],
    },
    {
      ref: 'c00a1b2',
      queue: 'detection',
      family: 'alb-login',
      title: 'Ataque ao login da aplicação',
      keyParts: [{ name: 'network', value: '203.0.113.0/24' }],
      sources: ['alb'],
      severity: 'medium',
      protected: false,
      pending: { critical: 0, high: 0, medium: 4, low: 0 },
      investigating: 0,
      total: 4,
      inIncident: 0,
      recurrence: 0,
      recurrenceTreated: 0,
      firstSeenAt: '2026-12-14T10:00:00.000Z',
      lastSeenAt: '2026-12-14T11:00:00.000Z',
      sealed: false,
      accounts: [],
      actors: [],
      ips: ['203.0.113.8'],
      resources: [],
      mitreTactics: [],
    },
  ],
  incidents: [],
};

function triageBody(text = 'Analise os casos ativos.'): TriageAiRequest {
  return { messages: [{ role: 'user', text }], context: TRIAGE_CONTEXT };
}

/** A resposta da IA na triagem: uma proposta de encerrar e uma de anexar sem o incidente (descartada). */
function triageScript(): Script {
  return {
    text: ['Os dois casos são ', 'a mesma rede: [c0c0ffe] e [c00a1b2].'],
    final: {
      stop_reason: 'tool_use',
      content: [
        { type: 'text', text: 'Os dois casos são a mesma rede: [c0c0ffe] e [c00a1b2].' },
        {
          type: 'tool_use',
          id: 'toolu_1',
          name: 'propose_status',
          input: {
            caseRefs: ['c0c0ffe', '[c00a1b2]'],
            status: 'resolved',
            closeReason: 'contained',
            rationale: 'A mesma rede, e o WAF barrou todas as tentativas.',
          },
        },
        {
          type: 'tool_use',
          id: 'toolu_2',
          name: 'propose_attach',
          input: { caseRefs: ['c0c0ffe'], rationale: 'Sem o incidente.' },
        },
      ],
    },
  };
}

function usage(input: number, output: number, iterations: unknown = null) {
  return {
    input_tokens: input,
    output_tokens: output,
    cache_read_input_tokens: 2000,
    cache_creation_input_tokens: 3000,
    cache_creation: null,
    iterations,
  };
}

describe('cp-worker: conversa com a IA nos casos de uso', () => {
  const capture = new LogCapture();
  const clock = new FakeClock(START);
  const documents = new MemoryDocumentStore();
  const google = new TestGoogleIdentity();
  const audit = new AuditService(documents, clock);
  const tenants = new TenantStore(documents, clock, audit);
  const calls: { apiKey: string; params: AiStreamParams }[] = [];
  let script: Script;
  let app: NestExpressApplication;
  let slugs = 0;

  const fakeAi: AiClientFactory = (apiKey) => ({
    stream(params) {
      calls.push({ apiKey, params });
      const current = script;
      const final = {
        id: 'msg_teste',
        type: 'message',
        role: 'assistant',
        model: 'claude-opus-5-5',
        stop_reason: 'end_turn',
        stop_details: null,
        usage: usage(1000, 500),
        ...current.final,
      } as unknown as AiMessage;
      const events: AiStreamEvent[] = [
        { type: 'message_start', message: { ...final, content: [] } } as unknown as AiStreamEvent,
        ...current.text.map((text): AiStreamEvent => ({
          type: 'content_block_delta',
          index: 0,
          delta: { type: 'text_delta', text },
        })),
        { type: 'message_delta', delta: {}, usage: final.usage } as unknown as AiStreamEvent,
      ];
      return {
        async *[Symbol.asyncIterator]() {
          for (const event of events) yield await Promise.resolve(event);
          if (current.fail !== undefined) throw current.fail;
        },
        finalMessage: () =>
          current.fail === undefined ? Promise.resolve(final) : Promise.reject(current.fail),
      };
    },
  });

  beforeAll(async () => {
    app = await createApp({
      role: 'worker',
      clock,
      documentStore: documents,
      idTokenKeys: google,
      capture,
      aiClientFactory: fakeAi,
      env: {
        WORKER_URL,
        WORKER_SA_EMAIL: INVOKER,
        SCHEDULER_SA_EMAIL: INVOKER,
        OWNER_PRINCIPALS: OWNER,
        PUBLIC_SA_EMAIL: PUBLIC_SA,
        AI_KEY_VAULT_PRIVATE_KEY: PRIVATE_PEM,
      },
    });
    await app.listen(0, '127.0.0.1');
    await documents.runTransaction(async (tx) => {
      tx.set(COLLECTIONS.aiSettings, AI_KEY_DOC, {
        envelope: sealAiKey({ version: AI_KEY_VAULT_VERSION, key: vault.publicKey }, API_KEY),
        hint: API_KEY.slice(-4),
        updatedAt: clock.now(),
        updatedBy: `owner:${OWNER}`,
      });
      await Promise.resolve();
    });
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    clock.advance(MINUTE_MS);
    calls.length = 0;
    script = {
      text: ['Os números mostram ', 'muitos falsos positivos.'],
      final: {
        stop_reason: 'tool_use',
        content: [
          { type: 'text', text: 'Os números mostram muitos falsos positivos.' },
          {
            type: 'tool_use',
            id: 'toolu_1',
            name: 'propose_tuning',
            input: {
              scenarioId: 'SC-0002',
              changes: [{ group: 'bruteForce', param: 'failures', value: 20 }],
              enabled: null,
              rationale: '35 de 40 alertas foram descartados.',
            },
          },
          // Fora do formato (o valor não é inteiro): descartada.
          {
            type: 'tool_use',
            id: 'toolu_2',
            name: 'propose_tuning',
            input: { scenarioId: 'SC-0002', changes: [{ group: 'x', param: 'y', value: 'muito' }] },
          },
        ],
      },
    };
  });

  function bearer(): string {
    return `Bearer ${google.token({ email: PUBLIC_SA, aud: WORKER_URL })}`;
  }

  /** Um cliente com a VM registrada (a chave do nó), como na sincronização. */
  async function customer(): Promise<{ tenant: TenantRecord; nodeKey: string; sequence: number }> {
    slugs += 1;
    const seed = demoTenant(`ia-casos-${slugs}`);
    const created = await tenants.create(
      {
        ...seed,
        consent: undefined,
        stripe: undefined,
        billing: { mode: 'contract' },
        hosting: 'customer',
        configuration: { ...seed.configuration, mode: 'self_hosted' },
      },
      { reason: 'teste', audit: { actor: 'system' }, initialState: 'waiting_customer_install' },
    );
    const nodeKey = newEnrollmentSecret();
    const now = clock.now();
    const tenant = (
      await tenants.change(created.id, () => ({
        to: 'provisioning',
        reason: 'teste',
        audit: { actor: 'system' },
        mutate: (t) => ({
          ...t,
          enrollment: {
            codeHash: enrollmentHash(newEnrollmentSecret()),
            codeExpiresAt: new Date(now.getTime() + 60 * MINUTE_MS),
            codeCreatedAt: now,
            codeCreatedBy: `owner:${OWNER}`,
            claimedAt: now,
            nodeKeyHash: enrollmentHash(nodeKey),
          },
        }),
      }))
    ).tenant;
    return { tenant, nodeKey, sequence: 0 };
  }

  async function settings(tenant: TenantRecord, enabled: boolean, monthlyLimitUsd = 10): Promise<void> {
    await documents.runTransaction(async (tx) => {
      tx.set(COLLECTIONS.nodeAi(tenant.id), NODE_AI_SETTINGS_DOC, {
        enabled,
        monthlyLimitUsd,
        updatedAt: clock.now(),
        updatedBy: `owner:${OWNER}`,
      });
      await Promise.resolve();
    });
  }

  async function sync(
    node: { nodeKey: string; sequence: number },
    capabilities: NodeSyncRequest['capabilities'] = ['log_sources', 'users', 'detection_ai'],
  ) {
    clock.advance(MINUTE_MS);
    node.sequence += 1;
    const response = await request(app.getHttpServer())
      .post('/internal/node-sync/customer')
      .set('Authorization', bearer())
      .send({
        nodeKey: node.nodeKey,
        request: nodeSyncRequest({
          sequence: node.sequence,
          sentAt: clock.now(),
          platform: 'vm',
          serviceAccountId: null,
          capabilities,
        }),
      });
    expect(response.status).toBe(200);
    return nodeSyncResponseSchema.parse(response.body);
  }

  function chat(token: string, body: unknown = chatBody()): request.Test {
    return request(app.getHttpServer())
      .post('/internal/node-ai/chat')
      .set('Authorization', bearer())
      .send({ token, request: body });
  }

  function triage(token: string, body: unknown = triageBody()): request.Test {
    return request(app.getHttpServer())
      .post('/internal/node-ai/triage')
      .set('Authorization', bearer())
      .send({ token, request: body });
  }

  function triageEvents(text: string): TriageAiEvent[] {
    return text
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => {
        const event = parseTriageAiEvent(line);
        expect(event).not.toBeNull();
        return event as TriageAiEvent;
      });
  }

  function events(text: string): DetectionAiEvent[] {
    return text
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => {
        const event = parseDetectionAiEvent(line);
        expect(event).not.toBeNull();
        return event as DetectionAiEvent;
      });
  }

  it('a sincronização só entrega o token com a IA ligada e a chave cadastrada; sem a capacidade, nem a seção', async () => {
    const node = await customer();
    expect((await sync(node, ['log_sources', 'users'])).detectionAi).toBeUndefined();
    expect((await sync(node)).detectionAi).toBeNull();
    await settings(node.tenant, true);
    const on = (await sync(node)).detectionAi;
    expect(on).toMatchObject({ limitReached: false });
    expect(on?.token.startsWith(`vxai_${node.tenant.id}_`)).toBe(true);
    // Só o hash fica guardado.
    const session = await documents.get(COLLECTIONS.nodeAi(node.tenant.id), NODE_AI_SESSION_DOC);
    expect(JSON.stringify(session)).not.toContain(on?.token.slice(32) ?? 'x');
    // Desligada de novo: null, e os tokens antigos deixam de valer.
    await settings(node.tenant, false);
    expect((await sync(node)).detectionAi).toBeNull();
    expect((await chat(on?.token ?? '')).status).toBe(401);
  });

  it('conversa: o texto em streaming, a proposta conferida, a inválida descartada e o custo somado ao mês', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    const response = await chat(token);
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    const received = events(response.text);
    expect(received.filter((event) => event.type === 'text').map((event) => event.text)).toEqual([
      'Os números mostram ',
      'muitos falsos positivos.',
    ]);
    expect(received).toContainEqual({
      type: 'proposal',
      id: 'p0',
      proposal: {
        kind: 'tuning',
        scenarioId: 'SC-0002',
        changes: [{ group: 'bruteForce', param: 'failures', value: 20 }],
        enabled: null,
        rationale: '35 de 40 alertas foram descartados.',
      },
    });
    expect(received.filter((event) => event.type === 'proposal_rejected')).toHaveLength(1);
    expect(received.at(-1)).toEqual({ type: 'done', stopReason: 'end_turn', limitReached: false });
    // A chamada à IA: o modelo, o esforço, o fallback do servidor, as ferramentas estritas e o cache.
    const [call] = calls;
    expect(call?.apiKey).toBe(API_KEY);
    expect(call?.params).toMatchObject({
      model: 'claude-opus-5-5',
      max_tokens: 16_000,
      fallbacks: 'default',
      betas: ['server-side-fallback-2026-07-01'],
      output_config: { effort: 'medium' },
      tool_choice: { type: 'auto' },
    });
    expect(call?.params.thinking).toEqual({ type: 'adaptive' });
    const tools = (call?.params.tools ?? []) as { strict?: boolean; eager_input_streaming?: boolean }[];
    expect(tools.length).toBe(4);
    expect(tools.every((tool) => tool.strict === true && tool.eager_input_streaming === true)).toBe(true);
    const system = call?.params.system as { cache_control?: unknown }[];
    expect(system.every((block) => block.cache_control !== undefined)).toBe(true);
    // 1000 de entrada × 4 + 500 de saída × 20 + 2000 lidos do cache × 0,20 + 3000 escritos × 5 (US$ por milhão).
    const spent = nodeAiUsageSchema.parse(
      await documents.get(COLLECTIONS.nodeAi(node.tenant.id), usageDocId(usageMonth(clock.now()))),
    );
    expect(spent).toMatchObject({
      costNanoUsd: 29_400_000,
      inputTokens: 1000,
      outputTokens: 500,
      responses: 1,
    });
  });

  it('com o fallback, cada tentativa é cobrada pelo modelo dela', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    script = {
      text: ['Resposta.'],
      final: {
        model: 'claude-opus-5',
        content: [{ type: 'text', text: 'Resposta.' }],
        usage: usage(100, 50, [
          {
            type: 'message',
            model: 'claude-opus-5-5',
            input_tokens: 100,
            output_tokens: 10,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_creation: null,
          },
          {
            type: 'fallback_message',
            model: 'claude-opus-5',
            input_tokens: 100,
            output_tokens: 50,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_creation: null,
          },
        ]),
      },
    };
    expect((await chat(token)).status).toBe(200);
    const spent = nodeAiUsageSchema.parse(
      await documents.get(COLLECTIONS.nodeAi(node.tenant.id), usageDocId(usageMonth(clock.now()))),
    );
    // Opus 5.5: 100 × 4 + 10 × 20; Opus 5: 100 × 5 + 50 × 25 (em microdólares × 1000).
    expect(spent.costNanoUsd).toBe((400 + 200 + 500 + 1250) * 1000);
  });

  it('a recusa da IA fecha sem propostas, e um erro da API vira um código genérico, cobrando o que já veio', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    script.final = {
      ...script.final,
      stop_reason: 'refusal',
      stop_details: { type: 'refusal', category: 'cyber', explanation: null },
    };
    const refused = events((await chat(token)).text);
    expect(refused.some((event) => event.type === 'proposal')).toBe(false);
    expect(refused.at(-1)).toEqual({ type: 'done', stopReason: 'refusal', limitReached: false });
    script = { text: ['Começo'], final: { content: [] }, fail: new Error('falha qualquer com sk-ant-nada') };
    const failed = events((await chat(token)).text);
    expect(failed.at(-1)).toEqual({ type: 'error', code: 'unavailable' });
    expect(capture.text).not.toContain('falha qualquer');
  });

  it('o limite do mês: a próxima conversa é recusada e a sincronização avisa', async () => {
    const node = await customer();
    await settings(node.tenant, true, 1);
    const token = (await sync(node)).detectionAi?.token ?? '';
    await documents.runTransaction(async (tx) => {
      tx.set(COLLECTIONS.nodeAi(node.tenant.id), usageDocId(usageMonth(clock.now())), {
        month: usageMonth(clock.now()),
        costNanoUsd: 1_000_000_000,
        inputTokens: 1,
        outputTokens: 1,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        responses: 1,
        updatedAt: clock.now(),
      });
      await Promise.resolve();
    });
    const refused = await chat(token);
    expect(refused.status).toBe(403);
    expect(refused.body).toMatchObject({ code: 'limit_reached' });
    expect(calls).toHaveLength(0);
    expect((await sync(node)).detectionAi?.limitReached).toBe(true);
  });

  it('IA desligada, token de outro cliente ou inventado: recusado sem chamar a IA', async () => {
    const a = await customer();
    const b = await customer();
    await settings(a.tenant, true);
    await settings(b.tenant, true);
    const tokenA = (await sync(a)).detectionAi?.token ?? '';
    // O segredo do cliente A com o id do cliente B: o hash não está sob B.
    const swapped = `vxai_${b.tenant.id}_${tokenA.slice(32)}`;
    expect((await chat(swapped)).status).toBe(401);
    expect((await chat(`vxai_${a.tenant.id}_${randomBytes(32).toString('base64url')}`)).status).toBe(401);
    await settings(a.tenant, false);
    const disabled = await chat(tokenA);
    expect(disabled.status).toBe(403);
    expect(disabled.body).toMatchObject({ code: 'ai_disabled' });
    expect((await chat(tokenA, { messages: [], context: CONTEXT })).status).toBe(400);
    expect(calls).toHaveLength(0);
  });

  it('nunca registra em log a chave, o token, o prompt, a resposta nem as amostras', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    const response = await chat(token, chatBody('pergunta-secreta-do-teste'));
    expect(response.status).toBe(200);
    expect(response.text).not.toContain(API_KEY);
    for (const secret of [
      API_KEY,
      token,
      'pergunta-secreta-do-teste',
      'muitos falsos positivos',
      '203.0.113.x',
    ]) {
      expect(capture.text).not.toContain(secret);
    }
    expect(capture.text).toContain('detection_ai_response');
  });

  it('triagem: o texto, a proposta conferida, a descartada; o esforço alto e o prompt dela; o gasto no mesmo mês da conversa', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    expect((await chat(token)).status).toBe(200);
    script = triageScript();
    calls.length = 0;
    const response = await triage(token);
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/x-ndjson');
    const received = triageEvents(response.text);
    expect(received.filter((event) => event.type === 'text').map((event) => event.text)).toEqual([
      'Os dois casos são ',
      'a mesma rede: [c0c0ffe] e [c00a1b2].',
    ]);
    expect(received).toContainEqual({
      type: 'proposal',
      id: 'p0',
      proposal: {
        action: 'resolved',
        caseRefs: ['c0c0ffe', 'c00a1b2'],
        closeReason: 'contained',
        incidentRef: null,
        rationale: 'A mesma rede, e o WAF barrou todas as tentativas.',
      },
    });
    expect(received.filter((event) => event.type === 'proposal_rejected')).toHaveLength(1);
    expect(received.at(-1)).toEqual({ type: 'done', stopReason: 'end_turn', limitReached: false });
    const [call] = calls;
    expect(call?.apiKey).toBe(API_KEY);
    expect(call?.params).toMatchObject({
      model: 'claude-opus-5-5',
      max_tokens: 16_000,
      fallbacks: 'default',
      betas: ['server-side-fallback-2026-07-01'],
      output_config: { effort: 'high' },
      tool_choice: { type: 'auto' },
    });
    expect(call?.params.thinking).toEqual({ type: 'adaptive' });
    const tools = (call?.params.tools ?? []) as { name: string; strict?: boolean }[];
    expect(tools.map((tool) => tool.name)).toEqual(['propose_status', 'propose_incident', 'propose_attach']);
    expect(tools.every((tool) => tool.strict === true)).toBe(true);
    const system = call?.params.system as { text: string; cache_control?: unknown }[];
    expect(system).toHaveLength(3);
    expect(system[1]?.text).toContain('[c0c0ffe] detection | alb-login');
    expect(system[1]?.cache_control).toEqual({ type: 'ephemeral' });
    // A conversa e a triagem somam no mesmo gasto do mês (29,4 mil microdólares cada, com o uso do dublê).
    const spent = nodeAiUsageSchema.parse(
      await documents.get(COLLECTIONS.nodeAi(node.tenant.id), usageDocId(usageMonth(clock.now()))),
    );
    expect(spent).toMatchObject({ costNanoUsd: 2 * 29_400_000, responses: 2, inputTokens: 2000 });
  });

  it('triagem: cortada pelo teto de saída, a última chamada é descartada mesmo parecendo válida', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    const cut = triageScript();
    script = {
      ...cut,
      final: { ...cut.final, stop_reason: 'max_tokens', content: cut.final.content.slice(0, 2) },
    };
    const received = triageEvents((await triage(token)).text);
    expect(received.some((event) => event.type === 'proposal')).toBe(false);
    expect(received.filter((event) => event.type === 'proposal_rejected')).toHaveLength(1);
    expect(received.at(-1)).toEqual({ type: 'done', stopReason: 'max_tokens', limitReached: false });
  });

  it('triagem: as recusas da conversa valem igual, sem chamar a IA', async () => {
    const node = await customer();
    await settings(node.tenant, true, 1);
    const token = (await sync(node)).detectionAi?.token ?? '';
    expect((await triage(`vxai_${node.tenant.id}_${randomBytes(32).toString('base64url')}`)).status).toBe(
      401,
    );
    // O pedido da conversa não é o da triagem.
    expect((await triage(token, chatBody())).status).toBe(400);
    await documents.runTransaction(async (tx) => {
      tx.set(COLLECTIONS.nodeAi(node.tenant.id), usageDocId(usageMonth(clock.now())), {
        month: usageMonth(clock.now()),
        costNanoUsd: 1_000_000_000,
        inputTokens: 1,
        outputTokens: 1,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        responses: 1,
        updatedAt: clock.now(),
      });
      await Promise.resolve();
    });
    const limited = await triage(token);
    expect(limited.status).toBe(403);
    expect(limited.body).toMatchObject({ code: 'limit_reached' });
    await settings(node.tenant, false);
    const disabled = await triage(token);
    expect(disabled.status).toBe(403);
    expect(disabled.body).toMatchObject({ code: 'ai_disabled' });
    expect(calls).toHaveLength(0);
  });

  it('triagem: nunca registra em log o token, o pedido, a resposta nem os valores dos casos', async () => {
    const node = await customer();
    await settings(node.tenant, true);
    const token = (await sync(node)).detectionAi?.token ?? '';
    script = triageScript();
    expect((await triage(token, triageBody('pergunta-da-triagem-do-teste'))).status).toBe(200);
    for (const secret of [
      API_KEY,
      token,
      'pergunta-da-triagem-do-teste',
      'ator-secreto-do-teste',
      'o WAF barrou',
      '203.0.113.7',
    ]) {
      expect(capture.text).not.toContain(secret);
    }
    expect(capture.text).toContain('triage_ai_response');
  });
});
