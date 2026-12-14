import { Inject, Injectable } from '@nestjs/common';
import type {
  DetectionAiChatRequest,
  DetectionAiErrorCode,
  DetectionAiEvent,
  DetectionAiProposal,
  TriageAiProposal,
  TriageAiRequest,
} from '@verax/shared';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { type RateLimitRule, TokenBucketLimiter } from '../common/http/rate-limiter.js';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { COLLECTIONS } from '../firestore/collections.js';
import { DOCUMENT_STORE, type DocumentStore, parseDocument } from '../firestore/document-store.js';
import { NODE_SYNC_ACTIVE_STATES } from '../node-sync/node-sync-states.js';
import { TenantStore } from '../tenants/tenant-store.js';
import {
  AI_CLIENT_FACTORY,
  type AiClientFactory,
  type AiMessage,
  type AiStreamEvent,
  type AiStreamParams,
  Anthropic,
} from './ai-client.js';
import { aiVaultKeys, openAiKey } from './ai-key-vault.js';
import { AI_MODEL, type AttemptUsage, costOf, type UsageTotals } from './ai-pricing.js';
import { messageParams, systemBlocks } from './ai-prompt.js';
import { readNodeAiSettings, readNodeAiUsage, sessionValid, tenantOfToken } from './ai-session.js';
import { AI_TOOLS, proposalFromTool } from './ai-tools.js';
import {
  AI_KEY_DOC,
  aiKeyDocSchema,
  limitReached,
  type NodeAiSettings,
  type NodeAiUsage,
  nodeAiUsageSchema,
  usageDocId,
  usageMonth,
} from './detection-ai.schema.js';
import { triageSystemBlocks } from './triage-prompt.js';
import { TRIAGE_TOOLS, triageProposalFromTool } from './triage-tools.js';

/**
 * A IA no cp-worker (o único papel que decifra a chave e chama a IA), nas duas telas do painel: a conversa nos casos de
 * uso (`start`, eventos de `detectionAiEventSchema`) e a triagem dos casos (`startTriage`, eventos de
 * `triageAiEventSchema`). As duas passam pelas mesmas conferências (o token da sessão, o cliente, a ligação, o limite do
 * mês, a chave), pelo mesmo ritmo e o mesmo teto de respostas ao mesmo tempo por cliente, e somam o custo no mesmo gasto
 * do mês; o que muda é o prompt, as ferramentas, o esforço e a conferência das propostas (`AiTask`).
 *
 * Nunca guarda nem registra em log o prompt, a resposta, o contexto ou a chave: o log leva só o cliente, os tokens, o
 * custo, o motivo da parada e, numa falha, a classe do erro.
 */

/** O teto de saída de uma resposta (o que limita o custo de cada uma: no máximo ~US$ 0,32 de saída no Opus 5.5). */
export const AI_MAX_TOKENS = 16_000;
export const AI_EFFORT = 'medium' as const;
/** A triagem liga casos entre si e pesa o que encerrar: trabalho que pede mais raciocínio que a conversa. */
export const TRIAGE_AI_EFFORT = 'high' as const;
export const AI_FALLBACK_BETA = 'server-side-fallback-2026-07-01';
/** Respostas por cliente por hora e conversas ao mesmo tempo por cliente (o gasto além do limite fica pequeno). */
export const AI_PER_TENANT: RateLimitRule = { capacity: 40, windowMs: 60 * 60_000 };
export const AI_CONCURRENT_PER_TENANT = 2;
const TEXT_CHUNK = 4000;

export type ChatRefusal = Exclude<DetectionAiErrorCode, 'refused' | 'invalid_request'>;

/** Um evento do protocolo da IA com a proposta de cada tela (`DetectionAiEvent` e `TriageAiEvent` têm esta forma). */
export type AiEvent<P> =
  Exclude<DetectionAiEvent, { type: 'proposal' }> | { type: 'proposal'; id: string; proposal: P };

export type AiStart<P> =
  { ok: false; code: ChatRefusal } | { ok: true; run: (emit: (event: AiEvent<P>) => void) => Promise<void> };
export type ChatStart = AiStart<DetectionAiProposal>;
export type TriageStart = AiStart<TriageAiProposal>;

/** O que muda entre a conversa e a triagem: o pedido à IA, a conferência de cada chamada de ferramenta e o log. */
interface AiTask<P> {
  name: 'chat' | 'triage';
  params: AiStreamParams;
  proposalOf: (tool: string, input: unknown) => P | null;
  /** O `event` do log da resposta. */
  logEvent: 'detection_ai_response' | 'triage_ai_response';
}

interface TrackedUsage {
  model: string | null;
  start: AttemptUsage | null;
  delta: Anthropic.Beta.Messages.BetaMessageDeltaUsage | null;
}

function statusOf(error: { status?: unknown }): number | null {
  const status = error.status;
  return typeof status === 'number' ? status : null;
}

function stopReasonOf(reason: string | null): 'end_turn' | 'max_tokens' | 'refusal' | 'other' {
  if (reason === 'end_turn' || reason === 'tool_use') return 'end_turn';
  if (reason === 'max_tokens' || reason === 'refusal') return reason;
  return 'other';
}

/** As tentativas da resposta (com o fallback, cada uma no modelo dela); sem `iterations`, o total do topo. */
function attemptsOf(
  model: string | null,
  usage: {
    input_tokens: number | null;
    output_tokens: number;
    cache_read_input_tokens: number | null;
    cache_creation_input_tokens: number | null;
    iterations?: Anthropic.Beta.Messages.BetaIterationsUsage | null;
  },
): AttemptUsage[] {
  const iterations = usage.iterations ?? [];
  if (iterations.length > 0) {
    return iterations.map((entry) => ({
      model: 'model' in entry && typeof entry.model === 'string' ? entry.model : model,
      input_tokens: entry.input_tokens,
      output_tokens: entry.output_tokens,
      cache_read_input_tokens: entry.cache_read_input_tokens,
      cache_creation_input_tokens: entry.cache_creation_input_tokens,
    }));
  }
  return [
    {
      model,
      input_tokens: usage.input_tokens ?? 0,
      output_tokens: usage.output_tokens,
      cache_read_input_tokens: usage.cache_read_input_tokens,
      cache_creation_input_tokens: usage.cache_creation_input_tokens,
    },
  ];
}

@Injectable()
export class DetectionAiChatService {
  private readonly perTenant: TokenBucketLimiter;
  private readonly running = new Map<string, number>();

  constructor(
    @Inject(DOCUMENT_STORE) private readonly store: DocumentStore,
    private readonly tenants: TenantStore,
    @Inject(AI_CLIENT_FACTORY) private readonly clients: AiClientFactory,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @InjectPinoLogger(DetectionAiChatService.name) private readonly logger: PinoLogger,
  ) {
    this.perTenant = new TokenBucketLimiter(AI_PER_TENANT, clock);
  }

  /** A conversa nos casos de uso: as conferências antes de responder 200 (nenhuma chama a IA). */
  start(token: string, request: DetectionAiChatRequest, requestId?: string): Promise<ChatStart> {
    return this.open(token, requestId, {
      name: 'chat',
      params: this.chatParams(request),
      proposalOf: proposalFromTool,
      logEvent: 'detection_ai_response',
    });
  }

  /** A triagem dos casos: as mesmas conferências, o mesmo ritmo e o mesmo gasto do mês da conversa. */
  startTriage(token: string, request: TriageAiRequest, requestId?: string): Promise<TriageStart> {
    return this.open(token, requestId, {
      name: 'triage',
      params: this.triageParams(request),
      proposalOf: triageProposalFromTool,
      logEvent: 'triage_ai_response',
    });
  }

  private async open<P>(token: string, requestId: string | undefined, task: AiTask<P>): Promise<AiStart<P>> {
    const refuse = (code: ChatRefusal, reason: string, tenantId?: string): AiStart<P> => {
      this.logger.info(
        { event: 'detection_ai_refused', task: task.name, reason, tenantId, requestId },
        'conversa com a IA recusada',
      );
      return { ok: false, code };
    };
    const now = this.clock.now();
    const tenantId = tenantOfToken(token);
    if (tenantId === undefined) return refuse('unauthenticated', 'token_shape');
    if (!(await sessionValid(this.store, tenantId, token, now))) {
      return refuse('unauthenticated', 'token_unknown', tenantId);
    }
    const tenant = await this.tenants.get(tenantId);
    if (
      tenant === undefined ||
      tenant.placement !== undefined ||
      !NODE_SYNC_ACTIVE_STATES.has(tenant.state)
    ) {
      return refuse('unauthenticated', 'tenant_not_eligible', tenantId);
    }
    const settings = await readNodeAiSettings(this.store, tenantId);
    if (settings?.enabled !== true) return refuse('ai_disabled', 'disabled', tenantId);
    const usage = await readNodeAiUsage(this.store, tenantId, usageMonth(now));
    if (limitReached(usage, settings)) return refuse('limit_reached', 'limit_reached', tenantId);
    const keys = aiVaultKeys(this.config.AI_KEY_VAULT_PRIVATE_KEY);
    const keyData = await this.store.get(COLLECTIONS.aiSettings, AI_KEY_DOC);
    if (keys === undefined || keyData === undefined)
      return refuse('unavailable', 'key_unconfigured', tenantId);
    let apiKey: string;
    try {
      apiKey = openAiKey(
        keys,
        parseDocument(aiKeyDocSchema, COLLECTIONS.aiSettings, AI_KEY_DOC, keyData).envelope,
      );
    } catch {
      this.logger.error(
        { event: 'detection_ai_key_unreadable', requestId },
        'a chave da IA não abriu no cofre',
      );
      return { ok: false, code: 'unavailable' };
    }
    if ((this.running.get(tenantId) ?? 0) >= AI_CONCURRENT_PER_TENANT) {
      return refuse('rate_limited', 'concurrent', tenantId);
    }
    if (!this.perTenant.take(`tenant:${tenantId}`).allowed) return refuse('rate_limited', 'hourly', tenantId);
    this.running.set(tenantId, (this.running.get(tenantId) ?? 0) + 1);
    return {
      ok: true,
      run: async (emit) => {
        registerLiveSecret(apiKey);
        try {
          await this.converse(apiKey, tenantId, settings, task, emit, requestId);
        } finally {
          forgetLiveSecret(apiKey);
          const left = (this.running.get(tenantId) ?? 1) - 1;
          if (left <= 0) this.running.delete(tenantId);
          else this.running.set(tenantId, left);
        }
      },
    };
  }

  private chatParams(request: DetectionAiChatRequest): AiStreamParams {
    return {
      model: AI_MODEL,
      max_tokens: AI_MAX_TOKENS,
      betas: [AI_FALLBACK_BETA],
      // O fallback do servidor: se o Opus 5.5 recusar por política, a Anthropic tenta os modelos do padrão dele.
      fallbacks: 'default',
      // Pensamento adaptativo (o padrão do Opus 5.5, explícito) e o esforço definido: nada de `budget_tokens`.
      thinking: { type: 'adaptive' },
      output_config: { effort: AI_EFFORT },
      system: systemBlocks(request.context),
      tools: AI_TOOLS.map((tool) => ({ ...tool })),
      tool_choice: { type: 'auto' },
      messages: messageParams(request.messages),
    };
  }

  /** A triagem: o mesmo modelo, teto e fallback da conversa, com mais esforço, o prompt e as ferramentas dela. */
  private triageParams(request: TriageAiRequest): AiStreamParams {
    return {
      model: AI_MODEL,
      max_tokens: AI_MAX_TOKENS,
      betas: [AI_FALLBACK_BETA],
      fallbacks: 'default',
      thinking: { type: 'adaptive' },
      output_config: { effort: TRIAGE_AI_EFFORT },
      system: triageSystemBlocks(request.context),
      tools: TRIAGE_TOOLS.map((tool) => ({ ...tool })),
      tool_choice: { type: 'auto' },
      messages: messageParams(request.messages),
    };
  }

  private async converse<P>(
    apiKey: string,
    tenantId: string,
    settings: NodeAiSettings,
    task: AiTask<P>,
    emit: (event: AiEvent<P>) => void,
    requestId: string | undefined,
  ): Promise<void> {
    const tracked: TrackedUsage = { model: null, start: null, delta: null };
    let final: AiMessage | undefined;
    let failure: DetectionAiErrorCode | undefined;
    try {
      const stream = this.clients(apiKey).stream(task.params);
      for await (const event of stream) {
        this.track(tracked, event);
        if (event.type === 'content_block_delta' && event.delta.type === 'text_delta') {
          for (let at = 0; at < event.delta.text.length; at += TEXT_CHUNK) {
            const text = event.delta.text.slice(at, at + TEXT_CHUNK);
            if (text.length > 0) emit({ type: 'text', text });
          }
        }
      }
      final = await stream.finalMessage();
    } catch (error) {
      failure = this.failureOf(error, tenantId, requestId);
    }
    const totals =
      final === undefined ? this.trackedTotals(tracked) : costOf(attemptsOf(final.model, final.usage));
    const spent = await this.record(tenantId, totals);
    const reached = limitReached(spent, settings);
    if (final === undefined) {
      emit({ type: 'error', code: failure ?? 'unavailable' });
      return;
    }
    const stopReason = stopReasonOf(final.stop_reason);
    let proposals = 0;
    let rejected = 0;
    if (stopReason !== 'refusal') {
      const blocks = final.content;
      blocks.forEach((block, index) => {
        if (block.type !== 'tool_use') return;
        // Cortada pelo teto de saída, a última chamada pode estar incompleta: descartada mesmo que pareça válida.
        const truncated = stopReason === 'max_tokens' && index === blocks.length - 1;
        const proposal = truncated ? null : task.proposalOf(block.name, block.input);
        if (proposal === null) {
          rejected += 1;
          emit({ type: 'proposal_rejected' });
        } else {
          emit({ type: 'proposal', id: `p${proposals}`, proposal });
          proposals += 1;
        }
      });
    }
    this.logger.info(
      {
        event: task.logEvent,
        tenantId,
        model: final.model,
        stopReason: final.stop_reason,
        refusalCategory: final.stop_details?.category ?? null,
        fallback: final.content.some((block) => block.type === 'fallback'),
        proposals,
        rejected,
        ...totals,
        requestId,
      },
      'resposta da IA',
    );
    emit({ type: 'done', stopReason, limitReached: reached });
  }

  /** O uso que os eventos já contaram, para cobrar mesmo quando a resposta final não chega. */
  private track(tracked: TrackedUsage, event: AiStreamEvent): void {
    if (event.type === 'message_start') {
      tracked.model = event.message.model;
      tracked.start = { model: event.message.model, ...event.message.usage };
    } else if (event.type === 'message_delta') {
      tracked.delta = event.usage;
    }
  }

  private trackedTotals(tracked: TrackedUsage): UsageTotals {
    if (tracked.delta !== null) return costOf(attemptsOf(tracked.model, tracked.delta));
    if (tracked.start !== null) return costOf([tracked.start]);
    return costOf([]);
  }

  /** O erro tipado do SDK vira um código genérico; o log leva só a classe e o status, nunca a mensagem. */
  private failureOf(error: unknown, tenantId: string, requestId: string | undefined): DetectionAiErrorCode {
    if (error instanceof Anthropic.AuthenticationError || error instanceof Anthropic.PermissionDeniedError) {
      this.logger.error(
        { event: 'detection_ai_key_rejected', status: error.status, tenantId, requestId },
        'a Anthropic recusou a chave da IA: cadastre outra no console',
      );
      return 'unavailable';
    }
    if (error instanceof Anthropic.BadRequestError) {
      this.logger.error(
        { event: 'detection_ai_bad_request', status: error.status, tenantId, requestId },
        'a Anthropic recusou o pedido da conversa',
      );
      return 'unavailable';
    }
    if (error instanceof Anthropic.RateLimitError) {
      this.logger.warn(
        { event: 'detection_ai_upstream_limited', tenantId, requestId },
        'a Anthropic pediu espera',
      );
      return 'rate_limited';
    }
    if (error instanceof Anthropic.APIError) {
      this.logger.warn(
        {
          event: 'detection_ai_upstream_error',
          status: statusOf(error),
          error: error.name,
          tenantId,
          requestId,
        },
        'falha na Anthropic',
      );
      return 'unavailable';
    }
    // Fora dos erros da API: a leitura da resposta (o JSON de uma ferramenta, por exemplo). Sem a mensagem no log.
    this.logger.warn(
      {
        event: 'detection_ai_stream_failed',
        error: error instanceof Error ? error.name : 'unknown',
        tenantId,
        requestId,
      },
      'a resposta da IA não pôde ser lida',
    );
    return 'unavailable';
  }

  /** Soma o custo no mês do cliente e devolve o total do mês. */
  private async record(tenantId: string, totals: UsageTotals): Promise<NodeAiUsage | undefined> {
    if (totals.costNanoUsd === 0 && totals.inputTokens === 0 && totals.outputTokens === 0) return undefined;
    const now = this.clock.now();
    const month = usageMonth(now);
    const collection = COLLECTIONS.nodeAi(tenantId);
    const id = usageDocId(month);
    try {
      return await this.store.runTransaction(async (tx) => {
        const data = await tx.get(collection, id);
        const previous =
          data === undefined ? undefined : parseDocument(nodeAiUsageSchema, collection, id, data);
        const next = nodeAiUsageSchema.parse({
          month,
          costNanoUsd: (previous?.costNanoUsd ?? 0) + totals.costNanoUsd,
          inputTokens: (previous?.inputTokens ?? 0) + totals.inputTokens,
          outputTokens: (previous?.outputTokens ?? 0) + totals.outputTokens,
          cacheReadTokens: (previous?.cacheReadTokens ?? 0) + totals.cacheReadTokens,
          cacheWriteTokens: (previous?.cacheWriteTokens ?? 0) + totals.cacheWriteTokens,
          responses: (previous?.responses ?? 0) + 1,
          updatedAt: now,
        });
        tx.set(collection, id, next);
        return next;
      });
    } catch (error) {
      this.logger.error(
        {
          event: 'detection_ai_usage_unrecorded',
          tenantId,
          costNanoUsd: totals.costNanoUsd,
          error: error instanceof Error ? error.name : 'unknown',
        },
        'o gasto da resposta da IA não foi somado ao mês',
      );
      return undefined;
    }
  }
}
