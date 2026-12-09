import { Readable } from 'node:stream';
import { ForbiddenException, Inject, Injectable } from '@nestjs/common';
import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_AI_CHAT_PATH,
  type DetectionAiChatBody,
  type DetectionAiErrorCode,
  type DetectionAiStatus,
  detectionAiChatRequestSchema,
  parseDetectionAiEvent,
} from '@verax/shared';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { DetectionAiContextBuilder } from './context.js';
import { errorCodeOf, eventLine, fitChatRequest, ndjsonLines } from './ndjson.js';
import { checkProposal, type ProposalState } from './proposals.js';
import { readNodeAiSession, sessionUsable } from './session.js';

/** O `fetch` da chamada ao plano de controle (os testes trocam por um falso: nenhum teste chama a IA de verdade). */
export const DETECTION_AI_FETCH = Symbol('DETECTION_AI_FETCH');
export type DetectionAiFetch = typeof fetch;

/** A ação da conversa na trilha do cliente: quem conversou e quando, nunca o que foi dito. */
export const DETECTION_AI_CHAT_ACTION = 'detection_ai.chat';
/** Até a resposta começar (o plano de controle confere o limite e abre o fluxo antes de chamar a IA). */
export const DETECTION_AI_CONNECT_MS = 20_000;
/** A conversa inteira, do pedido ao fim da resposta. */
export const DETECTION_AI_TOTAL_MS = 300_000;
/** Conversas ao mesmo tempo por cliente neste processo (o plano de controle tem o mesmo teto). */
export const DETECTION_AI_CONCURRENT = 2;

interface ChatCounts {
  text: number;
  proposals: number;
  rejected: number;
}

/**
 * A conversa com a IA na tela "Casos de uso" (docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso"). O painel manda
 * só a conversa; o nó confere o papel e a sessão da IA do cliente (o token que o worker guardou da sincronização), monta
 * o contexto do cliente da sessão, manda os dois ao plano de controle e devolve a resposta em NDJSON, conferindo de novo
 * cada proposta contra o que existe neste nó. A chave da Anthropic nunca passa por aqui, e nada da conversa é gravado nem
 * vai para o log (só contagens).
 */
@Injectable()
export class DetectionAiService {
  private readonly active = new Map<string, number>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    private readonly contexts: DetectionAiContextBuilder,
    @Inject(DETECTION_AI_FETCH) private readonly fetchImpl: DetectionAiFetch,
    @InjectPinoLogger(DetectionAiService.name) private readonly logger: PinoLogger,
  ) {}

  /** A barra aparece? Ligada para o cliente da sessão, com o token longe de vencer; o limite do mês, à parte. */
  async status(auth: RequestAuth, now = new Date()): Promise<DetectionAiStatus> {
    if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
    const tenantId = this.prisma.scopeTenantId();
    const session = await readNodeAiSession(this.prisma.db());
    const usable = sessionUsable(session, tenantId, now);
    return {
      enabled: usable,
      limitReached: usable && session.limitReached,
      canImplement: canWriteDetectionRules(auth.role),
    };
  }

  /**
   * Abre a conversa: tudo o que lê o banco acontece aqui, dentro da requisição; a resposta (um fluxo NDJSON que só fala
   * com o plano de controle) segue depois. Uma recusa que é da IA (desligada, sem limite, ocupada) vira um evento `error`
   * no mesmo fluxo; a de papel, uma resposta HTTP de erro.
   */
  async chat(
    auth: RequestAuth,
    body: DetectionAiChatBody,
    signal: AbortSignal,
    now = new Date(),
  ): Promise<Readable> {
    if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
    const tenantId = this.prisma.scopeTenantId();
    this.audit.describe({
      action: DETECTION_AI_CHAT_ACTION,
      resourceType: 'tenant',
      resourceId: tenantId,
      after: { messages: body.messages.length },
    });
    const session = await readNodeAiSession(this.prisma.db());
    if (!sessionUsable(session, tenantId, now)) return this.refusal('ai_disabled');
    if (session.limitReached) return this.refusal('limit_reached');
    const { context, state } = await this.contexts.build(auth, now);
    const request = detectionAiChatRequestSchema.safeParse({ messages: body.messages, context });
    const fitted = request.success ? fitChatRequest(request.data) : null;
    if (fitted === null) {
      // Defeito nosso (o contexto fora do contrato) ou a conversa que não cabe: só o código vai para o log.
      this.logger.error(
        { code: request.success ? 'detection_ai_too_large' : 'detection_ai_context_invalid' },
        'IA: pedido não montado',
      );
      return this.refusal(request.success ? 'invalid_request' : 'unavailable');
    }
    const url = `${session.origin}${DETECTION_AI_CHAT_PATH}`;
    const events = this.relay(url, session.token, JSON.stringify(fitted), state, signal, tenantId);
    const active = this.active;
    return Readable.from(
      (async function* () {
        // Conta só quando a resposta começa a sair (o fluxo que nunca é lido não prende a vaga).
        const running = active.get(tenantId) ?? 0;
        if (running >= DETECTION_AI_CONCURRENT) {
          yield eventLine({ type: 'error', code: 'rate_limited' });
          return;
        }
        active.set(tenantId, running + 1);
        try {
          yield* events;
        } finally {
          const left = (active.get(tenantId) ?? 1) - 1;
          if (left <= 0) active.delete(tenantId);
          else active.set(tenantId, left);
        }
      })(),
    );
  }

  private refusal(code: DetectionAiErrorCode): Readable {
    return Readable.from([eventLine({ type: 'error', code })]);
  }

  /**
   * A resposta do plano de controle, linha a linha: o texto, o fim e o erro passam; cada proposta é conferida de novo
   * (`checkProposal`) e, fora do que existe neste nó, vira `proposal_rejected`. Uma linha fora do protocolo, um teto
   * passado ou a resposta que acaba sem o fim viram `error`. O token só vai no cabeçalho, e nunca para o log.
   */
  private async *relay(
    url: string,
    token: string,
    body: string,
    state: ProposalState,
    clientGone: AbortSignal,
    tenantId: string,
  ): AsyncGenerator<string> {
    const counts: ChatCounts = { text: 0, proposals: 0, rejected: 0 };
    const connect = new AbortController();
    const connectTimer = setTimeout(() => connect.abort(), DETECTION_AI_CONNECT_MS);
    const signal = AbortSignal.any([clientGone, connect.signal, AbortSignal.timeout(DETECTION_AI_TOTAL_MS)]);
    let outcome: string = 'unavailable';
    try {
      let response: Response;
      try {
        response = await this.fetchImpl(url, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
            accept: 'application/x-ndjson',
          },
          body,
          redirect: 'error',
          cache: 'no-store',
          signal,
        });
      } catch {
        yield eventLine({ type: 'error', code: 'unavailable' });
        return;
      } finally {
        clearTimeout(connectTimer);
      }
      if (response.status !== 200 || response.body === null) {
        const errorBody: unknown = await response.json().catch(() => null);
        outcome = errorCodeOf(response.status, errorBody);
        yield eventLine({ type: 'error', code: outcome as DetectionAiErrorCode });
        return;
      }
      try {
        for await (const raw of ndjsonLines(response.body)) {
          const event = parseDetectionAiEvent(raw);
          if (event === null) break;
          if (event.type === 'proposal') {
            const checked = checkProposal(event.proposal, state);
            if (checked === null) {
              counts.rejected += 1;
              yield eventLine({ type: 'proposal_rejected' });
            } else {
              counts.proposals += 1;
              yield eventLine({ ...event, proposal: checked });
            }
            continue;
          }
          if (event.type === 'proposal_rejected') counts.rejected += 1;
          if (event.type === 'text') counts.text += 1;
          yield eventLine(event);
          if (event.type === 'done') {
            outcome = event.stopReason;
            return;
          }
          if (event.type === 'error') {
            outcome = event.code;
            return;
          }
        }
      } catch {
        // O teto da resposta, a rede ou a pessoa que saiu: o fim abaixo.
      }
      outcome = 'unavailable';
      yield eventLine({ type: 'error', code: 'unavailable' });
    } finally {
      // Só contagens e o desfecho: nunca a conversa, o contexto, as propostas nem o token.
      this.logger.info({ tenantId, outcome, ...counts }, 'IA: conversa nos casos de uso');
    }
  }
}
