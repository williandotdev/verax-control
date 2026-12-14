import { Readable } from 'node:stream';
import { Inject, Injectable } from '@nestjs/common';
import {
  type DetectionAiChatBody,
  type DetectionAiErrorCode,
  type DetectionAiStatus,
  hasPermission,
  parseTriageAiEvent,
  TRIAGE_AI_CHAT_PATH,
  triageAiRequestSchema,
} from '@verax/shared';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { casesOperable } from '../cases/cases-mode.js';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { DETECTION_AI_FETCH, type DetectionAiFetch } from './detection-ai.service.js';
import { DetectionAiSlots, errorLine, jsonLine, relayFromControlPlane } from './relay.js';
import { readNodeAiSession, sessionUsable } from './session.js';
import { narrowState, TriageAiContextBuilder, type TriageState } from './triage-context.js';
import { checkTriageProposal, fitTriageRequest, refsEvents } from './triage-proposals.js';

/** A ação da triagem na trilha do cliente: quem pediu e o tamanho do pedido, nunca o que foi dito. */
export const TRIAGE_AI_ACTION = 'detection_ai.triage';

interface TriageCounts {
  text: number;
  proposals: number;
  rejected: number;
}

/**
 * A triagem com IA na tela Casos (docs/ARQUITETURA.md, "Triagem com IA nos casos"): o painel manda só a conversa; o nó
 * confere a sessão da IA do cliente (a mesma da conversa nos casos de uso), monta o contexto dos casos ativos e dos
 * incidentes abertos do cliente da sessão, manda os dois ao plano de controle e devolve a resposta em NDJSON: primeiro as
 * referências do contexto (para o painel trocar `[c1a2b3c]` por um link), depois o texto e as propostas, cada uma
 * conferida de novo e trocada pelos casos deste nó. A chave da Anthropic nunca passa por aqui, e nada da conversa é
 * gravado nem vai para o log (só contagens). A IA só propõe: quem aplica é a pessoa, pela triagem em massa de sempre.
 */
@Injectable()
export class TriageAiService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    private readonly contexts: TriageAiContextBuilder,
    private readonly slots: DetectionAiSlots,
    @Inject(APP_CONFIG) private readonly config: Pick<AppConfig, 'CASES_MODE'>,
    @Inject(DETECTION_AI_FETCH) private readonly fetchImpl: DetectionAiFetch,
    @InjectPinoLogger(TriageAiService.name) private readonly logger: PinoLogger,
  ) {}

  /**
   * A barra da triagem aparece? A sessão da IA do cliente, como na conversa; `canImplement` aqui é poder aplicar as
   * propostas (fazer triagem, com os casos ligados).
   */
  async status(auth: RequestAuth, now = new Date()): Promise<DetectionAiStatus> {
    const tenantId = this.prisma.scopeTenantId();
    const session = await readNodeAiSession(this.prisma.db());
    const usable = sessionUsable(session, tenantId, now);
    return {
      enabled: usable,
      limitReached: usable && session.limitReached,
      canImplement: casesOperable(this.config.CASES_MODE) && hasPermission(auth.role, 'findings:triage'),
    };
  }

  /**
   * Abre a triagem: tudo o que lê o banco acontece aqui, dentro da requisição; a resposta (um fluxo NDJSON que só fala
   * com o plano de controle) segue depois. Uma recusa da IA (desligada, sem limite, ocupada) vira um evento `error` no
   * mesmo fluxo.
   */
  async triage(body: DetectionAiChatBody, signal: AbortSignal, now = new Date()): Promise<Readable> {
    const tenantId = this.prisma.scopeTenantId();
    const describe = (after: Record<string, number>) =>
      this.audit.describe({ action: TRIAGE_AI_ACTION, resourceType: 'tenant', resourceId: tenantId, after });
    describe({ messages: body.messages.length });
    const session = await readNodeAiSession(this.prisma.db());
    if (!sessionUsable(session, tenantId, now)) return this.refusal('ai_disabled');
    if (session.limitReached) return this.refusal('limit_reached');
    const built = await this.contexts.build(now);
    const request = triageAiRequestSchema.safeParse({ messages: body.messages, context: built.context });
    const fitted = request.success ? fitTriageRequest(request.data) : null;
    if (fitted === null) {
      // Defeito nosso (o contexto fora do contrato) ou a conversa que não cabe: só o código vai para o log.
      this.logger.error(
        { code: request.success ? 'triage_ai_too_large' : 'triage_ai_context_invalid' },
        'IA: pedido da triagem não montado',
      );
      return this.refusal(request.success ? 'invalid_request' : 'unavailable');
    }
    const state = narrowState(built.state, fitted.context);
    describe({
      messages: fitted.messages.length,
      cases: fitted.context.cases.length,
      incidents: fitted.context.incidents.length,
    });
    const refs = refsEvents(state).map(jsonLine);
    const relay = this.relay(
      `${session.origin}${TRIAGE_AI_CHAT_PATH}`,
      session.token,
      JSON.stringify(fitted),
      state,
      signal,
      tenantId,
    );
    return Readable.from(
      this.slots.run(
        tenantId,
        (async function* () {
          yield* refs;
          yield* relay;
        })(),
      ),
    );
  }

  private refusal(code: DetectionAiErrorCode): Readable {
    return Readable.from([errorLine(code)]);
  }

  /**
   * A resposta do plano de controle, linha a linha (`relayFromControlPlane`): o texto, o fim e o erro passam; cada
   * proposta é conferida de novo (`checkTriageProposal`) e vira a proposta do painel, ou `proposal_rejected`.
   */
  private relay(
    url: string,
    token: string,
    body: string,
    state: TriageState,
    clientGone: AbortSignal,
    tenantId: string,
  ): AsyncGenerator<string> {
    const counts: TriageCounts = { text: 0, proposals: 0, rejected: 0 };
    return relayFromControlPlane({
      fetchImpl: this.fetchImpl,
      url,
      token,
      body,
      signal: clientGone,
      parse: parseTriageAiEvent,
      handle: (event) => {
        if (event.type === 'proposal') {
          const shown = checkTriageProposal(event.proposal, state);
          if (shown === null) {
            counts.rejected += 1;
            return { lines: [jsonLine({ type: 'proposal_rejected' })] };
          }
          counts.proposals += 1;
          return { lines: [jsonLine({ type: 'proposal', id: event.id, proposal: shown })] };
        }
        if (event.type === 'proposal_rejected') counts.rejected += 1;
        if (event.type === 'text') counts.text += 1;
        const lines = [jsonLine(event)];
        if (event.type === 'done') return { lines, end: event.stopReason };
        if (event.type === 'error') return { lines, end: event.code };
        return { lines };
      },
      // Só contagens e o desfecho: nunca a conversa, o contexto, as propostas nem o token.
      finish: (outcome) =>
        this.logger.info(
          { tenantId, outcome, cases: state.cases.size, incidents: state.incidents.size, ...counts },
          'IA: triagem dos casos',
        ),
    });
  }
}
