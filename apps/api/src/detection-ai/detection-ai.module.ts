import { Module } from '@nestjs/common';
import { CasesVisibleGuard } from '../cases/cases.guard.js';
import { CasesModule } from '../cases/cases.module.js';
import { DetectionCoverageModule } from '../detection-coverage/detection-coverage.module.js';
import { DetectionRulesModule } from '../detection-rules/detection-rules.module.js';
import { DetectionAiContextBuilder } from './context.js';
import { DetectionAiController, TriageAiController } from './detection-ai.controller.js';
import { DETECTION_AI_FETCH, type DetectionAiFetch, DetectionAiService } from './detection-ai.service.js';
import { DetectionAiSlots } from './relay.js';
import { TriageAiService } from './triage-ai.service.js';
import { TriageAiContextBuilder } from './triage-context.js';

/**
 * A IA no nó: a conversa na tela "Casos de uso" e a triagem na tela Casos. O contexto do cliente da sessão, a chamada ao
 * plano de controle com o token que o worker guardou da sincronização e a conferência das propostas; as duas dividem as
 * vagas por cliente (`DetectionAiSlots`). Os testes trocam o `fetch` (`DETECTION_AI_FETCH`).
 */
@Module({
  // A triagem lê os casos pela lista deles (`CasesService`).
  imports: [DetectionCoverageModule, DetectionRulesModule, CasesModule],
  controllers: [DetectionAiController, TriageAiController],
  providers: [
    DetectionAiContextBuilder,
    DetectionAiService,
    DetectionAiSlots,
    TriageAiContextBuilder,
    TriageAiService,
    CasesVisibleGuard,
    { provide: DETECTION_AI_FETCH, useValue: ((...args) => fetch(...args)) satisfies DetectionAiFetch },
  ],
})
export class DetectionAiModule {}
