import { Module } from '@nestjs/common';
import { DetectionCoverageModule } from '../detection-coverage/detection-coverage.module.js';
import { DetectionRulesModule } from '../detection-rules/detection-rules.module.js';
import { DetectionAiContextBuilder } from './context.js';
import { DetectionAiController } from './detection-ai.controller.js';
import { DETECTION_AI_FETCH, type DetectionAiFetch, DetectionAiService } from './detection-ai.service.js';

/**
 * A conversa com a IA na tela "Casos de uso": o contexto do cliente da sessão, a chamada ao plano de controle com o token
 * que o worker guardou da sincronização e a conferência das propostas. Os testes trocam o `fetch` (`DETECTION_AI_FETCH`).
 */
@Module({
  imports: [DetectionCoverageModule, DetectionRulesModule],
  controllers: [DetectionAiController],
  providers: [
    DetectionAiContextBuilder,
    DetectionAiService,
    { provide: DETECTION_AI_FETCH, useValue: ((...args) => fetch(...args)) satisfies DetectionAiFetch },
  ],
})
export class DetectionAiModule {}
