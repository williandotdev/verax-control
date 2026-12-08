import { Module } from '@nestjs/common';
import { PostureModule } from '../posture/posture.module.js';
import { PostureAcceptancesController } from './posture-acceptances.controller.js';
import { PostureAcceptancesService } from './posture-acceptances.service.js';
import {
  RemediationActionsController,
  RemediationPlanController,
  RiskAcceptancesController,
} from './remediation.controller.js';
import { RemediationService } from './remediation.service.js';
import { RiskAcceptancesService } from './risk-acceptances.service.js';

/**
 * Plano de correções e aceite de risco (08/12/2026). Os services ficam exportados para os módulos que os usam: o
 * relatório executivo (`RemediationService.summary`), o mapa de riscos (`RemediationService.create` com a origem `risk`,
 * `RiskAcceptancesService.accept` e `activeRiskAcceptances`) e a revisão de acessos (origem `access_review`).
 */
@Module({
  // Os achados aceitos contam só na última varredura de cada conta (`PostureService.latestScans`).
  imports: [PostureModule],
  controllers: [
    RemediationActionsController,
    RemediationPlanController,
    PostureAcceptancesController,
    RiskAcceptancesController,
  ],
  providers: [RemediationService, RiskAcceptancesService, PostureAcceptancesService],
  exports: [RemediationService, RiskAcceptancesService],
})
export class RemediationModule {}
