import { Module } from '@nestjs/common';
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
  controllers: [RemediationActionsController, RemediationPlanController, RiskAcceptancesController],
  providers: [RemediationService, RiskAcceptancesService],
  exports: [RemediationService, RiskAcceptancesService],
})
export class RemediationModule {}
