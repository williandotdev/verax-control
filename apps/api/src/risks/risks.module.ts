import { Module } from '@nestjs/common';
import { PostureModule } from '../posture/posture.module.js';
import { MaturityService } from './maturity.service.js';
import { RiskMapSummaryService } from './risk-map-summary.service.js';
import { RiskReviewsService } from './risk-reviews.service.js';
import {
  MaturityController,
  RiskMapController,
  RiskReviewsController,
  RisksController,
} from './risks.controller.js';
import { RisksService } from './risks.service.js';

/**
 * Mapa de riscos, revisão trimestral e diagnóstico de maturidade (playbook do vCISO). O `RiskMapSummaryService` fica
 * exportado para o relatório executivo mensal.
 */
@Module({
  // As sugestões de risco saem das últimas varreduras da postura.
  imports: [PostureModule],
  controllers: [RisksController, RiskReviewsController, RiskMapController, MaturityController],
  providers: [RisksService, RiskReviewsService, MaturityService, RiskMapSummaryService],
  exports: [RiskMapSummaryService],
})
export class RisksModule {}
