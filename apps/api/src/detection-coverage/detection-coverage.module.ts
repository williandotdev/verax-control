import { Module } from '@nestjs/common';
import { DetectionCatalog } from './catalog.js';
import { DetectionCoverageController } from './detection-coverage.controller.js';
import { DetectionCoverageService } from './detection-coverage.service.js';

/** A Cobertura de detecção: o catálogo embutido na versão e a situação dele para o cliente da sessão. */
@Module({
  controllers: [DetectionCoverageController],
  providers: [DetectionCatalog, DetectionCoverageService],
  // A conversa com a IA (`detection-ai/`) lê o catálogo e a situação de cada caso de uso.
  exports: [DetectionCatalog, DetectionCoverageService],
})
export class DetectionCoverageModule {}
