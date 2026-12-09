import { Module } from '@nestjs/common';
import { DetectionListsController, DetectionRulesController } from './detection-rules.controller.js';
import { DetectionRulesService } from './detection-rules.service.js';
import { DetectionTuningsController } from './detection-tunings.controller.js';
import { DetectionTuningsService } from './detection-tunings.service.js';

/**
 * As regras de detecção por cliente, as listas delas e os parâmetros dos casos de uso do padrão (cadastro dos
 * administradores do cliente e da Verax; o worker os lê a cada passagem).
 */
@Module({
  controllers: [DetectionRulesController, DetectionListsController, DetectionTuningsController],
  providers: [DetectionRulesService, DetectionTuningsService],
  // A conversa com a IA (`detection-ai/`) lê os parâmetros de cada caso de uso.
  exports: [DetectionTuningsService],
})
export class DetectionRulesModule {}
