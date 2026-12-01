import { Module } from '@nestjs/common';
import { DetectionListsController, DetectionRulesController } from './detection-rules.controller.js';
import { DetectionRulesService } from './detection-rules.service.js';

/** As regras de detecção por cliente e as listas delas (cadastro da equipe da Verax; o worker as lê a cada passagem). */
@Module({
  controllers: [DetectionRulesController, DetectionListsController],
  providers: [DetectionRulesService],
})
export class DetectionRulesModule {}
