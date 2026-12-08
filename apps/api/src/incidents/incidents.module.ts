import { Module } from '@nestjs/common';
import { IncidentGuidanceService } from './incident-guidance.service.js';
import { IncidentsController } from './incidents.controller.js';
import { IncidentsService } from './incidents.service.js';

@Module({
  controllers: [IncidentsController],
  providers: [IncidentsService, IncidentGuidanceService],
  // A triagem em massa abre o incidente por aqui.
  exports: [IncidentsService],
})
export class IncidentsModule {}
