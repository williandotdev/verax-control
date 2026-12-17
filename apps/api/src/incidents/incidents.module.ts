import { Module } from '@nestjs/common';
import { RemediationModule } from '../remediation/remediation.module.js';
import { IncidentExportService } from './incident-export.service.js';
import { IncidentGuidanceService } from './incident-guidance.service.js';
import { IncidentHistoryService } from './incident-history.service.js';
import { IncidentsController } from './incidents.controller.js';
import { IncidentsService } from './incidents.service.js';

@Module({
  // A exportação lê as correções ligadas ao incidente; o detalhe dos alertas vem do `FindingsModule`, que é global.
  imports: [RemediationModule],
  controllers: [IncidentsController],
  providers: [IncidentsService, IncidentGuidanceService, IncidentHistoryService, IncidentExportService],
  // A triagem em massa abre o incidente por aqui.
  exports: [IncidentsService],
})
export class IncidentsModule {}
