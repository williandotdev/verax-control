import { Module } from '@nestjs/common';
import { PlanModule } from '../plan/plan.module.js';
import { ExportController } from './ocsf-export.controller.js';
import { OcsfExportService } from './ocsf-export.service.js';

@Module({
  // O intervalo da exportação não passa do histórico do plano.
  imports: [PlanModule],
  controllers: [ExportController],
  providers: [OcsfExportService],
})
export class ExportModule {}
