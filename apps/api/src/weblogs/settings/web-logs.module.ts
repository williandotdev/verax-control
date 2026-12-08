import { Module } from '@nestjs/common';
import { PlanModule } from '../../plan/plan.module.js';
import { WebAddressReportController } from '../map/address-report.controller.js';
import { WebAddressReportService } from '../map/address-report.service.js';
import { ExecutiveAlbController } from '../map/executive-alb.controller.js';
import { WebTrafficController } from '../map/web-traffic.controller.js';
import { WebTrafficService } from '../map/web-traffic.service.js';
import { WebAlbLoggingService } from './web-alb-logging.service.js';
import { WebLogsEnabledGuard } from './web-logs-enabled.guard.js';
import { WebLogsController } from './web-logs.controller.js';
import { WebLogsService } from './web-logs.service.js';

@Module({
  imports: [PlanModule],
  controllers: [WebLogsController, WebTrafficController, WebAddressReportController, ExecutiveAlbController],
  providers: [
    WebLogsService,
    WebAlbLoggingService,
    WebTrafficService,
    WebAddressReportService,
    WebLogsEnabledGuard,
  ],
  // O relatório executivo lê o ALB no período (`WebAddressReportService.periodSummary`).
  exports: [WebAddressReportService],
})
export class WebLogsModule {}
