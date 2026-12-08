import { BadRequestException, Controller, Get, Query, UseGuards } from '@nestjs/common';
import {
  DEFAULT_EXECUTIVE_PERIOD_KIND,
  type ExecutiveAlb,
  executiveAlb,
  type ExecutiveReportQuery,
  executiveReportQuerySchema,
  executiveWindow,
  isFuturePeriod,
  lastClosedPeriodStart,
} from '@verax/shared';
import { RequirePermission } from '../../auth/decorators.js';
import { PrismaService } from '../../common/prisma/prisma.service.js';
import { PlanService } from '../../plan/plan.service.js';
import { WebLogsEnabledGuard } from '../settings/web-logs-enabled.guard.js';
import { WebAddressReportService } from './address-report.service.js';

/**
 * O load balancer no relatório executivo: o ALB no período da semana ou do mês (`executive-alb.ts`), só do agregado por
 * endereço e hora que já existe (`WebAddressHour`, 35 dias), nunca linha de log. A permissão é a dos relatórios do ALB
 * (ler os alertas); com os logs do balanceador desligados no nó, 404 e o painel tira a seção. O caminho tem dois segmentos
 * depois de `reports`, então não cai no `:kind` do `ReportsController`.
 */
@Controller('reports')
@UseGuards(WebLogsEnabledGuard)
export class ExecutiveAlbController {
  constructor(
    private readonly addresses: WebAddressReportService,
    private readonly prisma: PrismaService,
    private readonly plan: PlanService,
  ) {}

  @Get('executive/alb')
  @RequirePermission('findings:read')
  async alb(
    @Query({ schema: executiveReportQuerySchema }) query: ExecutiveReportQuery,
  ): Promise<ExecutiveAlb> {
    const now = new Date();
    const kind = query.kind ?? DEFAULT_EXECUTIVE_PERIOD_KIND;
    const start = query.start ?? lastClosedPeriodStart(kind, now);
    if (isFuturePeriod(kind, start, now))
      throw new BadRequestException('O período do relatório ainda não começou');
    const window = executiveWindow(kind, start, now);
    // A mesma regra do relatório: o período tem de caber no histórico do plano (o agregado guarda 35 dias; o menor
    // histórico é de 30).
    await this.plan.assertRangeWithinHistory(window.from, now);
    const summary = await this.addresses.periodSummary(this.prisma.scopeTenantId(), {
      from: new Date(window.from),
      to: new Date(window.to),
    });
    return executiveAlb(summary, now);
  }
}
