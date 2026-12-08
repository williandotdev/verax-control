import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import {
  type WebAddressDetail,
  type WebAddressDetailQuery,
  webAddressDetailQuerySchema,
  type WebAddresses,
  type WebAddressesQuery,
  webAddressesQuerySchema,
  type WebReport,
} from '@verax/shared';
import { RequirePermission } from '../../auth/decorators.js';
import { WebLogsEnabledGuard } from '../settings/web-logs-enabled.guard.js';
import { WebAddressReportService } from './address-report.service.js';

/**
 * Os relatórios padrão do balanceador, do cliente da sessão (a aba "Balanceador" da tela Detecções): os principais endereços
 * com a análise de cada um, o detalhe de um endereço e as rotas, o status no tempo e os user agents. A permissão é a de ler
 * os alertas, que já mostram o endereço de quem age (como a lista de origens do mapa). Como o resto de `/v1/web-logs`, só com
 * `AWS_WEB_LOGS_ENABLED` ligado no nó.
 */
@Controller('web-logs')
@UseGuards(WebLogsEnabledGuard)
export class WebAddressReportController {
  constructor(private readonly reports: WebAddressReportService) {}

  @Get('addresses')
  @RequirePermission('findings:read')
  addresses(@Query({ schema: webAddressesQuerySchema }) query: WebAddressesQuery): Promise<WebAddresses> {
    return this.reports.addresses(query);
  }

  @Get('addresses/detail')
  @RequirePermission('findings:read')
  detail(
    @Query({ schema: webAddressDetailQuerySchema }) query: WebAddressDetailQuery,
  ): Promise<WebAddressDetail> {
    return this.reports.detail(query);
  }

  @Get('report')
  @RequirePermission('findings:read')
  report(@Query({ schema: webAddressesQuerySchema }) query: WebAddressesQuery): Promise<WebReport> {
    return this.reports.report(query);
  }
}
