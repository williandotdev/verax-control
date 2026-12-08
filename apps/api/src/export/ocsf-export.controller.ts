import { Controller, ForbiddenException, Get, Inject, Query, Req, Res } from '@nestjs/common';
import {
  hasPermission,
  OCSF_EXPORT_CONTENT_TYPE,
  OCSF_NEXT_CURSOR_HEADER,
  OCSF_TOTAL_HEADER,
  type OcsfExportQuery,
  ocsfExportQuerySchema,
} from '@verax/shared';
import type { Request, Response } from 'express';
import { RequirePermission } from '../auth/decorators.js';
import { panelOriginOf } from '../auth/host-tenant.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { OcsfExportService } from './ocsf-export.service.js';

/**
 * Exportação dos dados do cliente da sessão em formatos abertos (por enquanto, o OCSF). Só leitura: quem lê os alertas
 * exporta os alertas; os incidentes pedem também a leitura dos incidentes.
 */
@Controller('export')
export class ExportController {
  constructor(
    private readonly ocsfExport: OcsfExportService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  /**
   * `GET /v1/export/ocsf`: uma página de registros OCSF em JSON Lines (`ocsf-export.ts` de `@verax/shared` descreve a
   * consulta, os headers e os tetos). Sem cache: é dado do cliente.
   */
  @Get('ocsf')
  @RequirePermission('findings:read')
  async ocsf(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Query({ schema: ocsfExportQuerySchema }) query: OcsfExportQuery,
  ): Promise<string> {
    const auth = request.auth as RequestAuth;
    if (query.type === 'incidents' && !hasPermission(auth.role, 'incidents:read'))
      throw new ForbiddenException();
    const page = await this.ocsfExport.page(query, panelOriginOf(this.config, request));
    response.setHeader('Content-Type', `${OCSF_EXPORT_CONTENT_TYPE}; charset=utf-8`);
    response.setHeader('Cache-Control', 'no-store');
    if (page.nextCursor !== null) response.setHeader(OCSF_NEXT_CURSOR_HEADER, page.nextCursor);
    if (page.total !== null) response.setHeader(OCSF_TOTAL_HEADER, String(page.total));
    return page.lines.map((line) => `${line}\n`).join('');
  }
}
