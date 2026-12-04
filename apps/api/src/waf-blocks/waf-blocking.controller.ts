import { Body, Controller, Get, Param, Patch, Post, Query, Req } from '@nestjs/common';
import {
  type WafBlockCreate,
  wafBlockCreateSchema,
  type WafBlockPreview,
  type WafBlockSettings,
  type WafBlockSettingsUpdate,
  wafBlockSettingsUpdateSchema,
  type WafVeraxBlock,
  type WafVeraxBlockList,
  type WafVeraxBlocksQuery,
  wafVeraxBlocksQuerySchema,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { WafBlockingService } from './waf-blocking.service.js';

const idSchema = z.uuid();

function authOf(request: Request): RequestAuth {
  return request.auth as RequestAuth;
}

/**
 * O botão "Bloquear IP" do alerta: a prévia (quem lê o alerta vê as travas e o degrau) e a aprovação (a permissão de
 * triagem, e o serviço confere o papel: só a equipe da Verax e o administrador do cliente aprovam).
 */
@Controller('findings')
export class WafBlockFindingsController {
  constructor(private readonly blocking: WafBlockingService) {}

  @Get(':id/waf-block')
  @RequirePermission('findings:read')
  preview(@Req() request: Request, @Param('id', { schema: idSchema }) id: string): Promise<WafBlockPreview> {
    return this.blocking.preview(authOf(request), id);
  }

  @Post(':id/waf-block')
  @RequirePermission('findings:triage')
  create(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: wafBlockCreateSchema }) body: WafBlockCreate,
  ): Promise<WafVeraxBlock> {
    return this.blocking.create(authOf(request), id, body);
  }
}

/** As entradas da Verax, "Desfazer", "Desfazer tudo" e o interruptor do cliente. */
@Controller('waf-blocks')
export class WafBlockingController {
  constructor(private readonly blocking: WafBlockingService) {}

  @Get('verax')
  @RequirePermission('findings:read')
  list(@Query({ schema: wafVeraxBlocksQuerySchema }) query: WafVeraxBlocksQuery): Promise<WafVeraxBlockList> {
    return this.blocking.list(query);
  }

  @Post('verax/undo-all')
  @RequirePermission('findings:triage')
  undoAll(@Req() request: Request): Promise<{ removing: number; canceled: number }> {
    return this.blocking.undoAll(authOf(request));
  }

  @Post('verax/:id/undo')
  @RequirePermission('findings:triage')
  undo(@Req() request: Request, @Param('id', { schema: idSchema }) id: string): Promise<WafVeraxBlock> {
    return this.blocking.undo(authOf(request), id);
  }

  @Get('settings')
  @RequirePermission('findings:read')
  settings(@Req() request: Request): Promise<WafBlockSettings> {
    return this.blocking.settings(authOf(request));
  }

  @Patch('settings')
  @RequirePermission('findings:triage')
  updateSettings(
    @Req() request: Request,
    @Body({ schema: wafBlockSettingsUpdateSchema }) body: WafBlockSettingsUpdate,
  ): Promise<WafBlockSettings> {
    return this.blocking.updateSettings(authOf(request), body);
  }
}
