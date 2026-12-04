import { Controller, Get, Query } from '@nestjs/common';
import {
  type Paginated,
  type WafBlockEntry,
  type WafBlocksOverview,
  type WafBlocksQuery,
  wafBlocksQuerySchema,
} from '@verax/shared';
import { RequirePermission } from '../auth/decorators.js';
import { WafBlocksService } from './waf-blocks.service.js';

/**
 * Bloqueios do WAF do cliente da sessão (só leitura): quem lê os alertas lê o que já está barrado. A permissão é a dos
 * alertas (`findings:read`): uma permissão nova no `/v1/me` faria o painel de antes recusar a sessão.
 */
@Controller('waf-blocks')
export class WafBlocksController {
  constructor(private readonly blocks: WafBlocksService) {}

  @Get()
  @RequirePermission('findings:read')
  list(@Query({ schema: wafBlocksQuerySchema }) query: WafBlocksQuery): Promise<Paginated<WafBlockEntry>> {
    return this.blocks.list(query);
  }

  @Get('overview')
  @RequirePermission('findings:read')
  overview(): Promise<WafBlocksOverview> {
    return this.blocks.overview();
  }
}
