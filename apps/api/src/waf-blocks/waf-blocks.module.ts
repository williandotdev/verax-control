import { Module } from '@nestjs/common';
import { WafBlocksController } from './waf-blocks.controller.js';
import { WafBlocksService } from './waf-blocks.service.js';

/** Bloqueios do WAF (só leitura): a tela Bloqueios. O selo do alerta é dos alertas (`findings/`). */
@Module({
  controllers: [WafBlocksController],
  providers: [WafBlocksService],
})
export class WafBlocksModule {}
