import { Module } from '@nestjs/common';
import { WafBlockFindingsController, WafBlockingController } from './waf-blocking.controller.js';
import { WafBlockingService } from './waf-blocking.service.js';
import { WafBlocksController } from './waf-blocks.controller.js';
import { WafBlocksService } from './waf-blocks.service.js';

/**
 * Bloqueios do WAF: a tela Bloqueios (só leitura) e o bloqueio com aprovação (o botão do alerta, as entradas da Verax e
 * o interruptor do cliente). O selo do alerta é dos alertas (`findings/`).
 */
@Module({
  controllers: [WafBlocksController, WafBlockingController, WafBlockFindingsController],
  providers: [WafBlocksService, WafBlockingService],
})
export class WafBlocksModule {}
