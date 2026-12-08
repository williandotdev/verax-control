import { Controller, Get } from '@nestjs/common';
import type { PostureAcceptances } from '@verax/shared';
import { RequirePermission } from '../auth/decorators.js';
import { PostureAcceptancesService } from './posture-acceptances.service.js';

/**
 * Os achados da postura aceitos, na última varredura de cada conta: a tela Postura tira os aceitos das pendências e
 * mostra "aceito até …". Rota à parte da postura (o contrato dela é estrito no painel de antes).
 */
@Controller('risk-acceptances/posture')
export class PostureAcceptancesController {
  constructor(private readonly acceptances: PostureAcceptancesService) {}

  @Get()
  @RequirePermission('posture:read')
  summary(): Promise<PostureAcceptances> {
    return this.acceptances.summary();
  }
}
