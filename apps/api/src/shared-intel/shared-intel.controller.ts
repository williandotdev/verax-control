import { Controller, Get, Req } from '@nestjs/common';
import type { SharedIntelStatus } from '@verax/shared';
import type { Request } from 'express';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { SharedIntelService } from './shared-intel.service.js';

/**
 * `GET /v1/shared-intel`: a proteção compartilhada no nó (inteligência compartilhada, `@verax/shared` `shared-intel.ts`),
 * no cliente da sessão. Só leitura: a lista é gerenciada pela Verax e o cliente não a edita. A permissão das contas cloud
 * passa todos os papéis, e o service recusa com 403 quem não administra, como nas regras de detecção.
 */
@Controller('shared-intel')
export class SharedIntelController {
  constructor(private readonly sharedIntel: SharedIntelService) {}

  @Get()
  @RequirePermission('cloud_accounts:read')
  status(@Req() request: Request): Promise<SharedIntelStatus> {
    return this.sharedIntel.status(request.auth as RequestAuth);
  }
}
