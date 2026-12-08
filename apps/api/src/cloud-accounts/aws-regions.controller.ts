import { Controller, Get, HttpCode, HttpStatus, Param, Post, Req } from '@nestjs/common';
import { type AwsAccountRegions, awsRegionParamSchema } from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { AwsRegionsService } from './aws-regions.service.js';

const accountIdSchema = z.uuid();

/**
 * As regiões da leitura da conta AWS do cliente da sessão (a aba "Regiões"; `packages/shared/src/aws-regions.ts`), com
 * as permissões das fontes em "Fora da leitura": todos leem; administradores tiram uma região inteira da leitura e a
 * devolvem. Toda escrita responde com as regiões já atualizadas, as mesmas da leitura.
 */
@Controller('cloud-accounts')
export class AwsRegionsController {
  constructor(private readonly regions: AwsRegionsService) {}

  /** As regiões que o nó conhece da conta, com a situação de cada uma e quantas fontes ela tem. */
  @Get(':id/aws/regions')
  @RequirePermission('cloud_accounts:read')
  get(@Param('id', { schema: accountIdSchema }) id: string): Promise<AwsAccountRegions> {
    return this.regions.get(id);
  }

  /** Tira a região da leitura: as fontes dela saem da coleta, e a descoberta não a lê até ela voltar. */
  @Post(':id/aws/regions/:region/exclude')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('cloud_accounts:write')
  exclude(
    @Req() request: Request,
    @Param('id', { schema: accountIdSchema }) id: string,
    @Param('region', { schema: awsRegionParamSchema }) region: string,
  ): Promise<AwsAccountRegions> {
    return this.regions.exclude(request.auth as RequestAuth, id, region);
  }

  /** Devolve a região à leitura: as fontes que saíram com ela voltam a partir de hoje, sem histórico. */
  @Post(':id/aws/regions/:region/include')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('cloud_accounts:write')
  include(
    @Param('id', { schema: accountIdSchema }) id: string,
    @Param('region', { schema: awsRegionParamSchema }) region: string,
  ): Promise<AwsAccountRegions> {
    return this.regions.include(id, region);
  }
}
