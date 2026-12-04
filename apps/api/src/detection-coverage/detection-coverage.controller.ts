import { Body, Controller, Get, Post, Req } from '@nestjs/common';
import {
  type CoverageRequest,
  type CoverageRequestResult,
  coverageRequestSchema,
  type DetectionCoverage,
} from '@verax/shared';
import type { Request } from 'express';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { DetectionCoverageService } from './detection-coverage.service.js';

/**
 * A Cobertura de detecção do cliente da sessão (UC-3): `GET` para todos os papéis (a aba MITRE de Detecções usa a
 * cobertura por tática), com as regras exclusivas e as sugestões só para quem administra; o "Pedir à Verax" só para o
 * administrador do cliente (`cloud_accounts:write`, e o service recusa a equipe da Verax).
 */
@Controller('detection-coverage')
export class DetectionCoverageController {
  constructor(private readonly coverage: DetectionCoverageService) {}

  @Get()
  @RequirePermission('reports:read')
  get(@Req() request: Request): Promise<DetectionCoverage> {
    return this.coverage.coverage(request.auth as RequestAuth);
  }

  @Post('requests')
  @RequirePermission('cloud_accounts:write')
  request(
    @Req() request: Request,
    @Body({ schema: coverageRequestSchema }) body: CoverageRequest,
  ): Promise<CoverageRequestResult> {
    return this.coverage.request(request.auth as RequestAuth, body.key);
  }
}
