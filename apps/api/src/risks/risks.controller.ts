import { Body, Controller, Get, Param, Patch, Post, Req } from '@nestjs/common';
import {
  type MaturityAssessment,
  type MaturityAssessmentCreate,
  maturityAssessmentCreateSchema,
  type MaturityHistory,
  type Risk,
  type RiskComment,
  type RiskCommentCreate,
  riskCommentCreateSchema,
  type RiskCommentList,
  type RiskCreateParsed,
  riskCreateSchema,
  type RiskList,
  type RiskMapSummary,
  type RiskReview,
  type RiskReviewCreate,
  riskReviewCreateSchema,
  type RiskReviewList,
  type RiskSuggestionList,
  type RiskUpdate,
  riskUpdateSchema,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { MaturityService } from './maturity.service.js';
import { RiskMapSummaryService } from './risk-map-summary.service.js';
import { RiskReviewsService } from './risk-reviews.service.js';
import { RisksService } from './risks.service.js';

const riskIdSchema = z.uuid();

/*
 * Permissões: nenhuma nova, de propósito. Uma permissão nova iria no `/v1/me`, que o painel de antes recusaria inteiro
 * (o mesmo cuidado de Bloqueios e de Casos de uso). Todos os papéis leem com `posture:read` (o mapa de riscos é da
 * mesma família da postura); só a equipe da Verax escreve, com `tenants:write`; quem opera no cliente (administradores e
 * analistas) comenta, com `incidents:write`.
 */

/** O mapa de riscos do cliente da sessão. */
@Controller('risks')
export class RisksController {
  constructor(private readonly risks: RisksService) {}

  @Get()
  @RequirePermission('posture:read')
  list(): Promise<RiskList> {
    return this.risks.list();
  }

  /** Antes de `:id`: os achados críticos e altos da postura que ainda não viraram risco. Só a Verax confirma. */
  @Get('suggestions')
  @RequirePermission('tenants:write')
  suggestions(): Promise<RiskSuggestionList> {
    return this.risks.suggestions();
  }

  @Get(':id')
  @RequirePermission('posture:read')
  get(@Param('id', { schema: riskIdSchema }) id: string): Promise<Risk> {
    return this.risks.get(id);
  }

  @Post()
  @RequirePermission('tenants:write')
  create(@Req() request: Request, @Body({ schema: riskCreateSchema }) body: RiskCreateParsed): Promise<Risk> {
    return this.risks.create(request.auth as RequestAuth, body);
  }

  @Patch(':id')
  @RequirePermission('tenants:write')
  update(
    @Param('id', { schema: riskIdSchema }) id: string,
    @Body({ schema: riskUpdateSchema }) body: RiskUpdate,
  ): Promise<Risk> {
    return this.risks.update(id, body);
  }

  @Get(':id/comments')
  @RequirePermission('posture:read')
  comments(@Param('id', { schema: riskIdSchema }) id: string): Promise<RiskCommentList> {
    return this.risks.comments(id);
  }

  @Post(':id/comments')
  @RequirePermission('incidents:write')
  comment(
    @Req() request: Request,
    @Param('id', { schema: riskIdSchema }) id: string,
    @Body({ schema: riskCommentCreateSchema }) body: RiskCommentCreate,
  ): Promise<RiskComment> {
    return this.risks.comment(request.auth as RequestAuth, id, body);
  }
}

/** A revisão trimestral do mapa de riscos. */
@Controller('risk-reviews')
export class RiskReviewsController {
  constructor(private readonly reviews: RiskReviewsService) {}

  @Get()
  @RequirePermission('posture:read')
  list(): Promise<RiskReviewList> {
    return this.reviews.list();
  }

  @Post()
  @RequirePermission('tenants:write')
  create(
    @Req() request: Request,
    @Body({ schema: riskReviewCreateSchema }) body: RiskReviewCreate,
  ): Promise<RiskReview> {
    return this.reviews.create(request.auth as RequestAuth, body);
  }
}

/** O resumo para o relatório executivo mensal. */
@Controller('risk-map')
export class RiskMapController {
  constructor(private readonly summaries: RiskMapSummaryService) {}

  @Get('summary')
  @RequirePermission('posture:read')
  summary(): Promise<RiskMapSummary> {
    return this.summaries.summary();
  }
}

/** O diagnóstico de maturidade (NIST CSF 2.0): o inicial e as reavaliações. */
@Controller('maturity-assessments')
export class MaturityController {
  constructor(private readonly maturity: MaturityService) {}

  @Get()
  @RequirePermission('posture:read')
  list(): Promise<MaturityHistory> {
    return this.maturity.list();
  }

  @Post()
  @RequirePermission('tenants:write')
  create(
    @Req() request: Request,
    @Body({ schema: maturityAssessmentCreateSchema }) body: MaturityAssessmentCreate,
  ): Promise<MaturityAssessment> {
    return this.maturity.create(request.auth as RequestAuth, body);
  }
}
