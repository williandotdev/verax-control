import { Body, Controller, Get, HttpCode, HttpStatus, Param, Patch, Post, Req } from '@nestjs/common';
import {
  type AccessReview,
  type AccessReviewDecisionInput,
  accessReviewDecisionInputSchema,
  type AccessReviewItem,
  type AccessReviewList,
  type AccessReviewStatusView,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { AccessReviewsService } from './access-reviews.service.js';

const idSchema = z.uuid();

/**
 * Revisão trimestral dos acessos privilegiados do cliente da sessão. Ler: quem administra (`users:read`: o
 * administrador do cliente e a equipe da Verax, que acompanha). Escrever: `users:write`, e o service recusa com 403 quem
 * não é o administrador do cliente. Não há permissão nova no `/v1/me`, cuja lista é um enum fechado no painel de antes.
 */
@Controller('access-reviews')
export class AccessReviewsController {
  constructor(private readonly reviews: AccessReviewsService) {}

  /** Antes de `:id`: a situação (última concluída, vencimento, em andamento), também para o relatório executivo. */
  @Get('status')
  @RequirePermission('users:read')
  status(): Promise<AccessReviewStatusView> {
    return this.reviews.status();
  }

  @Get()
  @RequirePermission('users:read')
  list(): Promise<AccessReviewList> {
    return this.reviews.list();
  }

  @Get(':id')
  @RequirePermission('users:read')
  get(@Param('id', { schema: idSchema }) id: string): Promise<AccessReview> {
    return this.reviews.get(id);
  }

  @Post()
  @RequirePermission('users:write')
  start(@Req() request: Request): Promise<AccessReview> {
    return this.reviews.start(request.auth as RequestAuth);
  }

  @Patch(':id/items/:itemId')
  @RequirePermission('users:write')
  decide(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Param('itemId', { schema: idSchema }) itemId: string,
    @Body({ schema: accessReviewDecisionInputSchema }) body: AccessReviewDecisionInput,
  ): Promise<AccessReviewItem> {
    return this.reviews.decide(request.auth as RequestAuth, id, itemId, body);
  }

  @Post(':id/complete')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('users:write')
  complete(@Req() request: Request, @Param('id', { schema: idSchema }) id: string): Promise<AccessReview> {
    return this.reviews.complete(request.auth as RequestAuth, id);
  }
}
