import { Body, Controller, Get, HttpCode, HttpStatus, Param, Patch, Post, Query, Req } from '@nestjs/common';
import {
  type Paginated,
  type RemediationAction,
  type RemediationActionCreateParsed,
  remediationActionCreateSchema,
  type RemediationActionDetail,
  type RemediationActionListQuery,
  remediationActionListQuerySchema,
  type RemediationActionUpdate,
  remediationActionUpdateSchema,
  type RemediationAssigneeList,
  type RemediationAssigneeUpdate,
  remediationAssigneeUpdateSchema,
  type RemediationPlan,
  type RemediationPlanQuery,
  remediationPlanQuerySchema,
  type RemediationStatusUpdate,
  remediationStatusUpdateSchema,
  type RemediationSummary,
  type RemediationSummaryQuery,
  remediationSummaryQuerySchema,
  type RiskAcceptance,
  type RiskAcceptanceCreateParsed,
  riskAcceptanceCreateSchema,
  type RiskAcceptanceListQuery,
  riskAcceptanceListQuerySchema,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { RemediationService } from './remediation.service.js';
import { RiskAcceptancesService } from './risk-acceptances.service.js';

const idSchema = z.uuid();

/**
 * Ações de correção (plano de correções, 08/12/2026). Todos os papéis leem (`posture:read`); quem muda o quê, o service
 * confere pelo papel (`REMEDIATION_ROLES`), com 403 para o resto. Não há permissão nova no `/v1/me`, cuja lista é um enum
 * fechado no painel de antes.
 */
@Controller('remediation-actions')
export class RemediationActionsController {
  constructor(private readonly remediation: RemediationService) {}

  @Get()
  @RequirePermission('posture:read')
  list(
    @Req() request: Request,
    @Query({ schema: remediationActionListQuerySchema }) query: RemediationActionListQuery,
  ): Promise<Paginated<RemediationAction>> {
    return this.remediation.list(request.auth as RequestAuth, query);
  }

  /** Quem pode ser responsável (os usuários ativos do cliente). */
  @Get('assignees')
  @RequirePermission('posture:read')
  assignees(): Promise<RemediationAssigneeList> {
    return this.remediation.assignees();
  }

  @Get(':id')
  @RequirePermission('posture:read')
  get(@Param('id', { schema: idSchema }) id: string): Promise<RemediationActionDetail> {
    return this.remediation.get(id);
  }

  /** "Criar ação a partir de {origem}" (só a Verax). */
  @Post()
  @RequirePermission('posture:read')
  create(
    @Req() request: Request,
    @Body({ schema: remediationActionCreateSchema }) body: RemediationActionCreateParsed,
  ): Promise<RemediationAction> {
    return this.remediation.create(request.auth as RequestAuth, body);
  }

  /** Texto, prioridade, prazo e mês (só a Verax). */
  @Patch(':id')
  @RequirePermission('posture:read')
  update(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: remediationActionUpdateSchema }) body: RemediationActionUpdate,
  ): Promise<RemediationAction> {
    return this.remediation.update(request.auth as RequestAuth, id, body);
  }

  /** O responsável (administrador do cliente). */
  @Post(':id/assignee')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('posture:read')
  assign(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: remediationAssigneeUpdateSchema }) body: RemediationAssigneeUpdate,
  ): Promise<RemediationAction> {
    return this.remediation.setAssignee(request.auth as RequestAuth, id, body);
  }

  /** O status (administrador do cliente; analista nas dele; a Verax cancela ou reabre a cancelada). */
  @Post(':id/status')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('posture:read')
  status(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: remediationStatusUpdateSchema }) body: RemediationStatusUpdate,
  ): Promise<RemediationAction> {
    return this.remediation.setStatus(request.auth as RequestAuth, id, body);
  }
}

/** O plano de 12 meses e o resumo do mês (relatório executivo). Todos os papéis leem. */
@Controller()
export class RemediationPlanController {
  constructor(private readonly remediation: RemediationService) {}

  @Get('remediation-plan')
  @RequirePermission('posture:read')
  plan(@Query({ schema: remediationPlanQuerySchema }) query: RemediationPlanQuery): Promise<RemediationPlan> {
    return this.remediation.plan(query);
  }

  /** "Resumo do mês": feitas, atrasadas, próximas e aceites em vigor. */
  @Get('remediation-summary')
  @RequirePermission('posture:read')
  summary(
    @Query({ schema: remediationSummaryQuerySchema }) query: RemediationSummaryQuery,
  ): Promise<RemediationSummary> {
    return this.remediation.summary(query);
  }
}

/** Aceites de risco. Todos os papéis leem; só o administrador do cliente aceita e revoga (conferido no service). */
@Controller('risk-acceptances')
export class RiskAcceptancesController {
  constructor(private readonly acceptances: RiskAcceptancesService) {}

  @Get()
  @RequirePermission('posture:read')
  list(
    @Query({ schema: riskAcceptanceListQuerySchema }) query: RiskAcceptanceListQuery,
  ): Promise<Paginated<RiskAcceptance>> {
    return this.acceptances.list(query);
  }

  /** "Aceitar risco de {kind, id}". */
  @Post()
  @RequirePermission('posture:read')
  accept(
    @Req() request: Request,
    @Body({ schema: riskAcceptanceCreateSchema }) body: RiskAcceptanceCreateParsed,
  ): Promise<RiskAcceptance> {
    return this.acceptances.accept(request.auth as RequestAuth, body);
  }

  @Post(':id/revoke')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('posture:read')
  revoke(@Req() request: Request, @Param('id', { schema: idSchema }) id: string): Promise<RiskAcceptance> {
    return this.acceptances.revoke(request.auth as RequestAuth, id);
  }
}
