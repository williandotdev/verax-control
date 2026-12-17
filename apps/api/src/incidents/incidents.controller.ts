import {
  Body,
  Controller,
  Delete,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import {
  type Author,
  type AwaitingGuidance,
  type CriticalGuidanceSummary,
  type CriticalGuidanceSummaryQuery,
  criticalGuidanceSummaryQuerySchema,
  GUIDANCE_PERMISSION,
  type Incident,
  type IncidentAttach,
  incidentAttachSchema,
  type IncidentCommentCreate,
  incidentCommentCreateSchema,
  type IncidentCreate,
  incidentCreateSchema,
  type IncidentDetail,
  type IncidentEvent,
  type IncidentExport,
  type IncidentGuidanceCreate,
  incidentGuidanceCreateSchema,
  type IncidentGuidanceItem,
  type IncidentGuidanceList,
  type IncidentGuidanceListQuery,
  incidentGuidanceListQuerySchema,
  type IncidentHistory,
  type IncidentListQuery,
  incidentListQuerySchema,
  type IncidentUpdate,
  incidentUpdateSchema,
  type Paginated,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { IncidentExportService } from './incident-export.service.js';
import { IncidentGuidanceService } from './incident-guidance.service.js';
import { IncidentHistoryService } from './incident-history.service.js';
import { IncidentsService } from './incidents.service.js';

const incidentIdSchema = z.uuid();

/**
 * Incidentes do cliente da sessão (T5.7; decisão de 17/11/2026). Todos leem; quem opera (`incidents:write`) confirma
 * incidentes promovendo alertas, anexa e remove alertas, muda o status e o responsável (concluir pede a observação) e
 * comenta. O histórico (08/12/2026) e, no incidente crítico, o prazo de orientação de 4 horas úteis têm rotas próprias:
 * todos leem; a orientação, só a equipe da Verax registra. A exportação (17/12/2026) também: quem lê o incidente exporta.
 */
@Controller('incidents')
export class IncidentsController {
  constructor(
    private readonly incidents: IncidentsService,
    private readonly guidance: IncidentGuidanceService,
    private readonly history: IncidentHistoryService,
    private readonly exporter: IncidentExportService,
  ) {}

  /** Promove alertas a um incidente novo. */
  @Post()
  @RequirePermission('incidents:write')
  create(
    @Req() request: Request,
    @Body({ schema: incidentCreateSchema }) body: IncidentCreate,
  ): Promise<IncidentDetail> {
    return this.incidents.create(request.auth as RequestAuth, body);
  }

  @Get()
  @RequirePermission('incidents:read')
  list(@Query({ schema: incidentListQuerySchema }) query: IncidentListQuery): Promise<Paginated<Incident>> {
    return this.incidents.list(query);
  }

  // Antes de `:id`, para "assignees" não ser lido como id.
  @Get('assignees')
  @RequirePermission('incidents:read')
  assignees(@Req() request: Request): Promise<{ items: Author[] }> {
    return this.incidents.assignees(request.auth as RequestAuth);
  }

  // As rotas do prazo de orientação vêm antes de `:id`, para "guidance" não ser lido como id.

  /** Os prazos de orientação dos incidentes dados (uma página da lista, ou o detalhe). */
  @Get('guidance')
  @RequirePermission('incidents:read')
  guidanceList(
    @Query({ schema: incidentGuidanceListQuerySchema }) query: IncidentGuidanceListQuery,
  ): Promise<IncidentGuidanceList> {
    return this.guidance.list(query.ids);
  }

  /** Os críticos aguardando a orientação, pelo prazo (a fila da Verax). */
  @Get('guidance/awaiting')
  @RequirePermission('incidents:read')
  guidanceAwaiting(): Promise<AwaitingGuidance> {
    return this.guidance.awaiting();
  }

  /** Prazo dos críticos no período: total, cumpridos, atrasados e tempo médio (o relatório executivo mensal). */
  @Get('guidance-summary')
  @RequirePermission('incidents:read')
  guidanceSummary(
    @Query({ schema: criticalGuidanceSummaryQuerySchema }) query: CriticalGuidanceSummaryQuery,
  ): Promise<CriticalGuidanceSummary> {
    return this.guidance.summary(query);
  }

  @Get(':id')
  @RequirePermission('incidents:read')
  get(@Param('id', { schema: incidentIdSchema }) id: string): Promise<IncidentDetail> {
    return this.incidents.get(id);
  }

  /** O histórico do incidente: o que aconteceu nele, quem fez e quando, com os comentários. */
  @Get(':id/history')
  @RequirePermission('incidents:read')
  historyOf(@Param('id', { schema: incidentIdSchema }) id: string): Promise<IncidentHistory> {
    return this.history.history(id);
  }

  /**
   * Tudo o que o nó sabe do incidente num documento (o "Exportar PDF" e o "Exportar JSON" do painel), com cada alerta
   * detalhado. Sem cache: é dado do cliente.
   */
  @Get(':id/export')
  @RequirePermission('incidents:read')
  @Header('Cache-Control', 'no-store')
  exportOf(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
  ): Promise<IncidentExport> {
    return this.exporter.export(request.auth as RequestAuth, id);
  }

  /** Status e responsável. Concluir (status `resolved`) pede a observação (`note`). */
  @Patch(':id')
  @RequirePermission('incidents:write')
  update(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
    @Body({ schema: incidentUpdateSchema }) body: IncidentUpdate,
  ): Promise<IncidentDetail> {
    return this.incidents.update(request.auth as RequestAuth, id, body);
  }

  /** "Registrar orientação": a equipe da Verax orienta o cliente no incidente crítico, e o relógio do prazo para. */
  @Post(':id/guidance')
  @HttpCode(HttpStatus.OK)
  @RequirePermission(GUIDANCE_PERMISSION)
  registerGuidance(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
    @Body({ schema: incidentGuidanceCreateSchema }) body: IncidentGuidanceCreate,
  ): Promise<IncidentGuidanceItem> {
    return this.guidance.register(request.auth as RequestAuth, id, body);
  }

  /** Comenta o incidente aberto ou em análise; o comentário entra no histórico. */
  @Post(':id/comments')
  @RequirePermission('incidents:write')
  comment(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
    @Body({ schema: incidentCommentCreateSchema }) body: IncidentCommentCreate,
  ): Promise<IncidentEvent> {
    return this.history.comment(request.auth as RequestAuth, id, body);
  }

  /** Anexa alertas a um incidente que não está resolvido. */
  @Post(':id/findings')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('incidents:write')
  attach(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
    @Body({ schema: incidentAttachSchema }) body: IncidentAttach,
  ): Promise<IncidentDetail> {
    return this.incidents.attach(request.auth as RequestAuth, id, body);
  }

  /** Tira um alerta do incidente; ele volta à fila de validação. O último alerta não sai. */
  @Delete(':id/findings/:findingId')
  @RequirePermission('incidents:write')
  detach(
    @Req() request: Request,
    @Param('id', { schema: incidentIdSchema }) id: string,
    @Param('findingId', { schema: incidentIdSchema }) findingId: string,
  ): Promise<IncidentDetail> {
    return this.incidents.detach(request.auth as RequestAuth, id, findingId);
  }
}
