import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import {
  type DetectionList,
  type DetectionListCreate,
  detectionListCreateSchema,
  type DetectionListEntries,
  type DetectionListEntriesAdd,
  detectionListEntriesAddSchema,
  type DetectionListEntriesAddResult,
  type DetectionListEntriesQuery,
  detectionListEntriesQuerySchema,
  type DetectionListList,
  type DetectionListUpdate,
  detectionListUpdateSchema,
  type DetectionRule,
  type DetectionRuleCreate,
  detectionRuleCreateSchema,
  type DetectionRuleList,
  type DetectionRuleUpdate,
  detectionRuleUpdateSchema,
} from '@verax/shared';
import type { Request } from 'express';
import { z } from 'zod';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { DetectionRulesService } from './detection-rules.service.js';

const idSchema = z.uuid();

/**
 * As regras de detecção por cliente (`@verax/shared`, `detection-rules.ts`), no cliente da sessão. Ler: a permissão das
 * contas cloud passa todos os papéis, e o service recusa com 403 quem não administra (`canReadDetectionRules`). Escrever:
 * só a equipe da Verax (`tenants:write`), com o cliente escolhido. Não há permissão nova no `/v1/me`, cuja lista é um
 * enum fechado no painel de antes.
 */
@Controller('detection-rules')
export class DetectionRulesController {
  constructor(private readonly rules: DetectionRulesService) {}

  @Get()
  @RequirePermission('cloud_accounts:read')
  list(@Req() request: Request): Promise<DetectionRuleList> {
    return this.rules.rules(request.auth as RequestAuth);
  }

  @Post()
  @RequirePermission('tenants:write')
  create(
    @Req() request: Request,
    @Body({ schema: detectionRuleCreateSchema }) body: DetectionRuleCreate,
  ): Promise<DetectionRule> {
    return this.rules.createRule(request.auth as RequestAuth, body);
  }

  @Patch(':id')
  @RequirePermission('tenants:write')
  update(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: detectionRuleUpdateSchema }) body: DetectionRuleUpdate,
  ): Promise<DetectionRule> {
    return this.rules.updateRule(request.auth as RequestAuth, id, body);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('tenants:write')
  remove(@Param('id', { schema: idSchema }) id: string): Promise<void> {
    return this.rules.removeRule(id);
  }
}

/** As listas das regras por cliente e os valores delas, com as mesmas permissões das regras. */
@Controller('detection-lists')
export class DetectionListsController {
  constructor(private readonly rules: DetectionRulesService) {}

  @Get()
  @RequirePermission('cloud_accounts:read')
  list(@Req() request: Request): Promise<DetectionListList> {
    return this.rules.lists(request.auth as RequestAuth);
  }

  @Post()
  @RequirePermission('tenants:write')
  create(
    @Req() request: Request,
    @Body({ schema: detectionListCreateSchema }) body: DetectionListCreate,
  ): Promise<DetectionList> {
    return this.rules.createList(request.auth as RequestAuth, body);
  }

  @Patch(':id')
  @RequirePermission('tenants:write')
  update(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: detectionListUpdateSchema }) body: DetectionListUpdate,
  ): Promise<DetectionList> {
    return this.rules.updateList(request.auth as RequestAuth, id, body);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('tenants:write')
  remove(@Param('id', { schema: idSchema }) id: string): Promise<void> {
    return this.rules.removeList(id);
  }

  @Get(':id/entries')
  @RequirePermission('cloud_accounts:read')
  entries(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Query({ schema: detectionListEntriesQuerySchema }) query: DetectionListEntriesQuery,
  ): Promise<DetectionListEntries> {
    return this.rules.entries(request.auth as RequestAuth, id, query);
  }

  /** Inclui valores de uma vez (até 500); o que já está na lista fica como estava. */
  @Post(':id/entries')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('tenants:write')
  addEntries(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Body({ schema: detectionListEntriesAddSchema }) body: DetectionListEntriesAdd,
  ): Promise<DetectionListEntriesAddResult> {
    return this.rules.addEntries(request.auth as RequestAuth, id, body);
  }

  @Delete(':id/entries/:entryId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('tenants:write')
  removeEntry(
    @Req() request: Request,
    @Param('id', { schema: idSchema }) id: string,
    @Param('entryId', { schema: idSchema }) entryId: string,
  ): Promise<void> {
    return this.rules.removeEntry(request.auth as RequestAuth, id, entryId);
  }
}
