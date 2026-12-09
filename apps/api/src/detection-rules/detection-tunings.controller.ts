import { Body, Controller, Get, Param, Put, Req } from '@nestjs/common';
import {
  type DetectionTuningList,
  type DetectionTuningScenario,
  detectionTuningScenarioSchema,
  type DetectionTuningStored,
  type DetectionTuningWafSignal,
  type DetectionTuningWrite,
  detectionTuningWriteSchema,
} from '@verax/shared';
import type { Request } from 'express';
import { RequirePermission } from '../auth/decorators.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { DetectionTuningsService } from './detection-tunings.service.js';

/**
 * Os parâmetros dos casos de uso do padrão da Verax no cliente da sessão (`@verax/shared` `detection-tuning.ts`). Ler: a
 * permissão das contas cloud passa todos os papéis, e o service recusa com 403 quem não administra. Implementar e mudar:
 * os administradores (`cloud_accounts:write`), e o service confere o papel (`canWriteDetectionRules`). O painel de antes
 * não chama estas rotas; o painel novo, num nó de antes, recebe 404 e mostra o caso sem os parâmetros. O sinal do WAF da
 * 990406 (`GET :scenarioId/waf-signal`, desde 09/12/2026) é à parte pelo mesmo motivo: o painel novo, num nó sem ela, não
 * mostra o campo do cabeçalho do visitante.
 */
@Controller('detection-tunings')
export class DetectionTuningsController {
  constructor(private readonly tunings: DetectionTuningsService) {}

  @Get()
  @RequirePermission('cloud_accounts:read')
  list(@Req() request: Request): Promise<DetectionTuningList> {
    return this.tunings.list(request.auth as RequestAuth);
  }

  @Get(':scenarioId/waf-signal')
  @RequirePermission('cloud_accounts:read')
  wafSignal(
    @Req() request: Request,
    @Param('scenarioId', { schema: detectionTuningScenarioSchema }) scenarioId: DetectionTuningScenario,
  ): Promise<DetectionTuningWafSignal> {
    return this.tunings.wafSignal(request.auth as RequestAuth, scenarioId);
  }

  @Put(':scenarioId')
  @RequirePermission('cloud_accounts:write')
  write(
    @Req() request: Request,
    @Param('scenarioId', { schema: detectionTuningScenarioSchema }) scenarioId: DetectionTuningScenario,
    @Body({ schema: detectionTuningWriteSchema }) body: DetectionTuningWrite,
  ): Promise<DetectionTuningStored> {
    return this.tunings.write(request.auth as RequestAuth, scenarioId, body);
  }
}
