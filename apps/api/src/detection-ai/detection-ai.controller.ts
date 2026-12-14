import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import { type DetectionAiChatBody, type DetectionAiStatus, detectionAiChatBodySchema } from '@verax/shared';
import type { Request, Response } from 'express';
import { RequirePermission } from '../auth/decorators.js';
import { CasesVisibleGuard } from '../cases/cases.guard.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { DetectionAiService } from './detection-ai.service.js';
import { TriageAiService } from './triage-ai.service.js';

/**
 * A conversa com a IA na tela "Casos de uso" (`/v1/detection-ai`). Os mesmos papéis que veem a tela (os administradores
 * do cliente e da Verax; `cloud_accounts:read` na rota, `canReadDetectionRules` no service). A conversa é uma escrita
 * para o CSRF e a trilha (quem conversou, sem o conteúdo); a resposta é um fluxo NDJSON que sai depois do commit, sem
 * tocar no banco. O nó de antes responde 404 às duas rotas, e o painel fica sem a barra.
 */
@Controller('detection-ai')
export class DetectionAiController {
  constructor(private readonly ai: DetectionAiService) {}

  @Get('status')
  @RequirePermission('cloud_accounts:read')
  @Header('Cache-Control', 'no-store')
  status(@Req() request: Request): Promise<DetectionAiStatus> {
    return this.ai.status(request.auth as RequestAuth);
  }

  @Post('chat')
  @RequirePermission('cloud_accounts:read')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Header('X-Accel-Buffering', 'no')
  async chat(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Body({ schema: detectionAiChatBodySchema }) body: DetectionAiChatBody,
  ): Promise<StreamableFile> {
    // A pessoa fechou a tela (a conexão caiu antes do fim): a chamada ao plano de controle para (o que a IA já gastou
    // conta lá). Depois do fim, o `close` não muda nada.
    const gone = new AbortController();
    response.once('close', () => gone.abort());
    const stream = await this.ai.chat(request.auth as RequestAuth, body, gone.signal);
    return new StreamableFile(stream, { type: 'application/x-ndjson; charset=utf-8' });
  }
}

/**
 * A triagem com IA na tela Casos (`/v1/detection-ai/triage`): os papéis que fazem triagem (`findings:triage`: cada
 * análise gasta do limite do mês da IA do cliente, e só quem trata aproveita as sugestões), com os casos visíveis para quem
 * vê (`CasesVisibleGuard`: com eles desligados, 404 como a rota que não existe). O status diz se a barra aparece e se
 * quem vê pode aplicar as propostas; a triagem é uma escrita para o CSRF e a trilha (quem pediu e o tamanho do pedido,
 * sem o conteúdo), e a resposta é um fluxo NDJSON que sai depois do commit, sem tocar no banco. O nó de antes responde
 * 404 às duas rotas, e o painel fica sem a barra.
 */
@Controller('detection-ai/triage')
@UseGuards(CasesVisibleGuard)
export class TriageAiController {
  constructor(private readonly triage: TriageAiService) {}

  @Get('status')
  @RequirePermission('findings:triage')
  @Header('Cache-Control', 'no-store')
  status(@Req() request: Request): Promise<DetectionAiStatus> {
    return this.triage.status(request.auth as RequestAuth);
  }

  @Post()
  @RequirePermission('findings:triage')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Header('X-Accel-Buffering', 'no')
  async start(
    @Res({ passthrough: true }) response: Response,
    @Body({ schema: detectionAiChatBodySchema }) body: DetectionAiChatBody,
  ): Promise<StreamableFile> {
    // A pessoa fechou a tela: a chamada ao plano de controle para (o que a IA já gastou conta lá).
    const gone = new AbortController();
    response.once('close', () => gone.abort());
    const stream = await this.triage.triage(body, gone.signal);
    return new StreamableFile(stream, { type: 'application/x-ndjson; charset=utf-8' });
  }
}
