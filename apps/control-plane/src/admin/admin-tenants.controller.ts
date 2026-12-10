import { Body, Controller, Get, HttpCode, Param, Post, Req, Res } from '@nestjs/common';
import type { Response } from 'express';
import { forgetLiveSecret } from '../common/logger/sanitize.js';
import type {
  AccessRevealed,
  ContractAmendmentResult,
  DirectTenantCreated,
  DirectTenantPreview,
  EnrollmentCodeIssued,
  PublicSubdomainRecorded,
  PublicSubdomainSuggestion,
  TenantActionResult,
  TenantDetail,
  TenantInstallation,
  TenantList,
} from './admin-tenants.schema.js';
import { AdminTenantsService } from './admin-tenants.service.js';
import { type OwnerRequest, ownerOf } from './owner.guard.js';

/**
 * Os clientes no console do responsável (`/v1/admin/tenants...`, só no `cp-admin`, todas atrás da `OwnerGuard`, que
 * exige a sessão do login próprio, JSON e a mesma origem nas escritas): a lista, o detalhe com a linha do tempo, a
 * cotação de referência, o cadastro de um cliente de contrato direto e as operações do responsável, cada uma com o
 * subdomínio digitado como confirmação: `start`, `resume`, `cancel`, `suspend`, `reactivate`, `delete-now` e
 * `export`. Para o contrato direto com o ambiente na VM do cliente, a leitura do que mandar a ele (`installation`) e o
 * código de instalação de uso único (`enrollment-code`). A revelação única da senha inicial (`reveal-access`), para o
 * responsável copiar e mandar ao cliente. O aditivo de um contrato direto (`amend`): o plano, o volume,
 * onde o ambiente roda (só antes de qualquer instalação) e os valores, com o subdomínio digitado. O registro do
 * subdomínio público (`public-subdomain`), depois de a infraestrutura já atender o endereço novo, e o sorteio de um
 * livre para o cadastro (`public-subdomain/suggestion`).
 */
@Controller('admin/tenants')
export class AdminTenantsController {
  constructor(private readonly service: AdminTenantsService) {}

  @Get()
  list(): Promise<TenantList> {
    return this.service.list();
  }

  @Post('preview')
  @HttpCode(200)
  preview(@Body() body: unknown): Promise<DirectTenantPreview> {
    return this.service.preview(body);
  }

  @Post()
  create(@Body() body: unknown, @Req() req: OwnerRequest): Promise<DirectTenantCreated> {
    return this.service.create(body, ownerOf(req));
  }

  /** O "Gerar" do cadastro: um subdomínio público sorteado e livre agora (antes de `:tenantId`). */
  @Get('public-subdomain/suggestion')
  publicSubdomainSuggestion(): Promise<PublicSubdomainSuggestion> {
    return this.service.publicSubdomainSuggestion();
  }

  @Get(':tenantId')
  detail(@Param('tenantId') tenantId: string): Promise<TenantDetail> {
    return this.service.detail(tenantId);
  }

  /** A versão do nó e o guia para o cliente instalar o ambiente na infraestrutura dele (só leitura). */
  @Get(':tenantId/installation')
  installation(@Param('tenantId') tenantId: string, @Req() req: OwnerRequest): Promise<TenantInstallation> {
    return this.service.installation(tenantId, ownerOf(req));
  }

  /** O código de instalação da VM do cliente, uma vez (a resposta sai com `Cache-Control: private, no-store`). */
  @Post(':tenantId/enrollment-code')
  @HttpCode(200)
  async enrollmentCode(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
    @Res({ passthrough: true }) res: Response,
  ): Promise<EnrollmentCodeIssued> {
    const issued = await this.service.enrollmentCode(id, body, ownerOf(req));
    res.on('close', () => forgetLiveSecret(issued.code));
    return issued;
  }

  /**
   * A revelação única da senha inicial pelo responsável, para copiar e mandar ao cliente (a resposta sai com
   * `Cache-Control: private, no-store`, como toda do console). A senha sai da máscara do logger quando a resposta termina.
   */
  @Post(':tenantId/reveal-access')
  @HttpCode(200)
  async revealAccess(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
    @Res({ passthrough: true }) res: Response,
  ): Promise<AccessRevealed> {
    const revealed = await this.service.revealAccess(id, body, ownerOf(req));
    res.on('close', () => forgetLiveSecret(revealed.password));
    return revealed;
  }

  /** O aditivo do contrato direto (`AdminTenantsService.amend`): grava no Firestore, nada na nuvem. */
  @Post(':tenantId/amend')
  @HttpCode(200)
  amend(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<ContractAmendmentResult> {
    return this.service.amend(id, body, ownerOf(req));
  }

  /**
   * O subdomínio público do cliente (`AdminTenantsService.recordPublicSubdomain`): só registra no plano de controle; a
   * infraestrutura (DNS, túnel, painel, nó) já foi trocada à mão.
   */
  @Post(':tenantId/public-subdomain')
  @HttpCode(200)
  publicSubdomain(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<PublicSubdomainRecorded> {
    return this.service.recordPublicSubdomain(id, body, ownerOf(req));
  }

  @Post(':tenantId/start')
  @HttpCode(200)
  start(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('start', id, body, ownerOf(req));
  }

  @Post(':tenantId/resume')
  @HttpCode(200)
  resume(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('resume', id, body, ownerOf(req));
  }

  @Post(':tenantId/cancel')
  @HttpCode(200)
  cancel(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('cancel', id, body, ownerOf(req));
  }

  @Post(':tenantId/suspend')
  @HttpCode(200)
  suspend(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('suspend', id, body, ownerOf(req));
  }

  @Post(':tenantId/reactivate')
  @HttpCode(200)
  reactivate(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('reactivate', id, body, ownerOf(req));
  }

  @Post(':tenantId/delete-now')
  @HttpCode(200)
  deleteNow(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('delete-now', id, body, ownerOf(req));
  }

  /** O link assinado de um backup: a resposta, como toda do console, sai com `Cache-Control: private, no-store`. */
  @Post(':tenantId/export')
  @HttpCode(200)
  export(
    @Param('tenantId') id: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantActionResult> {
    return this.service.act('export', id, body, ownerOf(req));
  }
}
