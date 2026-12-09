import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Put, Req } from '@nestjs/common';
import { type OwnerRequest, ownerOf } from '../admin/owner.guard.js';
import { type AiKeyView, AdminDetectionAiService, type TenantAiView } from './admin-detection-ai.service.js';

/**
 * A IA nos casos de uso no console do responsável (o `OwnerGuard` global do cp-admin protege todas):
 * - `GET /v1/admin/ai`, `PUT /v1/admin/ai/key` e `DELETE /v1/admin/ai/key`: a chave da API (a resposta só traz os
 *   últimos 4 caracteres);
 * - `GET` e `PUT /v1/admin/tenants/:tenantId/ai`: ligada para o cliente, o limite do mês e o gasto até agora.
 */
@Controller('admin')
export class AdminDetectionAiController {
  constructor(private readonly service: AdminDetectionAiService) {}

  @Get('ai')
  key(): Promise<AiKeyView> {
    return this.service.keyView();
  }

  @Put('ai/key')
  setKey(@Body() body: unknown, @Req() req: OwnerRequest): Promise<AiKeyView> {
    return this.service.setKey(body, ownerOf(req));
  }

  @Delete('ai/key')
  @HttpCode(HttpStatus.NO_CONTENT)
  async removeKey(@Req() req: OwnerRequest): Promise<void> {
    await this.service.removeKey(ownerOf(req));
  }

  @Get('tenants/:tenantId/ai')
  tenant(@Param('tenantId') tenantId: string): Promise<TenantAiView> {
    return this.service.tenantView(tenantId);
  }

  @Put('tenants/:tenantId/ai')
  setTenant(
    @Param('tenantId') tenantId: string,
    @Body() body: unknown,
    @Req() req: OwnerRequest,
  ): Promise<TenantAiView> {
    return this.service.setTenant(tenantId, body, ownerOf(req));
  }
}
