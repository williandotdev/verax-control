import { ForbiddenException, Injectable } from '@nestjs/common';
import { canReadDetectionRules, type SharedIntelStatus } from '@verax/shared';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { ManagedListSource } from './managed-list.js';

/** Sem uma chamada aceita pelo plano de controle neste prazo, o nó não está recebendo a proteção compartilhada. */
export const SHARED_INTEL_SYNC_STALE_MS = 24 * 60 * 60 * 1000;

/**
 * A proteção compartilhada para o painel (`GET /v1/shared-intel`): se está ligada neste nó, quantos indicadores valem para
 * o cliente da sessão e quando a lista foi publicada. Nenhum indicador sai daqui, nem de onde veio. Os administradores
 * leem, como as regras de detecção (`canReadDetectionRules`).
 *
 * "Sincroniza" é o que o banco diz (a última chamada aceita pelo plano de controle nas últimas 24 h), sem depender da
 * configuração do worker: a API não a tem.
 */
@Injectable()
export class SharedIntelService {
  private readonly source: ManagedListSource;

  constructor(private readonly prisma: PrismaService) {
    this.source = new ManagedListSource(prisma);
  }

  async status(auth: RequestAuth, now = new Date()): Promise<SharedIntelStatus> {
    if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
    const tenantId = this.prisma.scopeTenantId();
    const row = await this.prisma.controlPlaneSync.findUnique({
      where: { id: 'node' },
      select: { lastSuccessAt: true },
    });
    const syncing =
      row?.lastSuccessAt !== null &&
      row?.lastSuccessAt !== undefined &&
      now.getTime() - row.lastSuccessAt.getTime() < SHARED_INTEL_SYNC_STALE_MS;
    return this.source.status(tenantId, syncing, now);
  }
}
