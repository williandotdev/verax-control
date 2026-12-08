import { HttpStatus, Injectable } from '@nestjs/common';
import {
  buildIncidentHistory,
  type IncidentCommentCreate,
  type IncidentEvent,
  type IncidentHistory,
  INCIDENT_HISTORY_MAX,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { incidentEventSelect, recordIncidentEvent, toIncidentEvent } from './incident-events.js';
import { INCIDENT_RESOLVED_CODE } from './incidents.service.js';

const NOT_FOUND = 'Incidente não encontrado';

/**
 * Histórico e comentários do incidente (08/12/2026; o contrato em `@verax/shared`, `incident-history.ts`). Todos leem o
 * histórico; quem opera (`incidents:write`) comenta enquanto o incidente está aberto ou em análise. Tudo pelo escopo do
 * cliente da sessão (o id de outro cliente dá 404), e o comentário auditado na trilha dele.
 */
@Injectable()
export class IncidentHistoryService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  /** O histórico do incidente: os eventos gravados (os mais recentes, até o limite) e o que vem do próprio incidente. */
  async history(id: string): Promise<IncidentHistory> {
    const db = this.prisma.scoped();
    const incident = await db.incident.findUnique({
      where: { id },
      select: {
        id: true,
        status: true,
        createdAt: true,
        resolvedAt: true,
        createdBy: { select: { id: true, name: true } },
        guidanceAt: true,
        guidanceNote: true,
        guidanceBy: { select: { id: true, name: true } },
      },
    });
    if (!incident) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    const rows = await db.incidentEvent.findMany({
      where: { incidentId: id },
      select: incidentEventSelect,
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: INCIDENT_HISTORY_MAX + 1,
    });
    const truncated = rows.length > INCIDENT_HISTORY_MAX;
    const stored = rows.slice(0, INCIDENT_HISTORY_MAX).reverse().map(toIncidentEvent);
    return buildIncidentHistory(
      {
        id: incident.id,
        status: incident.status,
        createdAt: incident.createdAt.toISOString(),
        createdBy: incident.createdBy,
        resolvedAt: incident.resolvedAt?.toISOString() ?? null,
        guidance:
          incident.guidanceAt !== null && incident.guidanceNote !== null
            ? { at: incident.guidanceAt.toISOString(), note: incident.guidanceNote, by: incident.guidanceBy }
            : null,
      },
      stored,
      truncated,
    );
  }

  /**
   * Comenta o incidente (`incident.comment`): quem comenta vem da sessão. O incidente resolvido não recebe comentário
   * (409): o que fecha a história dele é a observação da conclusão; reabra antes. A linha do incidente fica travada até o
   * fim da transação: uma conclusão que chega no meio espera, ou o comentário vê o incidente já resolvido.
   */
  async comment(auth: RequestAuth, id: string, input: IncidentCommentCreate): Promise<IncidentEvent> {
    // `scoped()` recusa a sessão sem cliente (admin_verax sem cliente escolhido) antes de qualquer leitura.
    const db = this.prisma.scoped();
    const tenantId = this.prisma.scopeTenantId();
    await this.prisma.db()
      .$executeRaw`SELECT 1 FROM "Incident" WHERE "id" = ${id}::uuid AND "tenantId" = ${tenantId}::uuid FOR UPDATE`;
    const incident = await db.incident.findUnique({ where: { id }, select: { status: true } });
    if (!incident) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (incident.status === 'resolved') {
      throw new ApiError(
        HttpStatus.CONFLICT,
        'Incidente resolvido não recebe comentário. Reabra o incidente antes.',
        INCIDENT_RESOLVED_CODE,
      );
    }
    const row = await recordIncidentEvent(db, this.prisma.db(), {
      incidentId: id,
      kind: 'comment',
      actorId: auth.userId,
      note: input.body,
    });
    this.audit.describe({
      action: 'incident.comment',
      resourceType: 'incident',
      resourceId: id,
      after: { commentId: row.id },
    });
    return toIncidentEvent(row);
  }
}
