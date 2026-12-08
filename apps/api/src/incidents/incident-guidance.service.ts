import { HttpStatus, Injectable } from '@nestjs/common';
import {
  type AwaitingGuidance,
  type CriticalGuidanceSummary,
  type CriticalGuidanceSummaryQuery,
  type IncidentGuidanceCreate,
  type IncidentGuidanceItem,
  type IncidentGuidanceList,
  MAX_GUIDANCE_IDS,
  summarizeCriticalGuidance,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { requestContext } from '../common/context/request-context.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { incidentSelect, toIncident } from './incidents.service.js';

const NOT_FOUND = 'Incidente não encontrado';

/** Códigos (409) das recusas de "Registrar orientação". */
export const INCIDENT_NO_GUIDANCE_DEADLINE_CODE = 'INCIDENT_NO_GUIDANCE_DEADLINE';
export const INCIDENT_GUIDANCE_DONE_CODE = 'INCIDENT_GUIDANCE_DONE';

const guidanceSelect = {
  id: true,
  criticalSince: true,
  guidanceDueAt: true,
  guidanceAt: true,
  guidanceNote: true,
  guidanceBy: { select: { id: true, name: true } },
} as const satisfies Prisma.IncidentSelect;

type GuidanceRow = Prisma.IncidentGetPayload<{ select: typeof guidanceSelect }>;

/** O prazo do incidente que já ficou crítico; `null` no que não tem (a checagem do banco anda com as duas colunas). */
function toGuidanceItem(row: GuidanceRow): IncidentGuidanceItem | null {
  if (row.criticalSince === null || row.guidanceDueAt === null) return null;
  return {
    incidentId: row.id,
    startedAt: row.criticalSince.toISOString(),
    dueAt: row.guidanceDueAt.toISOString(),
    doneAt: row.guidanceAt?.toISOString() ?? null,
    note: row.guidanceNote,
    by: row.guidanceBy,
  };
}

/**
 * Prazo de orientação do incidente crítico (08/12/2026; regra em `@verax/shared`, `incident-guidance.ts`). O relógio
 * começa no `incident-summary-store.ts` (e ao confirmar já crítico, no `IncidentsService`); aqui ficam a leitura (os
 * prazos de uma página, a fila da Verax e o resumo do período) e "Registrar orientação". Tudo pelo escopo do cliente da
 * sessão, e a escrita auditada na trilha dele.
 */
@Injectable()
export class IncidentGuidanceService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  /** Os prazos dos incidentes dados, do cliente da sessão (os de outro cliente e os sem prazo não vêm). */
  async list(ids: readonly string[]): Promise<IncidentGuidanceList> {
    const rows = await this.prisma.scoped().incident.findMany({
      where: { id: { in: [...ids] }, guidanceDueAt: { not: null } },
      select: guidanceSelect,
      take: MAX_GUIDANCE_IDS,
    });
    return { items: rows.flatMap((row) => toGuidanceItem(row) ?? []) };
  }

  /** A fila da Verax: com prazo, sem orientação e não resolvidos, do prazo mais próximo ao mais distante. */
  async awaiting(): Promise<AwaitingGuidance> {
    const where: Prisma.IncidentWhereInput = {
      guidanceDueAt: { not: null },
      guidanceAt: null,
      status: { not: 'resolved' },
    };
    const db = this.prisma.scoped();
    const [rows, total] = await Promise.all([
      db.incident.findMany({
        where,
        select: { ...incidentSelect, ...guidanceSelect },
        orderBy: [{ guidanceDueAt: 'asc' }, { id: 'asc' }],
        take: MAX_GUIDANCE_IDS,
      }),
      db.incident.count({ where }),
    ]);
    return {
      items: rows.flatMap((row) => {
        const guidance = toGuidanceItem(row);
        return guidance === null ? [] : [{ incident: toIncident(row), guidance }];
      }),
      total,
    };
  }

  /**
   * "Registrar orientação" (`incident.guidance`): a equipe da Verax registra a orientação ao cliente no incidente que tem
   * prazo, e o relógio para. Uma vez só; o texto fica visível ao cliente e vai para a trilha de auditoria do cliente. Vale
   * também no incidente já resolvido (a orientação continua devida).
   */
  async register(
    auth: RequestAuth,
    id: string,
    input: IncidentGuidanceCreate,
    now: Date = new Date(),
  ): Promise<IncidentGuidanceItem> {
    // `scoped()` recusa a sessão sem cliente (admin_verax sem cliente escolhido) antes de qualquer leitura.
    const db = this.prisma.scoped();
    const tenantId = requestContext.getStore()?.auth?.scopeTenantId;
    if (!tenantId) {
      throw new ApiError(HttpStatus.CONFLICT, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
    }
    // A linha travada até o fim da transação da requisição: dois registros ao mesmo tempo não passam os dois.
    await this.prisma.db()
      .$executeRaw`SELECT 1 FROM "Incident" WHERE "id" = ${id}::uuid AND "tenantId" = ${tenantId}::uuid FOR UPDATE`;
    const before = await db.incident.findUnique({
      where: { id },
      select: { guidanceDueAt: true, guidanceAt: true },
    });
    if (!before) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (before.guidanceDueAt === null) {
      throw new ApiError(
        HttpStatus.CONFLICT,
        'Só o incidente crítico tem prazo de orientação.',
        INCIDENT_NO_GUIDANCE_DEADLINE_CODE,
      );
    }
    if (before.guidanceAt !== null) {
      throw new ApiError(
        HttpStatus.CONFLICT,
        'A orientação deste incidente já foi registrada.',
        INCIDENT_GUIDANCE_DONE_CODE,
      );
    }
    const row = await db.incident.update({
      where: { id },
      data: { guidanceAt: now, guidanceNote: input.note, guidanceById: auth.userId },
      select: guidanceSelect,
    });
    const dueAt = before.guidanceDueAt.toISOString();
    this.audit.describe({
      action: 'incident.guidance',
      resourceType: 'incident',
      resourceId: id,
      before: { guidanceAt: null, guidanceDueAt: dueAt },
      after: {
        guidanceAt: now.toISOString(),
        guidanceDueAt: dueAt,
        onTime: now.getTime() <= before.guidanceDueAt.getTime(),
        note: input.note,
      },
    });
    const item = toGuidanceItem(row);
    if (item === null) throw new RangeError('incidente sem prazo depois do registro');
    return item;
  }

  /**
   * Prazo dos críticos no período (para o relatório executivo mensal): os incidentes do cliente da sessão cujo relógio
   * começou em `[from, to)`, com total, cumpridos, atrasados, em andamento e o tempo útil médio até a orientação.
   */
  async summary(
    query: CriticalGuidanceSummaryQuery,
    now: Date = new Date(),
  ): Promise<CriticalGuidanceSummary> {
    const rows = await this.prisma.scoped().incident.findMany({
      where: { criticalSince: { gte: new Date(query.from), lt: new Date(query.to) } },
      select: guidanceSelect,
    });
    return summarizeCriticalGuidance(
      rows.flatMap((row) => toGuidanceItem(row) ?? []),
      query,
      now,
    );
  }
}
