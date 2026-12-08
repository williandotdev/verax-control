import { HttpStatus, Injectable } from '@nestjs/common';
import {
  canRemediation,
  type Paginated,
  type RiskAcceptance,
  type RiskAcceptanceCreateParsed,
  type RiskAcceptanceListQuery,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { toPaginated, toPrismaPage } from '../common/http/pagination.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { addValidity } from './remediation-rules.js';
import { acceptanceSelect, activeAcceptanceWhere, toRiskAcceptance } from './risk-acceptance-view.js';

const NOT_FOUND = 'Aceite de risco não encontrado';
const FORBIDDEN = 'Só o administrador do cliente aceita ou revoga um risco';

/**
 * Aceite de risco (08/12/2026): o cliente decide que um risco fica como está, com a justificativa e a validade (6 meses
 * se não informada, no máximo 12). Só o administrador do cliente aceita e revoga; todos os papéis leem, e a Verax vê
 * tudo. Vencido ou revogado, o risco volta a ficar aberto. Revogar não apaga.
 */
@Injectable()
export class RiskAcceptancesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  async list(query: RiskAcceptanceListQuery, now = new Date()): Promise<Paginated<RiskAcceptance>> {
    const where: Prisma.RiskAcceptanceWhereInput = {
      ...(query.kind && { subjectKind: query.kind }),
      ...(query.subjectId && { subjectId: query.subjectId }),
      ...(query.state === 'active' && activeAcceptanceWhere(now)),
      ...(query.state === 'expired' && { expiresAt: { lte: now }, revokedAt: null }),
      ...(query.state === 'revoked' && { revokedAt: { not: null } }),
    };
    const db = this.prisma.scoped();
    const [rows, total] = await Promise.all([
      db.riskAcceptance.findMany({
        where,
        select: acceptanceSelect,
        orderBy: [{ acceptedAt: 'desc' }, { id: 'asc' }],
        ...toPrismaPage(query),
      }),
      db.riskAcceptance.count({ where }),
    ]);
    return toPaginated(
      rows.map((row) => toRiskAcceptance(row, now)),
      total,
      query,
    );
  }

  /** "Aceitar risco de {kind, id}": um aceite em vigor por assunto (409 se já houver). */
  async accept(
    auth: RequestAuth,
    input: RiskAcceptanceCreateParsed,
    now = new Date(),
  ): Promise<RiskAcceptance> {
    this.authorize(auth);
    const db = this.prisma.scoped();
    const current = await db.riskAcceptance.findFirst({
      where: { subjectKind: input.subject.kind, subjectId: input.subject.id, ...activeAcceptanceWhere(now) },
      select: { id: true },
    });
    if (current) throw new ApiError(HttpStatus.CONFLICT, 'Este risco já está aceito');
    const row = await db.riskAcceptance.create({
      data: {
        subjectKind: input.subject.kind,
        subjectId: input.subject.id,
        subjectLabel: input.subject.label,
        justification: input.justification,
        // Quem aceitou vem da sessão, nunca do corpo.
        acceptedById: auth.userId,
        acceptedAt: now,
        expiresAt: addValidity(now, input.validityMonths),
      } as Prisma.RiskAcceptanceUncheckedCreateInput,
      select: acceptanceSelect,
    });
    const acceptance = toRiskAcceptance(row, now);
    this.audit.describe({
      action: 'risk_acceptance.create',
      resourceType: 'risk_acceptance',
      resourceId: row.id,
      after: acceptance,
    });
    return acceptance;
  }

  /** Revoga um aceite em vigor: o risco volta a ficar aberto na hora. */
  async revoke(auth: RequestAuth, id: string, now = new Date()): Promise<RiskAcceptance> {
    this.authorize(auth);
    const db = this.prisma.scoped();
    const before = await db.riskAcceptance.findUnique({ where: { id }, select: acceptanceSelect });
    if (!before) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (toRiskAcceptance(before, now).state !== 'active') {
      throw new ApiError(HttpStatus.CONFLICT, 'Este aceite não está mais em vigor');
    }
    const row = await db.riskAcceptance.update({
      where: { id },
      data: { revokedAt: now, revokedById: auth.userId },
      select: acceptanceSelect,
    });
    const acceptance = toRiskAcceptance(row, now);
    this.audit.describe({
      action: 'risk_acceptance.revoke',
      resourceType: 'risk_acceptance',
      resourceId: id,
      before: toRiskAcceptance(before, now),
      after: acceptance,
    });
    return acceptance;
  }

  private authorize(auth: Pick<RequestAuth, 'role'>): void {
    if (!canRemediation(auth.role, 'acceptRisk')) throw new ApiError(HttpStatus.FORBIDDEN, FORBIDDEN);
  }
}
