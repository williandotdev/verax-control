import { HttpStatus, Injectable } from '@nestjs/common';
import {
  type Risk,
  type RiskCategory,
  type RiskComment,
  type RiskCommentCreate,
  type RiskCommentList,
  type RiskCreateParsed,
  type RiskList,
  type RiskStatus,
  type RiskSuggestionList,
  type RiskTreatment,
  type RiskUpdate,
  RISK_COMMENT_LIMIT,
  RISK_LIMIT,
  RISK_SUGGESTION_LIMIT,
  riskLevel,
  suggestRiskFromPosture,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { Prisma } from '../generated/prisma/client.js';
import { PostureService } from '../posture/posture.service.js';

export const riskSelect = {
  id: true,
  title: true,
  description: true,
  category: true,
  probability: true,
  impact: true,
  owner: true,
  treatment: true,
  status: true,
  sourceKind: true,
  sourceRef: true,
  createdAt: true,
  updatedAt: true,
  _count: { select: { comments: true } },
} as const satisfies Prisma.RiskSelect;

type RiskRow = Prisma.RiskGetPayload<{ select: typeof riskSelect }>;

/** A linha em contrato. Os valores de texto já são conferidos pelos CHECKs da tabela. */
export function toRisk(row: RiskRow): Risk {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    category: row.category as RiskCategory,
    probability: row.probability,
    impact: row.impact,
    score: row.probability * row.impact,
    level: riskLevel(row.probability, row.impact),
    owner: row.owner,
    treatment: row.treatment as RiskTreatment,
    status: row.status as RiskStatus,
    source: { kind: row.sourceKind === 'posture' ? 'posture' : 'manual', ref: row.sourceRef },
    commentCount: row._count.comments,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

const NOT_FOUND = 'Risco não encontrado';
/** Quantas reprovações da postura a sugestão lê, no máximo (as críticas e altas das últimas varreduras). */
const SUGGESTION_SCAN_LIMIT = 2000;

/**
 * O mapa de riscos do cliente da sessão. A equipe da Verax registra e edita (`tenants:write`); todos os papéis leem
 * (`posture:read`); quem opera no cliente comenta. Toda escrita vai para a trilha do cliente.
 */
@Injectable()
export class RisksService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    private readonly posture: PostureService,
  ) {}

  /** Do nível mais alto para o mais baixo; os encerrados no fim. */
  async list(): Promise<RiskList> {
    const rows = await this.prisma.scoped().risk.findMany({
      select: riskSelect,
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: RISK_LIMIT,
    });
    const items = rows.map(toRisk).sort((a, b) => {
      const closed = Number(a.status === 'closed') - Number(b.status === 'closed');
      return closed || b.score - a.score || b.impact - a.impact || a.createdAt.localeCompare(b.createdAt);
    });
    return { items };
  }

  async get(id: string): Promise<Risk> {
    return toRisk(await this.find(id));
  }

  async create(auth: RequestAuth, input: RiskCreateParsed): Promise<Risk> {
    const db = this.prisma.scoped();
    if ((await db.risk.count()) >= RISK_LIMIT) {
      throw new ApiError(HttpStatus.CONFLICT, `O mapa chegou ao limite de ${RISK_LIMIT} riscos`);
    }
    let row: RiskRow;
    try {
      row = await db.risk.create({
        data: {
          title: input.title,
          description: input.description,
          category: input.category,
          probability: input.probability,
          impact: input.impact,
          owner: input.owner,
          treatment: input.treatment,
          status: input.status,
          sourceKind: input.postureCheckId ? 'posture' : 'manual',
          sourceRef: input.postureCheckId ?? null,
          // O autor vem da sessão, nunca do corpo.
          createdById: auth.userId,
        } as Prisma.RiskUncheckedCreateInput,
        select: riskSelect,
      });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        throw new ApiError(HttpStatus.CONFLICT, 'Este achado da postura já está no mapa');
      }
      throw error;
    }
    const risk = toRisk(row);
    this.audit.describe({ action: 'risk.create', resourceType: 'risk', resourceId: risk.id, after: risk });
    return risk;
  }

  async update(id: string, input: RiskUpdate): Promise<Risk> {
    const before = toRisk(await this.find(id));
    const after = toRisk(
      await this.prisma.scoped().risk.update({
        where: { id },
        data: {
          title: input.title,
          description: input.description,
          category: input.category,
          probability: input.probability,
          impact: input.impact,
          owner: input.owner,
          treatment: input.treatment,
          status: input.status,
        },
        select: riskSelect,
      }),
    );
    this.audit.describe({ action: 'risk.update', resourceType: 'risk', resourceId: id, before, after });
    return after;
  }

  /** Os comentários do risco, do mais antigo ao mais recente (os últimos 100). */
  async comments(id: string): Promise<RiskCommentList> {
    await this.find(id);
    const rows = await this.prisma.scoped().riskComment.findMany({
      where: { riskId: id },
      select: commentSelect,
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: RISK_COMMENT_LIMIT,
    });
    return { items: rows.reverse().map(toComment) };
  }

  async comment(auth: RequestAuth, id: string, input: RiskCommentCreate): Promise<RiskComment> {
    await this.find(id);
    const row = await this.prisma.scoped().riskComment.create({
      data: { riskId: id, body: input.body, authorId: auth.userId } as Prisma.RiskCommentUncheckedCreateInput,
      select: commentSelect,
    });
    const comment = toComment(row);
    this.audit.describe({
      action: 'risk.comment',
      resourceType: 'risk',
      resourceId: id,
      after: { commentId: comment.id, body: comment.body },
    });
    return comment;
  }

  /**
   * As sugestões de risco a partir da postura: cada checagem crítica ou alta reprovada na última varredura de cada conta
   * AWS, com quantos recursos e contas ela pega. A checagem que já virou risco (pelo `sourceRef`) fica de fora. A Verax
   * confirma, ajustando o que quiser, pelo `POST /v1/risks` com `postureCheckId`.
   */
  async suggestions(): Promise<RiskSuggestionList> {
    const { latest } = await this.posture.latestScans();
    const scanIds = [...latest.values()].map((scan) => scan.id);
    if (scanIds.length === 0) return { items: [] };
    const db = this.prisma.scoped();
    const failures = await db.postureFailure.findMany({
      where: { scanId: { in: scanIds }, severity: { in: ['critical', 'high'] } },
      select: {
        checkId: true,
        title: true,
        severity: true,
        risk: true,
        scan: { select: { accountId: true } },
      },
      orderBy: [{ severity: 'asc' }, { checkId: 'asc' }, { id: 'asc' }],
      take: SUGGESTION_SCAN_LIMIT,
    });
    const groups = new Map<
      string,
      {
        title: string;
        severity: 'critical' | 'high';
        risk: string | null;
        failures: number;
        accounts: Set<string>;
      }
    >();
    for (const failure of failures) {
      const severity = failure.severity === 'critical' ? 'critical' : 'high';
      const group = groups.get(failure.checkId) ?? {
        title: failure.title,
        severity,
        risk: failure.risk,
        failures: 0,
        accounts: new Set<string>(),
      };
      if (severity === 'critical') group.severity = 'critical';
      group.failures += 1;
      group.accounts.add(failure.scan.accountId);
      groups.set(failure.checkId, group);
    }
    const taken = new Set(
      (
        await db.risk.findMany({
          where: { sourceKind: 'posture', sourceRef: { in: [...groups.keys()] } },
          select: { sourceRef: true },
        })
      ).map((row) => row.sourceRef),
    );
    const items = [...groups.entries()]
      .filter(([checkId]) => !taken.has(checkId))
      .sort(
        ([, a], [, b]) =>
          Number(b.severity === 'critical') - Number(a.severity === 'critical') || b.failures - a.failures,
      )
      .slice(0, RISK_SUGGESTION_LIMIT)
      .map(([checkId, group]) =>
        suggestRiskFromPosture({
          checkId,
          title: group.title,
          severity: group.severity,
          failures: group.failures,
          accounts: group.accounts.size,
          risk: group.risk,
        }),
      );
    return { items };
  }

  private async find(id: string): Promise<RiskRow> {
    const row = await this.prisma.scoped().risk.findUnique({ where: { id }, select: riskSelect });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    return row;
  }
}

const commentSelect = {
  id: true,
  body: true,
  createdAt: true,
  author: { select: { name: true, role: true } },
} as const satisfies Prisma.RiskCommentSelect;

function toComment(row: Prisma.RiskCommentGetPayload<{ select: typeof commentSelect }>): RiskComment {
  return {
    id: row.id,
    body: row.body,
    author: row.author.name,
    authorSide: row.author.role === 'admin_verax' ? 'verax' : 'client',
    createdAt: row.createdAt.toISOString(),
  };
}
