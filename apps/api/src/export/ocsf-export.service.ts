import { Injectable, Logger } from '@nestjs/common';
import {
  CLOSE_REASONS,
  type CloseReason,
  FINDING_SOURCES,
  type FindingSource,
  findingToOcsf,
  incidentToOcsf,
  OCSF_EXPORT_DEFAULT_DAYS,
  OCSF_EXPORT_PAGE,
  OCSF_INCIDENT_MAX_FINDINGS,
  type OcsfContext,
  type OcsfExportQuery,
  type OcsfExportType,
  type OcsfFindingInput,
  type OcsfIncidentFindingInput,
  type OcsfIncidentInput,
} from '@verax/shared';
import { isVulnerabilityFinding } from '../cases/vulnerability-finding.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { PlanService } from '../plan/plan.service.js';
import { decodeOcsfCursor, encodeOcsfCursor, type OcsfCursor } from './ocsf-cursor.js';

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * As colunas do alerta que a exportação lê: as que o achado já guarda para a tela, nunca o evento bruto (que fica no
 * índice, na conta do cliente) nem a evidência do ALB (amostras). Regra de produto de 04/12/2026.
 */
const findingInfoSelect = {
  id: true,
  logSource: true,
  occurredAt: true,
  lastSeenAt: true,
  createdAt: true,
  updatedAt: true,
  title: true,
  ruleId: true,
  eventName: true,
  mitreTactics: true,
  mitreTechniques: true,
} as const satisfies Prisma.FindingSelect;

const findingExportSelect = {
  ...findingInfoSelect,
  accountId: true,
  severity: true,
  status: true,
  closeReason: true,
  triagedAt: true,
  region: true,
  resource: true,
  actorUser: true,
  actorType: true,
  accessKeyId: true,
  sourceIp: true,
  incidentId: true,
} as const satisfies Prisma.FindingSelect;

const incidentExportSelect = {
  id: true,
  severity: true,
  status: true,
  riskScore: true,
  findingCount: true,
  firstSeenAt: true,
  lastSeenAt: true,
  resolvedAt: true,
  createdAt: true,
  updatedAt: true,
  keys: true,
  accounts: true,
  resources: true,
  mitreTactics: true,
  mitreTechniques: true,
  // Quem confirmou: sem ele (agrupamento automático de antes de 17/11/2026), o registro sai sem veredito.
  createdById: true,
  assignee: { select: { id: true, name: true } },
  // Os primeiros alertas, do mais antigo ao mais recente (a linha do tempo); o total vai no `findingCount`.
  findings: {
    select: findingInfoSelect,
    orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
    take: OCSF_INCIDENT_MAX_FINDINGS,
  },
} as const satisfies Prisma.IncidentSelect;

type FindingExportRow = Prisma.FindingGetPayload<{ select: typeof findingExportSelect }>;
type FindingInfoRow = Prisma.FindingGetPayload<{ select: typeof findingInfoSelect }>;
type IncidentExportRow = Prisma.IncidentGetPayload<{ select: typeof incidentExportSelect }>;

/** Uma página da exportação: as linhas (um registro OCSF em JSON cada), o cursor seguinte e, na primeira, o total. */
export interface OcsfExportPage {
  lines: string[];
  nextCursor: string | null;
  total: number | null;
}

/** O intervalo pedido ou, sem ele, os últimos `OCSF_EXPORT_DEFAULT_DAYS` dias até agora. */
export function exportWindow(
  query: Pick<OcsfExportQuery, 'from' | 'to'>,
  now: Date,
): { from: Date; to: Date } {
  if (query.from !== undefined && query.to !== undefined)
    return { from: new Date(query.from), to: new Date(query.to) };
  return { from: new Date(now.getTime() - OCSF_EXPORT_DEFAULT_DAYS * DAY_MS), to: now };
}

const isFindingSource = (value: string): value is FindingSource =>
  (FINDING_SOURCES as readonly string[]).includes(value);

const closeReasonOf = (value: string | null): CloseReason | null =>
  value !== null && (CLOSE_REASONS as readonly string[]).includes(value) ? (value as CloseReason) : null;

/** Os alertas depois do cursor, na ordem `(occurredAt, id)` crescente. */
function findingsAfter(cursor: OcsfCursor | null): Prisma.FindingWhereInput[] {
  if (cursor === null) return [];
  return [{ OR: [{ occurredAt: { gt: cursor.at } }, { occurredAt: cursor.at, id: { gt: cursor.id } }] }];
}

/** Os incidentes depois do cursor, na ordem `(createdAt, id)` crescente. */
function incidentsAfter(cursor: OcsfCursor | null): Prisma.IncidentWhereInput[] {
  if (cursor === null) return [];
  return [{ OR: [{ createdAt: { gt: cursor.at } }, { createdAt: cursor.at, id: { gt: cursor.id } }] }];
}

/**
 * A exportação em OCSF (`GET /v1/export/ocsf`), sempre do cliente da sessão (`prisma.scoped()`), só leitura. O OCSF é
 * formato de saída (decisão do responsável de 04/12/2026): o banco continua o mesmo, e a conversão é a de
 * `@verax/shared` (`findingToOcsf`, `incidentToOcsf`). A ordem é a da data que não muda (o evento no alerta, a criação
 * no incidente) e o ID: o cursor não pula nem repete os itens que já existiam quando a exportação começou, mesmo com
 * alerta novo chegando. Cada exportação é o retrato do intervalo pela data do evento, no estado atual: a importação
 * periódica precisa sobrepor as janelas (o alerta chega minutos depois do evento) ou reexportar o período para ver o
 * fechamento de um alerta antigo.
 */
@Injectable()
export class OcsfExportService {
  private readonly logger = new Logger(OcsfExportService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly plan: PlanService,
  ) {}

  async page(
    query: OcsfExportQuery,
    panelOrigin: string | undefined,
    now = new Date(),
  ): Promise<OcsfExportPage> {
    const window = exportWindow(query, now);
    // O intervalo não passa do histórico do plano (o mesmo 400 dos filtros das telas).
    await this.plan.assertRangeWithinHistory(window.from.toISOString(), now);
    const cursor = query.cursor === undefined ? null : decodeOcsfCursor(query.type, query.cursor);
    const limit = query.limit ?? OCSF_EXPORT_PAGE[query.type].default;
    const context: OcsfContext = { tenantId: this.prisma.scopeTenantId(), panelOrigin };
    return query.type === 'findings'
      ? this.findings(window, cursor, limit, context)
      : this.incidents(window, cursor, limit, context);
  }

  private async findings(
    window: { from: Date; to: Date },
    cursor: OcsfCursor | null,
    limit: number,
    context: OcsfContext,
  ): Promise<OcsfExportPage> {
    const db = this.prisma.scoped();
    const range: Prisma.FindingWhereInput = { occurredAt: { gte: window.from, lte: window.to } };
    const [rows, total] = await Promise.all([
      db.finding.findMany({
        where: { AND: [range, ...findingsAfter(cursor)] },
        select: findingExportSelect,
        orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
        take: limit + 1,
      }),
      cursor === null ? db.finding.count({ where: range }) : Promise.resolve(null),
    ]);
    const page = rows.slice(0, limit);
    const lines: string[] = [];
    for (const row of page) {
      const input = this.findingInput(row);
      if (input !== null) lines.push(JSON.stringify(findingToOcsf(input, context)));
    }
    return { lines, nextCursor: this.next('findings', rows, limit, (row) => row.occurredAt), total };
  }

  private async incidents(
    window: { from: Date; to: Date },
    cursor: OcsfCursor | null,
    limit: number,
    context: OcsfContext,
  ): Promise<OcsfExportPage> {
    const db = this.prisma.scoped();
    // A atividade do incidente que cruza o intervalo, como na tela Detecções.
    const range: Prisma.IncidentWhereInput = {
      lastSeenAt: { gte: window.from },
      firstSeenAt: { lte: window.to },
    };
    const [rows, total] = await Promise.all([
      db.incident.findMany({
        where: { AND: [range, ...incidentsAfter(cursor)] },
        select: incidentExportSelect,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: limit + 1,
      }),
      cursor === null ? db.incident.count({ where: range }) : Promise.resolve(null),
    ]);
    const lines = rows
      .slice(0, limit)
      .map((row) => JSON.stringify(incidentToOcsf(this.incidentInput(row), context)));
    return { lines, nextCursor: this.next('incidents', rows, limit, (row) => row.createdAt), total };
  }

  /** O cursor da página seguinte, se a consulta trouxe um item a mais que o limite. */
  private next<R extends { id: string }>(
    type: OcsfExportType,
    rows: readonly R[],
    limit: number,
    at: (row: R) => Date,
  ): string | null {
    const last = rows.length > limit ? rows[limit - 1] : undefined;
    return last === undefined ? null : encodeOcsfCursor(type, { at: at(last), id: last.id });
  }

  private findingInfo(row: FindingInfoRow): OcsfIncidentFindingInput | null {
    // O sync só grava fontes conhecidas; uma fora da lista é dado corrompido e fica fora do arquivo (com aviso no log).
    if (!isFindingSource(row.logSource)) {
      this.logger.warn(
        { findingId: row.id },
        'alerta com fonte de log desconhecida ficou fora da exportação OCSF',
      );
      return null;
    }
    return { ...row, logSource: row.logSource };
  }

  private findingInput(row: FindingExportRow): OcsfFindingInput | null {
    const info = this.findingInfo(row);
    if (info === null) return null;
    return {
      ...info,
      triagedAt: row.triagedAt,
      accountId: row.accountId,
      severity: row.severity,
      status: row.status,
      closeReason: closeReasonOf(row.closeReason),
      region: row.region,
      resource: row.resource,
      actorUser: row.actorUser,
      actorType: row.actorType,
      accessKeyId: row.accessKeyId,
      sourceIp: row.sourceIp,
      incidentId: row.incidentId,
      vulnerability: isVulnerabilityFinding(row),
    };
  }

  private incidentInput(row: IncidentExportRow): OcsfIncidentInput {
    const { createdById, ...incident } = row;
    return {
      ...incident,
      confirmed: createdById !== null,
      findings: row.findings.flatMap((finding) => {
        const info = this.findingInfo(finding);
        return info === null ? [] : [info];
      }),
    };
  }
}
