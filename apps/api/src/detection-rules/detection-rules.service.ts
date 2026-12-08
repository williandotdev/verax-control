import { ForbiddenException, HttpStatus, Injectable } from '@nestjs/common';
import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_LIST_ENTRIES_LIMIT,
  DETECTION_LISTS_LIMIT,
  DETECTION_OBSERVE_DEFAULT_HOURS,
  DETECTION_RULE_SPEC_SCHEMAS,
  DETECTION_RULES_LIMIT,
  type DetectionErrorCode,
  type DetectionList,
  type DetectionListCreate,
  type DetectionListEntries,
  type DetectionListEntriesAdd,
  type DetectionListEntriesAddResult,
  type DetectionListEntriesQuery,
  type DetectionListKind,
  type DetectionListList,
  type DetectionListUpdate,
  type DetectionRule,
  type DetectionRuleCreate,
  type DetectionRuleKind,
  type DetectionRuleList,
  type DetectionRuleMode,
  type DetectionRuleSpec,
  type DetectionRuleUpdate,
  detectionRuleSchema,
  detectionListFits,
  detectionSpecLists,
  isDetectionEntryExpiryValid,
  isDetectionRuleObserving,
  normalizeDetectionValue,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { toPaginated, toPrismaPage } from '../common/http/pagination.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { Prisma } from '../generated/prisma/client.js';

const HOUR_MS = 60 * 60 * 1000;
const RULE_NOT_FOUND = 'Regra não encontrada';
const LIST_NOT_FOUND = 'Lista não encontrada';

const RULE_SELECT = {
  id: true,
  kind: true,
  name: true,
  spec: true,
  level: true,
  mitre: true,
  mode: true,
  observeUntil: true,
  enabled: true,
  matchCount: true,
  lastMatchAt: true,
  createdAt: true,
  createdBy: true,
  updatedAt: true,
  updatedBy: true,
} as const satisfies Prisma.DetectionRuleSelect;
type RuleRow = Prisma.DetectionRuleGetPayload<{ select: typeof RULE_SELECT }>;

const LIST_SELECT = {
  id: true,
  name: true,
  kind: true,
  purpose: true,
  description: true,
  createdAt: true,
  createdBy: true,
  updatedAt: true,
  updatedBy: true,
  _count: { select: { entries: true } },
} as const satisfies Prisma.DetectionListSelect;
type ListRow = Prisma.DetectionListGetPayload<{ select: typeof LIST_SELECT }>;

const ENTRY_SELECT = {
  id: true,
  value: true,
  note: true,
  expiresAt: true,
  createdAt: true,
  createdBy: true,
} as const satisfies Prisma.DetectionListEntrySelect;

/** A regra como o contrato a descreve; a linha fora do formato (gravada à mão) fica de fora. */
function toRule(row: RuleRow, now: Date): DetectionRule | null {
  const parsed = detectionRuleSchema.safeParse({
    ...row,
    observeUntil: row.observeUntil?.toISOString() ?? null,
    observing: isDetectionRuleObserving(
      { mode: row.mode as DetectionRuleMode, observeUntil: row.observeUntil },
      now,
    ),
    lastMatchAt: row.lastMatchAt?.toISOString() ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  });
  return parsed.success ? parsed.data : null;
}

function toList(row: ListRow): DetectionList {
  const { _count, ...rest } = row;
  return {
    ...rest,
    kind: row.kind as DetectionList['kind'],
    purpose: row.purpose as DetectionList['purpose'],
    entries: _count.entries,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

function refusal(
  status: HttpStatus,
  message: string,
  code: DetectionErrorCode,
  details?: Record<string, number>,
): ApiError {
  return new ApiError(status, message, code, details);
}

/** A configuração como JSON do banco (já conferida pelo schema do tipo dela). */
const toJson = (spec: DetectionRuleSpec): Prisma.InputJsonObject => ({ ...spec });

/** O fim da observação pedida (null: alerta já). */
const observeUntilOf = (hours: number, now: Date): Date | null =>
  hours === 0 ? null : new Date(now.getTime() + hours * HOUR_MS);

/**
 * As regras de detecção por cliente e as listas delas, no cliente da sessão. Ler é dos administradores
 * (`canReadDetectionRules`: o limite de uma regra ensinaria a quem ataca como passar por baixo dele); cadastrar, mudar e
 * desligar também (o administrador do cliente implementa uma sugestão; `canWriteDetectionRules`, além do
 * `cloud_accounts:write` da rota). Toda escrita vai para a trilha do cliente, com o antes e o depois. Os tetos são
 * conferidos sob um lock do cliente: dois pedidos ao mesmo tempo não passam os dois.
 */
@Injectable()
export class DetectionRulesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  // --- As regras ---

  async rules(auth: RequestAuth, now = new Date()): Promise<DetectionRuleList> {
    assertReader(auth);
    const rows = await this.prisma.scoped().detectionRule.findMany({
      select: RULE_SELECT,
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: DETECTION_RULES_LIMIT,
    });
    return {
      items: rows.flatMap((row) => {
        const rule = toRule(row, now);
        return rule === null ? [] : [rule];
      }),
      limit: DETECTION_RULES_LIMIT,
    };
  }

  async createRule(auth: RequestAuth, input: DetectionRuleCreate): Promise<DetectionRule> {
    this.describe('detection_rule.create');
    assertWriter(auth);
    const now = new Date();
    await this.lockTenant();
    const db = this.prisma.scoped();
    if ((await db.detectionRule.count()) >= DETECTION_RULES_LIMIT) {
      throw refusal(
        HttpStatus.CONFLICT,
        `O limite é de ${DETECTION_RULES_LIMIT} regras por cliente.`,
        'DETECTION_RULE_LIMIT_REACHED',
      );
    }
    await this.assertSpec(input.kind, input.spec);
    const row = await db.detectionRule.create({
      data: {
        kind: input.kind,
        name: input.name,
        spec: toJson(input.spec),
        level: input.level,
        mitre: input.mitre ?? null,
        mode: input.mode ?? 'alert',
        observeUntil: observeUntilOf(input.observeHours ?? DETECTION_OBSERVE_DEFAULT_HOURS, now),
        enabled: input.enabled ?? true,
        // Quem criou vem da sessão, nunca do corpo.
        createdBy: auth.userId,
        updatedBy: auth.userId,
      } as Prisma.DetectionRuleUncheckedCreateInput,
      select: RULE_SELECT,
    });
    const rule = this.ruleOf(row, now);
    this.audit.describe({ after: rule });
    return rule;
  }

  async updateRule(auth: RequestAuth, id: string, input: DetectionRuleUpdate): Promise<DetectionRule> {
    this.describe('detection_rule.update');
    assertWriter(auth);
    const now = new Date();
    const current = await this.findRule(id);
    const kind = current.kind as DetectionRuleKind;
    if (input.spec !== undefined) {
      if (!DETECTION_RULE_SPEC_SCHEMAS[kind].safeParse(input.spec).success) {
        throw refusal(
          HttpStatus.BAD_REQUEST,
          'A configuração é de outro tipo de regra.',
          'DETECTION_KIND_MISMATCH',
        );
      }
      await this.assertSpec(kind, input.spec);
    }
    const row = await this.prisma.scoped().detectionRule.update({
      where: { id },
      data: {
        name: input.name,
        ...(input.spec !== undefined && { spec: toJson(input.spec) }),
        level: input.level,
        ...(input.mitre !== undefined && { mitre: input.mitre }),
        mode: input.mode,
        ...(input.observeHours !== undefined && { observeUntil: observeUntilOf(input.observeHours, now) }),
        enabled: input.enabled,
        updatedBy: auth.userId,
      },
      select: RULE_SELECT,
    });
    const after = this.ruleOf(row, now);
    this.audit.describe({ before: toRule(current, now), after });
    return after;
  }

  async removeRule(auth: RequestAuth, id: string): Promise<void> {
    this.describe('detection_rule.delete');
    assertWriter(auth);
    const current = await this.findRule(id);
    await this.prisma.scoped().detectionRule.delete({ where: { id }, select: { id: true } });
    this.audit.describe({ before: toRule(current, new Date()) });
  }

  // --- As listas ---

  async lists(auth: RequestAuth): Promise<DetectionListList> {
    assertReader(auth);
    const rows = await this.prisma.scoped().detectionList.findMany({
      select: LIST_SELECT,
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: DETECTION_LISTS_LIMIT,
    });
    return { items: rows.map(toList), limit: DETECTION_LISTS_LIMIT };
  }

  async createList(auth: RequestAuth, input: DetectionListCreate): Promise<DetectionList> {
    this.describe('detection_list.create');
    assertWriter(auth);
    await this.lockTenant();
    const db = this.prisma.scoped();
    if ((await db.detectionList.count()) >= DETECTION_LISTS_LIMIT) {
      throw refusal(
        HttpStatus.CONFLICT,
        `O limite é de ${DETECTION_LISTS_LIMIT} listas por cliente.`,
        'DETECTION_LIST_LIMIT_REACHED',
      );
    }
    const row = await db.detectionList.create({
      data: {
        name: input.name,
        kind: input.kind,
        purpose: input.purpose,
        description: input.description ?? null,
        createdBy: auth.userId,
        updatedBy: auth.userId,
      } as Prisma.DetectionListUncheckedCreateInput,
      select: LIST_SELECT,
    });
    const list = toList(row);
    this.audit.describe({ after: list });
    return list;
  }

  async updateList(auth: RequestAuth, id: string, input: DetectionListUpdate): Promise<DetectionList> {
    this.describe('detection_list.update');
    assertWriter(auth);
    const before = toList(await this.findList(id));
    const row = await this.prisma.scoped().detectionList.update({
      where: { id },
      data: { name: input.name, description: input.description, updatedBy: auth.userId },
      select: LIST_SELECT,
    });
    const after = toList(row);
    this.audit.describe({ before, after });
    return after;
  }

  /** A lista citada por uma regra não sai: a regra deixaria de valer sem ninguém ver. Os valores saem com ela. */
  async removeList(auth: RequestAuth, id: string): Promise<void> {
    this.describe('detection_list.delete');
    assertWriter(auth);
    await this.lockTenant();
    const before = toList(await this.findList(id));
    const rules = await this.prisma.scoped().detectionRule.findMany({
      select: { kind: true, spec: true },
      take: DETECTION_RULES_LIMIT,
    });
    const used = rules.some((rule) => {
      const kind = rule.kind as DetectionRuleKind;
      const parsed = DETECTION_RULE_SPEC_SCHEMAS[kind].safeParse(rule.spec);
      return parsed.success && detectionSpecLists(kind, parsed.data).some((need) => need.id === id);
    });
    if (used) {
      throw refusal(
        HttpStatus.CONFLICT,
        'Esta lista é usada por uma regra; tire-a da regra antes.',
        'DETECTION_LIST_IN_USE',
      );
    }
    await this.prisma.scoped().detectionList.delete({ where: { id }, select: { id: true } });
    this.audit.describe({ before });
  }

  async entries(
    auth: RequestAuth,
    listId: string,
    query: DetectionListEntriesQuery,
    now = new Date(),
  ): Promise<DetectionListEntries> {
    assertReader(auth);
    await this.findList(listId);
    const db = this.prisma.scoped();
    const where = { listId } satisfies Prisma.DetectionListEntryWhereInput;
    const [rows, total] = await Promise.all([
      db.detectionListEntry.findMany({
        where,
        select: ENTRY_SELECT,
        orderBy: [{ createdAt: 'desc' }, { id: 'asc' }],
        ...toPrismaPage(query),
      }),
      db.detectionListEntry.count({ where }),
    ]);
    return toPaginated(
      rows.map((row) => ({
        ...row,
        expiresAt: row.expiresAt?.toISOString() ?? null,
        active: row.expiresAt === null || row.expiresAt > now,
        createdAt: row.createdAt.toISOString(),
      })),
      total,
      query,
    );
  }

  /**
   * Os valores de uma vez, normalizados pelo tipo da lista (o mesmo valor escrito de dois jeitos é um só). O que já está
   * na lista fica como estava. Um valor fora do formato recusa o pedido inteiro, com a posição do primeiro.
   */
  async addEntries(
    auth: RequestAuth,
    listId: string,
    input: DetectionListEntriesAdd,
  ): Promise<DetectionListEntriesAddResult> {
    this.describe('detection_list.entries_add');
    assertWriter(auth);
    const now = new Date();
    await this.lockTenant();
    const list = await this.findList(listId);
    const kind = list.kind as DetectionListKind;
    const values = new Map<string, { note: string | null; expiresAt: Date | null }>();
    for (const [index, entry] of input.entries.entries()) {
      const value = normalizeDetectionValue(kind, entry.value);
      if (value === null) {
        throw refusal(
          HttpStatus.BAD_REQUEST,
          `O valor da posição ${index + 1} não é um valor válido para esta lista.`,
          'DETECTION_ENTRY_INVALID',
          { position: index + 1 },
        );
      }
      const expiresAt = entry.expiresAt === undefined ? null : new Date(entry.expiresAt);
      if (expiresAt !== null && !isDetectionEntryExpiryValid(expiresAt, now)) {
        throw refusal(
          HttpStatus.BAD_REQUEST,
          `A validade da posição ${index + 1} precisa ser no futuro, em até 365 dias.`,
          'DETECTION_ENTRY_INVALID',
          { position: index + 1 },
        );
      }
      if (!values.has(value)) values.set(value, { note: entry.note ?? null, expiresAt });
    }
    const db = this.prisma.scoped();
    const existing = await db.detectionListEntry.findMany({
      where: { listId, value: { in: [...values.keys()] } },
      select: { value: true },
    });
    for (const { value } of existing) values.delete(value);
    const current = list._count.entries;
    if (current + values.size > DETECTION_LIST_ENTRIES_LIMIT) {
      throw refusal(
        HttpStatus.CONFLICT,
        `O limite é de ${DETECTION_LIST_ENTRIES_LIMIT} valores por lista.`,
        'DETECTION_ENTRY_LIMIT_REACHED',
      );
    }
    const { count } = await db.detectionListEntry.createMany({
      data: [...values].map(
        ([value, { note, expiresAt }]) =>
          ({
            listId,
            value,
            note,
            expiresAt,
            createdBy: auth.userId,
          }) as Prisma.DetectionListEntryUncheckedCreateInput,
      ),
      skipDuplicates: true,
    });
    await db.detectionList.update({
      where: { id: listId },
      data: { updatedBy: auth.userId },
      select: { id: true },
    });
    const result = { added: count, duplicates: input.entries.length - count };
    this.audit.describe({ after: { listId, ...result } });
    return result;
  }

  async removeEntry(auth: RequestAuth, listId: string, entryId: string): Promise<void> {
    this.describe('detection_list.entry_delete');
    assertWriter(auth);
    await this.findList(listId);
    const db = this.prisma.scoped();
    const entry = await db.detectionListEntry.findFirst({
      where: { id: entryId, listId },
      select: ENTRY_SELECT,
    });
    if (entry === null) throw new ApiError(HttpStatus.NOT_FOUND, 'Valor não encontrado');
    await db.detectionListEntry.delete({ where: { id: entryId }, select: { id: true } });
    await db.detectionList.update({
      where: { id: listId },
      data: { updatedBy: auth.userId },
      select: { id: true },
    });
    this.audit.describe({ before: { listId, ...entry } });
  }

  // --- Apoio ---

  /** A ação na trilha, que entra na do cliente da sessão. */
  private describe(action: string): void {
    this.audit.describe({ action, resourceType: 'tenant', resourceId: this.prisma.scopeTenantId() });
  }

  private ruleOf(row: RuleRow, now: Date): DetectionRule {
    const rule = toRule(row, now);
    // O que a API grava passou pelo mesmo schema: fora dele, é defeito nosso.
    if (rule === null) throw new Error('regra gravada fora do contrato');
    return rule;
  }

  /** As listas que a configuração cita existem no cliente, com o tipo e a finalidade certos; o balanceador também. */
  private async assertSpec(kind: DetectionRuleKind, spec: DetectionRuleSpec): Promise<void> {
    const db = this.prisma.scoped();
    const needed = detectionSpecLists(kind, spec);
    if (needed.length > 0) {
      const found = await db.detectionList.findMany({
        where: { id: { in: needed.map((need) => need.id) } },
        select: { id: true, kind: true, purpose: true },
      });
      const ok = needed.every((need) =>
        found.some((list) => list.id === need.id && detectionListFits(need, list)),
      );
      if (!ok) {
        throw refusal(
          HttpStatus.BAD_REQUEST,
          'A regra cita uma lista que não existe ou que não é do tipo certo (endereços, ou impressões JA4 numa regra de IOCs, com a finalidade da regra).',
          'DETECTION_LIST_INVALID',
        );
      }
    }
    if (kind === 'route_rate' && 'sourceId' in spec && spec.sourceId !== null) {
      const source = await db.awsSource.findFirst({
        where: { id: spec.sourceId, kind: 'elb_logs' },
        select: { id: true },
      });
      if (source === null) {
        throw refusal(HttpStatus.BAD_REQUEST, 'Balanceador não encontrado.', 'DETECTION_SOURCE_INVALID');
      }
    }
  }

  private async findRule(id: string): Promise<RuleRow> {
    const row = await this.prisma.scoped().detectionRule.findUnique({ where: { id }, select: RULE_SELECT });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, RULE_NOT_FOUND);
    return row;
  }

  private async findList(id: string): Promise<ListRow> {
    const row = await this.prisma.scoped().detectionList.findUnique({ where: { id }, select: LIST_SELECT });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, LIST_NOT_FOUND);
    return row;
  }

  /** O lock do cadastro do cliente: dois pedidos ao mesmo tempo não passam os dois pelo teto. */
  private async lockTenant(): Promise<void> {
    const tenantId = this.prisma.scopeTenantId();
    await this.prisma.db()
      .$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`verax:detection-rules:${tenantId}`}))`;
  }
}

/** Ler é dos administradores; a recusa é 403, como a escrita recusada. */
function assertReader(auth: RequestAuth): void {
  if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
}

/** Escrever também (o administrador do cliente e a equipe da Verax): a rota já pede `cloud_accounts:write`. */
function assertWriter(auth: RequestAuth): void {
  if (!canWriteDetectionRules(auth.role)) throw new ForbiddenException();
}
