import { HttpStatus, Inject, Injectable } from '@nestjs/common';
import {
  canApproveWafBlock,
  findingWebEvidenceSchema,
  parseBlockerSetsTag,
  WAF_BLOCK_OPEN_STATES,
  WAF_BLOCK_REPEAT_WINDOW_DAYS,
  type WafBlockCreate,
  type WafBlockMode,
  type WafBlockPreview,
  type WafBlockRemovalReason,
  type WafBlockSettings,
  type WafBlockSettingsUpdate,
  type WafBlockState,
  type WafBlockerState,
  type WafScope,
  type WafVeraxBlock,
  type WafVeraxBlockList,
  type WafVeraxBlocksQuery,
  wafBlockDurationMinutes,
  wafVeraxSetArn,
  wafWebAclSummarySchema,
} from '@verax/shared';
import { z } from 'zod';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { APP_CONFIG } from '../common/config/config.module.js';
import type { WafBlockingConfig } from '../common/config/waf-blocking.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { ClientClassifier } from '../weblogs/client-class.js';
import { evaluateGuards, guardsPass, hostEntry, singleAddress } from './block-guards.js';
import { ipContainment } from './ip-containment.js';
import { suggestedPriority, veraxRulesOf } from './verax-rules.js';
import { valueContains } from './waf-values.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const NOT_FOUND = 'Alerta não encontrado';
/** O sinal de IP compartilhado: a partir de quantos usuários distintos, famílias de navegador ou logins bem-sucedidos. */
export const SHARED_SIGNAL = { users: 3, userAgentFamilies: 4, successes: 5 } as const;

type Db = Prisma.TransactionClient;

/**
 * O bloqueio de IP no WAF com aprovação (degraus 1 e 2): o que o botão do alerta mostra (as travas, o degrau, o prazo),
 * a aprovação, as entradas da Verax, "Desfazer" e "Desfazer tudo", e o interruptor do cliente. A API só grava o pedido
 * e a decisão; quem escreve no WAF é a tarefa `waf-block` do worker (o único contêiner com a identidade do nó).
 */
@Injectable()
export class WafBlockingService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    @Inject(APP_CONFIG) private readonly config: WafBlockingConfig,
  ) {}

  async preview(
    auth: RequestAuth,
    findingId: string,
    confirmShared = false,
    now = new Date(),
  ): Promise<WafBlockPreview> {
    const db = this.prisma.scoped();
    const finding = await db.finding.findUnique({
      where: { id: findingId },
      select: {
        id: true,
        sourceIp: true,
        ruleId: true,
        accountId: true,
        evidence: { select: { data: true } },
      },
    });
    if (finding === null) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    const ip = singleAddress(finding.sourceIp);
    const entry = ip === null ? null : hostEntry(ip);
    const [settings, target, containment] = await Promise.all([
      db.wafBlockSettings.findFirst({ select: { enabled: true } }),
      this.target(db, finding.accountId),
      ipContainment(db, finding.sourceIp),
    ]);
    const rules = target?.rules ?? [];
    const [protectedBy, trusted, openEntries, previousBlocks, open, shared] = await Promise.all([
      ip === null ? [] : this.protectedListsWith(db, ip),
      db.webTrustedSource.findMany({ where: { expiresAt: { gt: now } }, select: { cidr: true }, take: 1000 }),
      target === null
        ? 0
        : db.wafBlock.count({
            where: { cloudAccountId: target.cloudAccountId, state: { in: [...WAF_BLOCK_OPEN_STATES] } },
          }),
      entry === null
        ? 0
        : db.wafBlock.count({
            where: {
              entry,
              approvedAt: { gte: new Date(now.getTime() - WAF_BLOCK_REPEAT_WINDOW_DAYS * DAY_MS) },
              state: { not: 'failed' },
            },
          }),
      entry === null
        ? null
        : db.wafBlock.findFirst({
            where: { entry, state: { in: ['pending', 'active', 'removing'] } },
            select: { id: true },
          }),
      this.sharedSignal(db, finding.sourceIp, finding.evidence?.data, now),
    ]);
    const cdn = ip === null ? 'cloudfront' : new ClientClassifier({ now: now.getTime() }).classify(ip);
    const guards = evaluateGuards({
      nodeEnabled: this.config.WAF_BLOCKING,
      tenantEnabled: settings?.enabled === true,
      blockerReady: target !== null,
      rules,
      ip: finding.sourceIp,
      ruleId: finding.ruleId,
      allowedBy: containment.allowed.map((match) => match.listName),
      protectedBy,
      cdn: cdn === 'cloudfront' || cdn === 'cloudflare' ? cdn : null,
      neverCidrs: this.config.WAF_BLOCK_NEVER,
      trustedCidrs: trusted.map((row) => row.cidr),
      openEntries,
      maxEntries: this.config.WAF_BLOCK_MAX_ENTRIES,
      shared,
      confirmShared,
    });
    const customer = containment.blocked.find(
      (match) => match.shadowedBy === null && match.origin !== 'verax',
    );
    return {
      ip: ip === null ? finding.sourceIp : (hostEntry(ip).split('/')[0] ?? null),
      available:
        this.config.WAF_BLOCKING &&
        finding.sourceIp !== null &&
        guards.find((g) => g.guard === 'single_ip_alert')?.ok === true,
      canApprove: canApproveWafBlock(auth.role),
      allowed: guardsPass(guards) && customer === undefined && open === null,
      alreadyBlockedBy:
        customer === undefined ? null : { listName: customer.listName, since: customer.since },
      veraxBlockId: open?.id ?? null,
      guards,
      shared: { suspected: shared.suspected, reasons: [...shared.reasons] },
      durationMinutes: wafBlockDurationMinutes(previousBlocks, shared.suspected),
      previousBlocks,
      rules,
    };
  }

  async create(
    auth: RequestAuth,
    findingId: string,
    body: WafBlockCreate,
    now = new Date(),
  ): Promise<WafVeraxBlock> {
    if (!canApproveWafBlock(auth.role))
      throw new ApiError(HttpStatus.FORBIDDEN, 'Só o administrador aprova um bloqueio');
    const preview = await this.preview(auth, findingId, body.confirmShared, now);
    this.audit.describe({
      action: 'waf_block.approve',
      resourceType: 'finding',
      resourceId: findingId,
      before: {
        ip: preview.ip,
        guards: preview.guards.filter((guard) => !guard.ok).map((guard) => guard.guard),
      },
    });
    if (preview.alreadyBlockedBy !== null) {
      throw new ApiError(
        HttpStatus.CONFLICT,
        `IP já bloqueado por ${preview.alreadyBlockedBy.listName}`,
        'WAF_ALREADY_BLOCKED',
      );
    }
    if (preview.veraxBlockId !== null) {
      throw new ApiError(HttpStatus.CONFLICT, 'IP já está na lista da Verax', 'WAF_ALREADY_VERAX');
    }
    if (!preview.allowed || preview.ip === null) {
      throw new ApiError(
        HttpStatus.UNPROCESSABLE_ENTITY,
        'O bloqueio não passou nas travas',
        'WAF_GUARDS_FAILED',
      );
    }
    const db = this.prisma.scoped();
    const finding = await db.finding.findUniqueOrThrow({
      where: { id: findingId },
      select: { accountId: true, ruleId: true, title: true, severity: true, occurredAt: true },
    });
    const target = await this.target(db, finding.accountId);
    if (target === null)
      throw new ApiError(
        HttpStatus.UNPROCESSABLE_ENTITY,
        'O bloqueio não passou nas travas',
        'WAF_GUARDS_FAILED',
      );
    const ip = singleAddress(preview.ip);
    if (ip === null)
      throw new ApiError(
        HttpStatus.UNPROCESSABLE_ENTITY,
        'O bloqueio não passou nas travas',
        'WAF_GUARDS_FAILED',
      );
    const row = await db.wafBlock.create({
      data: {
        tenantId: this.prisma.scopeTenantId(),
        cloudAccountId: target.cloudAccountId,
        entry: hostEntry(ip),
        ipVersion: ip.version === 4 ? 'IPV4' : 'IPV6',
        mode: 'block',
        state: 'pending',
        findingId,
        ruleId: finding.ruleId,
        evidence: {
          title: finding.title,
          severity: finding.severity,
          occurredAt: finding.occurredAt.toISOString(),
          sharedReasons: preview.shared.reasons,
          rules: preview.rules.map((rule) => `${rule.webAclName}/${rule.ruleName}:${rule.action}`),
        },
        guards: preview.guards,
        sharedConfirmed: preview.shared.suspected && body.confirmShared,
        approvedBy: auth.userId,
        approvedAt: now,
        durationMinutes: preview.durationMinutes,
        expiresAt: new Date(now.getTime() + preview.durationMinutes * 60_000),
      },
      select: BLOCK_SELECT,
    });
    const block = toBlock(row, target.accountId);
    this.audit.describe({ after: block });
    return block;
  }

  async list(query: WafVeraxBlocksQuery): Promise<WafVeraxBlockList> {
    const db = this.prisma.scoped();
    const rows = await db.wafBlock.findMany({
      where: {
        state:
          query.state === 'open' ? { in: ['pending', 'active', 'removing'] } : { in: ['removed', 'failed'] },
      },
      select: { ...BLOCK_SELECT, cloudAccount: { select: { accountId: true } } },
      orderBy: [{ approvedAt: 'desc' }, { id: 'desc' }],
      take: 500,
    });
    return { items: rows.map((row) => toBlock(row, row.cloudAccount.accountId)) };
  }

  async undo(auth: RequestAuth, id: string): Promise<WafVeraxBlock> {
    if (!canApproveWafBlock(auth.role))
      throw new ApiError(HttpStatus.FORBIDDEN, 'Só o administrador desfaz um bloqueio');
    const db = this.prisma.scoped();
    const before = await db.wafBlock.findUnique({
      where: { id },
      select: { ...BLOCK_SELECT, cloudAccount: { select: { accountId: true } } },
    });
    if (before === null) throw new ApiError(HttpStatus.NOT_FOUND, 'Bloqueio não encontrado');
    this.audit.describe({
      action: 'waf_block.undo',
      resourceType: 'finding',
      resourceId: before.findingId ?? id,
      before: toBlock(before, before.cloudAccount.accountId),
    });
    const next: WafBlockState = before.state === 'pending' ? 'removed' : 'removing';
    if (before.state !== 'pending' && before.state !== 'active') {
      throw new ApiError(HttpStatus.CONFLICT, 'O bloqueio já saiu ou está saindo', 'WAF_BLOCK_CLOSED');
    }
    await db.wafBlock.updateMany({
      where: { id, state: before.state },
      data: {
        state: next,
        removalReason: 'undo',
        removedBy: auth.userId,
        ...(next === 'removed' && { removedAt: new Date() }),
      },
    });
    const after = await db.wafBlock.findUniqueOrThrow({
      where: { id },
      select: { ...BLOCK_SELECT, cloudAccount: { select: { accountId: true } } },
    });
    const block = toBlock(after, after.cloudAccount.accountId);
    this.audit.describe({ after: block });
    return block;
  }

  async undoAll(auth: RequestAuth): Promise<{ removing: number; canceled: number }> {
    if (!canApproveWafBlock(auth.role))
      throw new ApiError(HttpStatus.FORBIDDEN, 'Só o administrador desfaz os bloqueios');
    const db = this.prisma.scoped();
    this.audit.describe({
      action: 'waf_block.undo_all',
      resourceType: 'tenant',
      resourceId: this.prisma.scopeTenantId(),
    });
    const now = new Date();
    const canceled = await db.wafBlock.updateMany({
      where: { state: 'pending' },
      data: { state: 'removed', removalReason: 'undo_all', removedBy: auth.userId, removedAt: now },
    });
    const removing = await db.wafBlock.updateMany({
      where: { state: 'active' },
      data: { state: 'removing', removalReason: 'undo_all', removedBy: auth.userId },
    });
    const result = { removing: removing.count, canceled: canceled.count };
    this.audit.describe({ after: result });
    return result;
  }

  async settings(auth: RequestAuth): Promise<WafBlockSettings> {
    const db = this.prisma.scoped();
    const [settings, accounts] = await Promise.all([
      db.wafBlockSettings.findFirst({ select: { enabled: true } }),
      db.cloudAccount.findMany({
        where: { provider: 'aws', status: 'active' },
        select: {
          accountId: true,
          wafBlockers: { select: { state: true, setsTag: true, checkedAt: true } },
          wafReads: { select: { webAcls: true } },
        },
        orderBy: { accountId: 'asc' },
        take: 100,
      }),
    ]);
    return {
      nodeEnabled: this.config.WAF_BLOCKING,
      tenantEnabled: settings?.enabled === true,
      canChange: canApproveWafBlock(auth.role),
      maxEntries: this.config.WAF_BLOCK_MAX_ENTRIES,
      accounts: accounts.map((account) => {
        const blocker = account.wafBlockers[0];
        const sets = parseBlockerSetsTag(blocker?.setsTag);
        return {
          accountId: account.accountId,
          blocker: (blocker?.state as WafBlockerState | undefined) ?? null,
          region: sets?.region ?? null,
          scope: sets?.scope ?? null,
          blockSetArns:
            sets === null
              ? null
              : {
                  IPV4: wafVeraxSetArn(account.accountId, sets, 'block', 'IPV4'),
                  IPV6: wafVeraxSetArn(account.accountId, sets, 'block', 'IPV6'),
                },
          rules: veraxRulesOf(webAclsOf(account.wafReads[0]?.webAcls)),
          suggestedPriority: (() => {
            const acl = webAclsOf(account.wafReads[0]?.webAcls).find(
              (item) => sets !== null && item.region === sets.region && item.scope === sets.scope,
            );
            return acl === undefined ? null : suggestedPriority(acl);
          })(),
          checkedAt: blocker?.checkedAt.toISOString() ?? null,
        };
      }),
    };
  }

  async updateSettings(auth: RequestAuth, body: WafBlockSettingsUpdate): Promise<WafBlockSettings> {
    if (!canApproveWafBlock(auth.role))
      throw new ApiError(HttpStatus.FORBIDDEN, 'Só o administrador liga ou desliga');
    const db = this.prisma.scoped();
    const tenantId = this.prisma.scopeTenantId();
    const before = await db.wafBlockSettings.findFirst({ select: { enabled: true } });
    this.audit.describe({
      action: 'waf_block.settings',
      resourceType: 'tenant',
      resourceId: tenantId,
      before: { enabled: before?.enabled === true },
    });
    await db.wafBlockSettings.upsert({
      where: { tenantId },
      create: { tenantId, enabled: body.enabled, updatedBy: auth.userId },
      update: { enabled: body.enabled, updatedBy: auth.userId },
    });
    this.audit.describe({ after: { enabled: body.enabled } });
    return this.settings(auth);
  }

  /** A conta em que o bloqueio entra: a do alerta, se a pilha está pronta nela; senão, a única conta pronta. */
  private async target(
    db: Db,
    alertAccountId: string,
  ): Promise<{
    cloudAccountId: string;
    accountId: string;
    scope: WafScope;
    rules: ReturnType<typeof veraxRulesOf>;
  } | null> {
    const ready = await db.wafBlocker.findMany({
      where: { state: 'ready' },
      select: {
        setsTag: true,
        cloudAccount: {
          select: { id: true, accountId: true, status: true, wafReads: { select: { webAcls: true } } },
        },
      },
      take: 100,
    });
    const usable = ready.filter(
      (row) => row.cloudAccount.status === 'active' && parseBlockerSetsTag(row.setsTag) !== null,
    );
    const chosen =
      usable.find((row) => row.cloudAccount.accountId === alertAccountId) ??
      (usable.length === 1 ? usable[0] : undefined);
    if (chosen === undefined) return null;
    const sets = parseBlockerSetsTag(chosen.setsTag);
    if (sets === null) return null;
    return {
      cloudAccountId: chosen.cloudAccount.id,
      accountId: chosen.cloudAccount.accountId,
      scope: sets.scope,
      rules: veraxRulesOf(webAclsOf(chosen.cloudAccount.wafReads[0]?.webAcls)).filter(
        (rule) => rule.region === sets.region && rule.scope === sets.scope,
      ),
    };
  }

  /** As listas do cliente que pedem para não bloquear e contêm o IP. */
  private async protectedListsWith(
    db: Db,
    ip: NonNullable<ReturnType<typeof singleAddress>>,
  ): Promise<string[]> {
    const entries = await db.wafListEntry.findMany({
      where: { kind: 'ip', removedAt: null, list: { protected: true, missingSince: null } },
      select: { value: true, list: { select: { name: true } } },
      take: 10_000,
    });
    return [...new Set(entries.filter((row) => valueContains(row.value, ip)).map((row) => row.list.name))];
  }

  /**
   * O sinal de IP compartilhado (CGNAT, operadora móvel, rede corporativa): muitos usuários distintos com atividade a
   * partir do IP (os alertas dos últimos 7 dias), muitas famílias de navegador ou muitos logins bem-sucedidos (a
   * evidência do ataque web). Com o sinal, o bloqueio pede a confirmação explícita e fica em 15 min; nunca automático.
   */
  private async sharedSignal(
    db: Db,
    sourceIp: string | null,
    evidence: unknown,
    now: Date,
  ): Promise<{ suspected: boolean; reasons: string[] }> {
    if (sourceIp === null) return { suspected: false, reasons: [] };
    const reasons: string[] = [];
    const users = await db.finding.groupBy({
      by: ['actorUser'],
      where: {
        sourceIp,
        occurredAt: { gte: new Date(now.getTime() - 7 * DAY_MS) },
        actorUser: { not: null },
      },
      orderBy: { actorUser: 'asc' },
      take: 50,
    });
    if (users.length >= SHARED_SIGNAL.users)
      reasons.push(`${users.length} usuários distintos com atividade a partir do IP em 7 dias`);
    const parsed = findingWebEvidenceSchema.safeParse(evidence);
    if (parsed.success) {
      const families = parsed.data.userAgents.families.length;
      if (families >= SHARED_SIGNAL.userAgentFamilies)
        reasons.push(`${families} famílias de navegador diferentes`);
      const successes = parsed.data.counters.successes;
      if (successes >= SHARED_SIGNAL.successes)
        reasons.push(`${successes} logins bem-sucedidos a partir do IP`);
    }
    return { suspected: reasons.length > 0, reasons };
  }
}

function webAclsOf(json: unknown) {
  const parsed = z.array(wafWebAclSummarySchema).max(50).safeParse(json);
  return parsed.success ? parsed.data : [];
}

const BLOCK_SELECT = {
  id: true,
  entry: true,
  mode: true,
  state: true,
  findingId: true,
  ruleId: true,
  approvedBy: true,
  approvedAt: true,
  durationMinutes: true,
  expiresAt: true,
  appliedAt: true,
  removedAt: true,
  removalReason: true,
  lastError: true,
  automatic: true,
  sharedConfirmed: true,
} as const satisfies Prisma.WafBlockSelect;

function toBlock(
  row: Prisma.WafBlockGetPayload<{ select: typeof BLOCK_SELECT }>,
  accountId: string,
): WafVeraxBlock {
  return {
    id: row.id,
    ip: row.entry.split('/')[0] ?? row.entry,
    mode: row.mode as WafBlockMode,
    state: row.state as WafBlockState,
    accountId,
    findingId: row.findingId,
    ruleId: row.ruleId,
    approvedBy: row.approvedBy,
    approvedAt: row.approvedAt.toISOString(),
    durationMinutes: row.durationMinutes,
    expiresAt: row.expiresAt.toISOString(),
    appliedAt: row.appliedAt?.toISOString() ?? null,
    removedAt: row.removedAt?.toISOString() ?? null,
    removalReason: row.removalReason as WafBlockRemovalReason | null,
    lastError: row.lastError,
    automatic: row.automatic,
    sharedConfirmed: row.sharedConfirmed,
  };
}
