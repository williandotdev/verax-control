import { randomUUID } from 'node:crypto';
import { GetRoleCommand, IAMClient } from '@aws-sdk/client-iam';
import { WAFV2Client } from '@aws-sdk/client-wafv2';
import {
  AWS_BLOCKER_ROLE_NAME,
  AWS_BLOCKER_SETS_TAG,
  parseBlockerSetsTag,
  WAF_VERAX_SET_NAMES,
  type WafBlockMode,
} from '@verax/shared';
import { SyncLease } from '../alerts/finding-store.js';
import { AWS_CLIENT_OPTIONS } from '../aws/web-identity.js';
import { STS_FALLBACK_REGION } from '../aws/web-identity.js';
import type { AuditService } from '../common/audit/audit.service.js';
import { errorKind } from '../common/logger/error-kind.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import type { InventoryCredentials } from '../inventory/inventory-job.js';
import { enqueueNotices } from '../notifications/finding-notices.js';
import { awsErrorName } from '../aws/web-identity.js';
import { applySetChange, veraxSetsOnly } from './ip-set-writer.js';

/**
 * Tarefa `waf-block` do worker: a única que escreve no WAF do cliente, e só nas listas da Verax (pilha
 * `verax-control-blocker`), pelo papel `verax-control-blocker` (outra entrada no papel, com a mesma identidade do nó).
 *
 * A cada minuto, por conta com entradas a mexer:
 * - **a pilha:** o papel e a etiqueta das listas (`iam:GetRole` no próprio papel), relidos a cada hora (`WafBlocker`);
 * - **o que entra:** as entradas `pending` (só com o cliente ligado; desligado, elas são canceladas);
 * - **o que sai:** as `removing` (desfeitas) e as `active` vencidas;
 * - **a conferência:** as `active` que sumiram da lista (a pilha atualizada recria a lista vazia; alguém editou à mão)
 *   voltam;
 * - **a escrita:** uma por lista (`applySetChange`, com o `LockToken` e nova tentativa no conflito), e os estados, a
 *   auditoria e os avisos numa transação depois dela. Uma escrita que falhou deixa as entradas como estavam, com o erro;
 *   depois de 5 tentativas, a entrada pendente vira `failed` (nada ficou na lista).
 */

export const WAF_BLOCK_SYNC = 'waf-block';
export const WAF_BLOCK_TICK_MS = 60 * 1000;
export const WAF_BLOCK_BUDGET_MS = 5 * 60 * 1000;
const LEASE_MS = 5 * 60 * 1000;
/** A etiqueta do papel é relida de hora em hora (e já, quando falta ou deu erro). */
export const WAF_BLOCKER_REFRESH_MS = 60 * 60 * 1000;
export const WAF_BLOCK_MAX_ATTEMPTS = 5;

export interface BlockerClients {
  iam(): Pick<IAMClient, 'send'>;
  wafv2(region: string): Pick<WAFV2Client, 'send'>;
}
export type BlockerClientFactory = (
  credentials: ReturnType<InventoryCredentials['credentialsFor']>,
  region: string,
) => BlockerClients;

export const sdkBlockerClients: BlockerClientFactory = (credentials, region) => ({
  iam: () => new IAMClient({ region: STS_FALLBACK_REGION, credentials, ...AWS_CLIENT_OPTIONS }),
  wafv2: (wafRegion) => new WAFV2Client({ region: wafRegion || region, credentials, ...AWS_CLIENT_OPTIONS }),
});

export interface WafBlockReport {
  status: 'done' | 'locked';
  accounts: number;
  applied: number;
  removed: number;
  reapplied: number;
  failed: number;
  canceled: number;
  conflicts: number;
  blockerRefreshed: number;
}

export interface WafBlockOptions {
  name?: string;
  owner?: string;
  now?: () => Date;
  maxEntries: number;
  tenantIds?: readonly string[];
}

interface Row {
  id: string;
  tenantId: string;
  entry: string;
  ipVersion: string;
  mode: string;
  state: string;
  findingId: string | null;
  expiresAt: Date;
  attempts: number;
}

export class WafBlockSync {
  private readonly lease: SyncLease;
  private readonly now: () => Date;
  private readonly maxEntries: number;
  private readonly tenantIds: readonly string[] | undefined;

  constructor(
    private readonly prisma: PrismaService,
    private readonly credentials: InventoryCredentials,
    private readonly clients: BlockerClientFactory,
    private readonly audit: AuditService,
    {
      name = WAF_BLOCK_SYNC,
      owner = `worker-${randomUUID()}`,
      now = () => new Date(),
      maxEntries,
      tenantIds,
    }: WafBlockOptions,
  ) {
    this.lease = new SyncLease(prisma, name, owner, LEASE_MS);
    this.now = now;
    this.maxEntries = maxEntries;
    this.tenantIds = tenantIds;
  }

  /** Só os testes, que dividem o banco: restringe aos clientes dados. */
  private tenantFilter(): { tenantId?: { in: string[] } } {
    return this.tenantIds === undefined ? {} : { tenantId: { in: [...this.tenantIds] } };
  }

  async runOnce(signal: AbortSignal = new AbortController().signal): Promise<WafBlockReport> {
    const report: WafBlockReport = {
      status: 'done',
      accounts: 0,
      applied: 0,
      removed: 0,
      reapplied: 0,
      failed: 0,
      canceled: 0,
      conflicts: 0,
      blockerRefreshed: 0,
    };
    const startedAt = this.now();
    if (!(await this.lease.acquire(startedAt))) return { ...report, status: 'locked' };
    try {
      await this.refreshBlockers(report, signal);
      // As contas com algo a fazer: pendentes, a tirar, vencidas, e as ativas (a conferência).
      const accounts = await this.prisma.wafBlock.groupBy({
        by: ['cloudAccountId'],
        where: { state: { in: ['pending', 'removing', 'active'] }, ...this.tenantFilter() },
      });
      report.accounts = accounts.length;
      for (const { cloudAccountId } of accounts) {
        signal.throwIfAborted();
        await this.processAccount(cloudAccountId, report, signal);
        await this.lease.renew();
      }
      return report;
    } finally {
      await this.lease.release();
    }
  }

  /** A pilha de cada conta dos clientes com o bloqueio ligado: relida de hora em hora, ou já se falta. */
  private async refreshBlockers(report: WafBlockReport, signal: AbortSignal): Promise<void> {
    const now = this.now();
    const enabled = await this.prisma.wafBlockSettings.findMany({
      where: { enabled: true, ...this.tenantFilter() },
      select: { tenantId: true },
    });
    if (enabled.length === 0) return;
    const accounts = await this.prisma.cloudAccount.findMany({
      where: {
        tenantId: { in: enabled.map((row) => row.tenantId) },
        provider: 'aws',
        status: 'active',
        connection: { in: ['connected', 'error'] },
      },
      select: {
        id: true,
        tenantId: true,
        accountId: true,
        wafBlockers: { select: { state: true, checkedAt: true } },
      },
    });
    for (const account of accounts) {
      signal.throwIfAborted();
      const known = account.wafBlockers[0] ?? null;
      const fresh =
        known !== null &&
        known.state === 'ready' &&
        now.getTime() - known.checkedAt.getTime() < WAF_BLOCKER_REFRESH_MS;
      const recentFailure =
        known !== null &&
        known.state !== 'ready' &&
        now.getTime() - known.checkedAt.getTime() < 10 * 60 * 1000;
      if (fresh || recentFailure) continue;
      const result = await this.readBlocker(account.accountId, signal);
      await this.prisma.wafBlocker.upsert({
        where: { cloudAccountId: account.id },
        create: { tenantId: account.tenantId, cloudAccountId: account.id, checkedAt: now, ...result },
        update: { checkedAt: now, ...result },
      });
      report.blockerRefreshed += 1;
    }
  }

  /** O papel e a etiqueta das listas. Sem o papel (a pilha não foi criada), `missing`. */
  private async readBlocker(
    accountId: string,
    signal: AbortSignal,
  ): Promise<{ state: string; setsTag: string | null; error: string | null }> {
    try {
      await this.credentials.session(accountId, STS_FALLBACK_REGION, signal);
      const clients = this.clients(
        this.credentials.credentialsFor(accountId, STS_FALLBACK_REGION),
        STS_FALLBACK_REGION,
      );
      const role = await clients
        .iam()
        .send(new GetRoleCommand({ RoleName: AWS_BLOCKER_ROLE_NAME }), { abortSignal: signal });
      const tag = role.Role?.Tags?.find((item) => item.Key === AWS_BLOCKER_SETS_TAG)?.Value;
      const sets = parseBlockerSetsTag(tag);
      if (sets === null || tag === undefined)
        return { state: 'error', setsTag: null, error: 'sets_tag_invalid' };
      return { state: 'ready', setsTag: tag, error: null };
    } catch (error) {
      signal.throwIfAborted();
      const code = (error as { code?: unknown }).code;
      // A entrada no papel recusada: a pilha não existe (ou não confia no nó).
      if (typeof code === 'string' && code === 'trust_denied') {
        return { state: 'missing', setsTag: null, error: code };
      }
      return { state: 'error', setsTag: null, error: (awsErrorName(error) || errorKind(error)).slice(0, 64) };
    }
  }

  private async processAccount(
    cloudAccountId: string,
    report: WafBlockReport,
    signal: AbortSignal,
  ): Promise<void> {
    const now = this.now();
    const account = await this.prisma.cloudAccount.findUnique({
      where: { id: cloudAccountId },
      select: {
        id: true,
        tenantId: true,
        accountId: true,
        wafBlockers: { select: { state: true, setsTag: true } },
        tenant: { select: { wafBlockSettings: { select: { enabled: true } } } },
      },
    });
    if (account === null) return;
    const enabled = account.tenant.wafBlockSettings?.enabled === true;
    const rows: Row[] = await this.prisma.wafBlock.findMany({
      where: { cloudAccountId, state: { in: ['pending', 'removing', 'active'] } },
      select: {
        id: true,
        tenantId: true,
        entry: true,
        ipVersion: true,
        mode: true,
        state: true,
        findingId: true,
        expiresAt: true,
        attempts: true,
      },
    });
    // Desligado para o cliente: as pendentes não entram (canceladas). As ativas seguem até vencer ou ser desfeitas.
    if (!enabled) {
      const pending = rows.filter((row) => row.state === 'pending');
      if (pending.length > 0) {
        await this.transition(
          account,
          pending,
          { state: 'removed', removalReason: 'undo', removedAt: now },
          'waf_block.canceled',
        );
        report.canceled += pending.length;
      }
    }
    const blocker = account.wafBlockers[0];
    const sets = blocker?.state === 'ready' ? parseBlockerSetsTag(blocker.setsTag) : null;
    if (sets === null) return;
    const credentials = this.credentials;
    try {
      await credentials.session(account.accountId, sets.region, signal);
    } catch (error) {
      signal.throwIfAborted();
      await this.noteFailure(
        account,
        rows.filter((row) => row.state === 'pending'),
        errorKind(error),
        report,
      );
      return;
    }
    const waf = veraxSetsOnly(
      this.clients(credentials.credentialsFor(account.accountId, sets.region), sets.region).wafv2(
        sets.region,
      ),
    );
    const live = rows.filter((row) => enabled || row.state !== 'pending');
    for (const mode of ['block', 'challenge'] as const satisfies readonly WafBlockMode[]) {
      for (const version of ['IPV4', 'IPV6'] as const) {
        const group = live.filter((row) => row.mode === mode && row.ipVersion === version);
        if (group.length === 0) continue;
        const toAdd = group.filter((row) => row.state === 'pending');
        const expired = group.filter(
          (row) => row.state === 'active' && row.expiresAt.getTime() <= now.getTime(),
        );
        const toRemove = [...group.filter((row) => row.state === 'removing'), ...expired];
        const keep = group.filter((row) => row.state === 'active' && !expired.includes(row));
        // Uma entrada que ainda vale e outra do mesmo endereço saindo: o endereço fica.
        const keepEntries = new Set([...toAdd, ...keep].map((row) => row.entry));
        try {
          const result = await applySetChange(
            waf,
            { name: WAF_VERAX_SET_NAMES[mode][version], id: sets[mode][version], scope: sets.scope },
            {
              add: [...new Set([...toAdd, ...keep].map((row) => row.entry))],
              remove: [...new Set(toRemove.map((row) => row.entry))].filter(
                (entry) => !keepEntries.has(entry),
              ),
            },
            { maxEntries: this.maxEntries, signal },
          );
          report.conflicts += result.conflicts;
          // As ativas que tinham sumido da lista (a pilha atualizada, uma edição à mão) e voltaram.
          report.reapplied += keep.filter((row) => result.added.includes(row.entry)).length;
          if (toAdd.length > 0) {
            await this.transition(
              account,
              toAdd,
              { state: 'active', appliedAt: now, lastError: null },
              'waf_block.applied',
              'waf_block_applied',
            );
            report.applied += toAdd.length;
          }
          const removing = toRemove.filter((row) => row.state === 'removing');
          if (removing.length > 0) {
            await this.transition(
              account,
              removing,
              { state: 'removed', removedAt: now },
              'waf_block.removed',
            );
            report.removed += removing.length;
          }
          if (expired.length > 0) {
            await this.transition(
              account,
              expired,
              { state: 'removed', removedAt: now, removalReason: 'expired' },
              'waf_block.expired',
            );
            report.removed += expired.length;
          }
        } catch (error) {
          signal.throwIfAborted();
          await this.noteFailure(
            account,
            toAdd,
            (awsErrorName(error) || errorKind(error)).slice(0, 64),
            report,
          );
        }
      }
    }
  }

  private async noteFailure(
    account: { id: string; tenantId: string },
    pending: readonly Row[],
    code: string,
    report: WafBlockReport,
  ): Promise<void> {
    const exhausted = pending.filter((row) => row.attempts + 1 >= WAF_BLOCK_MAX_ATTEMPTS);
    const retry = pending.filter((row) => row.attempts + 1 < WAF_BLOCK_MAX_ATTEMPTS);
    if (retry.length > 0) {
      await this.prisma.wafBlock.updateMany({
        where: { id: { in: retry.map((row) => row.id) } },
        data: { attempts: { increment: 1 }, lastError: code },
      });
    }
    if (exhausted.length > 0) {
      await this.transition(
        account,
        exhausted,
        { state: 'failed', lastError: code, attempts: { increment: 1 } },
        'waf_block.failed',
        'waf_block_failed',
      );
      report.failed += exhausted.length;
    }
  }

  /** Muda o estado das entradas, com a auditoria (o sistema, na trilha do cliente) e o aviso, numa transação. */
  private async transition(
    account: { id: string; tenantId: string },
    rows: readonly Row[],
    data: Prisma.WafBlockUpdateManyMutationInput,
    action: string,
    notice?: 'waf_block_applied' | 'waf_block_failed',
  ): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.wafBlock.updateMany({
        where: {
          id: { in: rows.map((row) => row.id) },
          state: { in: [...new Set(rows.map((row) => row.state))] },
        },
        data,
      });
      for (const row of rows) {
        await this.audit.write(tx, {
          actor: { type: 'system', tenantId: account.tenantId },
          action,
          outcome: action === 'waf_block.failed' ? 'failure' : 'success',
          resourceType: 'cloud_account',
          resourceId: account.id,
          before: { id: row.id, entry: row.entry, mode: row.mode, state: row.state },
          after: { id: row.id, entry: row.entry, mode: row.mode, ...stateOf(data) },
        });
      }
      if (notice !== undefined) {
        await enqueueNotices(
          tx,
          rows.map((row) => ({
            tenantId: account.tenantId,
            kind: notice,
            dedupeKey: `${notice}:${row.id}`,
            findingId: row.findingId,
          })),
        );
      }
    });
  }
}

function stateOf(data: Prisma.WafBlockUpdateManyMutationInput): Record<string, unknown> {
  const { state, removalReason, lastError } = data as {
    state?: unknown;
    removalReason?: unknown;
    lastError?: unknown;
  };
  return { state, removalReason, lastError };
}
