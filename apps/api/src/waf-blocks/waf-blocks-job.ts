import { randomUUID } from 'node:crypto';
import {
  AWS_BUCKET_ERROR_CODES,
  type AwsConnectionErrorCode,
  parseAwsConnectionError,
  type WafReadState,
} from '@verax/shared';
import { SyncLease } from '../alerts/finding-store.js';
import { type DiscoveryClientFactory, DiscoveryRunClients } from '../aws/discovery/clients.js';
import { AwsConnectionError, STS_FALLBACK_REGION } from '../aws/web-identity.js';
import { type Backoff, CollectorCursors, type CursorKey } from '../collectors/collector-cursor.js';
import { errorKind } from '../common/logger/error-kind.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import type { InventoryCredentials } from '../inventory/inventory-job.js';
import {
  excludedRegionsOf,
  readRegions,
  REGION_EXCLUSIONS_SELECT,
} from '../aws/onboarding/region-exclusions.js';
import { inventoryRegions } from '../inventory/inventory.js';
import { COLLECTING_TENANT } from '../tenants/tenant-status.js';
import {
  diffEntries,
  isProtectedList,
  listOrigin,
  listUsage,
  type ScannedList,
  scannedLists,
  wasFullyRead,
  webAclSummaries,
} from './waf-classify.js';
import { type WafAccountScan, scanWaf } from './waf-read.js';

/** Nome da concessão em `SyncState`: um worker por vez na tarefa. */
export const WAF_BLOCKS_SYNC = 'waf-blocks';
/** O fluxo do cursor de cada conta (`CollectorCursor`). */
export const WAF_BLOCKS_STREAM = 'aws_waf_blocks';
/** A tarefa olha as contas a cada 5 min. */
export const WAF_BLOCKS_TICK_MS = 5 * 60 * 1000;
export const WAF_BLOCKS_BUDGET_MS = 10 * 60 * 1000;
export const WAF_BLOCKS_LEASE_MS = 10 * 60 * 1000;
/**
 * Uma leitura por conta a cada 10 min: a automação do cliente põe e tira IPs a toda hora (prazos de 24 h), e "na lista
 * desde" e "saiu em" valem com essa precisão. São poucas chamadas por conta (uma por Web ACL e por IP set).
 */
export const WAF_BLOCKS_INTERVAL_MS = 10 * 60 * 1000;
export const WAF_BLOCKS_BATCH = 10;
export const WAF_BLOCKS_BACKOFF: Readonly<Backoff> = { baseMs: 15 * 60 * 1000, maxMs: 6 * 60 * 60 * 1000 };
/** A janela do giro que marca uma lista como da automação do cliente. */
const CHURN_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

const COLLECTABLE_ERRORS: ReadonlySet<AwsConnectionErrorCode> = new Set<AwsConnectionErrorCode>([
  ...AWS_BUCKET_ERROR_CODES,
]);

export interface WafBlocksReport {
  status: 'done' | 'locked' | 'lease_lost';
  accounts: number;
  waiting: number;
  notDue: number;
  read: number;
  partial: number;
  permissionMissing: number;
  stale: number;
  failed: number;
  added: number;
  removed: number;
  failures?: Record<string, number>;
}

export interface WafBlocksOptions {
  name?: string;
  owner?: string;
  leaseMs?: number;
  now?: () => Date;
  batch?: number;
  intervalMs?: number;
  backoff?: Backoff;
  /** Só os testes, que dividem o banco. */
  tenantIds?: readonly string[];
}

const ACCOUNT_SELECT = {
  id: true,
  tenantId: true,
  accountId: true,
  regions: true,
  awsDiscoveredRegions: true,
  connection: true,
  connectionError: true,
  ...REGION_EXCLUSIONS_SELECT,
} as const satisfies Prisma.CloudAccountSelect;
type AccountRow = Prisma.CloudAccountGetPayload<{ select: typeof ACCOUNT_SELECT }>;

class WafLeaseLost extends Error {
  constructor() {
    super('bloqueios do WAF: concessão perdida');
    this.name = 'WafLeaseLost';
  }
}

class WafRunError extends Error {
  constructor(code: string) {
    super(`bloqueios do WAF: ${code}`);
    this.name = code;
  }
}

function entersRole(row: AccountRow): boolean {
  if (row.connection === 'connected') return true;
  if (row.connection !== 'error' || row.connectionError === null) return false;
  const parsed = parseAwsConnectionError(row.connectionError);
  return parsed !== null && COLLECTABLE_ERRORS.has(parsed.code);
}

function stateOf(scan: WafAccountScan): Exclude<WafReadState, 'pending' | 'failed'> {
  if (scan.deniedAction !== null) return 'permission_missing';
  return scan.failures.length > 0 || scan.truncated ? 'partial' : 'ok';
}

/**
 * Tarefa `waf-blocks` do worker: lê o WAF de cada conta AWS conectada (`scanWaf`, só leitura, pelo papel de leitura e a
 * mesma sessão das outras tarefas) e guarda as listas com a diferença para a leitura anterior.
 *
 * - **Quem entra:** as contas AWS ativas já verificadas, conectadas ou com erro só num bucket (a regra do inventário).
 * - **Quando:** a cada 10 min por conta (`CollectorCursor`, fluxo `aws_waf_blocks`); a falha recua (15 min, dobrando,
 *   até 6 h).
 * - **A gravação**, numa transação pela concessão: cada lista lida é criada ou atualizada (uso, origem, descrição, as
 *   regras que a usam); os valores novos entram com "na lista desde" agora, os que saíram ganham "saiu em" agora. A
 *   lista que não aparece mais num escopo lido por inteiro fica com `missingSince` e os valores dela saem. Um escopo que
 *   falhou não apaga nada.
 * - **A recusa do papel** (a pilha anterior ao modelo 5): `permission_missing`, com a ação recusada; nada mais muda.
 *
 * Nada da conta vai para o log: o relatório só tem contagens e códigos.
 */
export class WafBlocksSync {
  private readonly lease: SyncLease;
  private readonly cursors: CollectorCursors;
  private readonly name: string;
  private readonly now: () => Date;
  private readonly batch: number;
  private readonly intervalMs: number;
  private readonly backoff: Backoff;
  private readonly tenantFilter: Prisma.CloudAccountWhereInput;
  private readonly renewEveryMs: number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly credentials: InventoryCredentials,
    private readonly clients: DiscoveryClientFactory,
    {
      name = WAF_BLOCKS_SYNC,
      owner = `worker-${randomUUID()}`,
      leaseMs = WAF_BLOCKS_LEASE_MS,
      now = () => new Date(),
      batch = WAF_BLOCKS_BATCH,
      intervalMs = WAF_BLOCKS_INTERVAL_MS,
      backoff = WAF_BLOCKS_BACKOFF,
      tenantIds,
    }: WafBlocksOptions = {},
  ) {
    this.name = name;
    this.lease = new SyncLease(prisma, name, owner, leaseMs);
    this.renewEveryMs = Math.max(250, Math.floor(leaseMs / 3));
    this.cursors = new CollectorCursors(prisma);
    this.now = now;
    this.batch = batch;
    this.intervalMs = intervalMs;
    this.backoff = backoff;
    this.tenantFilter = tenantIds === undefined ? {} : { tenantId: { in: [...tenantIds] } };
  }

  async runOnce(signal: AbortSignal = new AbortController().signal): Promise<WafBlocksReport> {
    const report: WafBlocksReport = {
      status: 'done',
      accounts: 0,
      waiting: 0,
      notDue: 0,
      read: 0,
      partial: 0,
      permissionMissing: 0,
      stale: 0,
      failed: 0,
      added: 0,
      removed: 0,
    };
    const startedAt = this.now();
    if (!(await this.lease.acquire(startedAt))) return { ...report, status: 'locked' };
    const ownership = new AbortController();
    const active = AbortSignal.any([signal, ownership.signal]);
    const keeper = setInterval(() => void this.keepLease(ownership), this.renewEveryMs);
    let firstError: string | null = null;
    try {
      const rows = await this.prisma.cloudAccount.findMany({
        where: {
          provider: 'aws',
          status: 'active',
          ingestFrom: { not: null },
          connection: { in: ['connected', 'error'] },
          ...COLLECTING_TENANT,
          ...this.tenantFilter,
        },
        select: ACCOUNT_SELECT,
        orderBy: { id: 'asc' },
      });
      report.accounts = rows.length;
      const due: { row: AccountRow; nextRunAt: number }[] = [];
      for (const row of rows) {
        if (!entersRole(row)) {
          report.waiting += 1;
          continue;
        }
        const cursor = await this.cursors.read(this.keyOf(row), startedAt);
        if (cursor.nextRunAt.getTime() > startedAt.getTime()) report.notDue += 1;
        else due.push({ row, nextRunAt: cursor.nextRunAt.getTime() });
      }
      due.sort((a, b) => a.nextRunAt - b.nextRunAt);
      report.notDue += Math.max(0, due.length - this.batch);
      for (const { row } of due.slice(0, this.batch)) {
        active.throwIfAborted();
        const failed = await this.readOne(row, report, active, ownership);
        firstError ??= failed;
        await this.keepLease(ownership);
      }
      active.throwIfAborted();
      await this.prisma.syncState.update({
        where: { name: this.name },
        data: {
          lastRunAt: startedAt,
          ...(firstError === null && { lastSuccessAt: this.now() }),
          lastError: firstError,
        },
      });
      return report;
    } catch (error) {
      if (ownership.signal.aborted && !signal.aborted) return { ...report, status: 'lease_lost' };
      await this.prisma.syncState.update({
        where: { name: this.name },
        data: { lastRunAt: startedAt, lastError: errorKind(error) },
      });
      throw error;
    } finally {
      clearInterval(keeper);
      await this.lease.release();
    }
  }

  private async keepLease(ownership: AbortController): Promise<void> {
    if (ownership.signal.aborted) return;
    try {
      if (!(await this.lease.renew())) ownership.abort(new WafLeaseLost());
    } catch {
      // O banco fora agora: a próxima renovação, ou a gravação, decide.
    }
  }

  private keyOf(row: AccountRow): CursorKey {
    return { cloudAccountId: row.id, stream: WAF_BLOCKS_STREAM };
  }

  private async readOne(
    row: AccountRow,
    report: WafBlocksReport,
    signal: AbortSignal,
    ownership: AbortController,
  ): Promise<string | null> {
    const startedAt = this.now();
    // A região fora da leitura (a aba "Regiões") não é lida: nem as Web ACLs regionais, nem a entrada no papel.
    const regions = inventoryRegions(
      readRegions([...row.regions, ...row.awsDiscoveredRegions], excludedRegionsOf(row)),
    );
    const home = regions[0] ?? STS_FALLBACK_REGION;
    let clients: DiscoveryRunClients | null = null;
    try {
      await this.credentials.session(row.accountId, home, signal);
      clients = new DiscoveryRunClients(
        this.clients(this.credentials.credentialsFor(row.accountId, home), home),
        home,
        signal,
      );
      const scan = await scanWaf(clients, regions, { signal });
      const result = await this.persist(row, scan, startedAt);
      if (result.status === 'lost') {
        ownership.abort(new WafLeaseLost());
        signal.throwIfAborted();
      }
      if (result.status === 'stale') {
        report.stale += 1;
        return null;
      }
      const state = stateOf(scan);
      if (state === 'permission_missing') report.permissionMissing += 1;
      else {
        report.read += 1;
        if (state === 'partial') report.partial += 1;
      }
      report.added += result.added;
      report.removed += result.removed;
      await this.cursors.advance(
        this.keyOf(row),
        { continuation: null, nextRunAt: new Date(startedAt.getTime() + this.intervalMs) },
        this.now(),
      );
      return null;
    } catch (error) {
      signal.throwIfAborted();
      const code = error instanceof AwsConnectionError ? error.code : errorKind(error);
      report.failed += 1;
      report.failures = { ...report.failures, [code]: (report.failures?.[code] ?? 0) + 1 };
      await this.markFailed(row, startedAt).catch(() => undefined);
      await this.cursors.fail(this.keyOf(row), new WafRunError(code), this.now(), { backoff: this.backoff });
      return code;
    } finally {
      clients?.destroy();
    }
  }

  /** A leitura que não terminou: só o estado e a tentativa; as listas da anterior ficam. */
  private async markFailed(row: AccountRow, at: Date): Promise<void> {
    await this.prisma.wafRead.upsert({
      where: { cloudAccountId: row.id },
      create: { tenantId: row.tenantId, cloudAccountId: row.id, state: 'failed', attemptedAt: at },
      update: { state: 'failed', deniedAction: null, attemptedAt: at },
    });
  }

  private persist(
    row: AccountRow,
    scan: WafAccountScan,
    at: Date,
  ): Promise<{ status: 'recorded' | 'stale' | 'lost'; added: number; removed: number }> {
    return this.prisma.$transaction(
      async (tx) => {
        if (!(await this.lease.holdIn(tx))) return { status: 'lost', added: 0, removed: 0 };
        const current = await tx.cloudAccount.count({
          where: {
            id: row.id,
            tenantId: row.tenantId,
            provider: 'aws',
            status: 'active',
            accountId: row.accountId,
          },
        });
        if (current === 0) return { status: 'stale', added: 0, removed: 0 };
        const state = stateOf(scan);
        // Com a recusa do papel, só o que foi lido de fato conta (um escopo vazio não refaz a leitura da conta).
        const readSomething =
          scan.webAcls.length > 0 ||
          scan.ipSets.length > 0 ||
          (scan.complete.size > 0 && scan.deniedAction === null);
        let added = 0;
        let removed = 0;
        if (readSomething) {
          const counts = await this.persistLists(tx, row, scannedLists(scan), scan.complete, at);
          added = counts.added;
          removed = counts.removed;
        }
        await tx.wafRead.upsert({
          where: { cloudAccountId: row.id },
          create: {
            tenantId: row.tenantId,
            cloudAccountId: row.id,
            state,
            deniedAction: scan.deniedAction,
            attemptedAt: at,
            ...(readSomething && { readAt: at, webAcls: webAclSummaries(scan.webAcls, at) }),
          },
          update: {
            state,
            deniedAction: scan.deniedAction,
            attemptedAt: at,
            ...(readSomething && { readAt: at, webAcls: webAclSummaries(scan.webAcls, at) }),
          },
        });
        return { status: 'recorded', added, removed };
      },
      { timeout: 60_000 },
    );
  }

  private async persistLists(
    tx: Prisma.TransactionClient,
    row: AccountRow,
    lists: ScannedList[],
    complete: ReadonlySet<string>,
    at: Date,
  ): Promise<{ added: number; removed: number }> {
    let added = 0;
    let removed = 0;
    const since = new Date(at.getTime() - CHURN_WINDOW_MS);
    const seen = new Set<string>();
    for (const list of lists) {
      seen.add(list.key);
      const known = await tx.wafList.findUnique({
        where: { cloudAccountId_key: { cloudAccountId: row.id, key: list.key } },
        select: { id: true },
      });
      const recentRemovals =
        known === null
          ? 0
          : await tx.wafListEntry.count({ where: { listId: known.id, removedAt: { gte: since } } });
      const fields = {
        name: list.name,
        description: list.description,
        region: list.region,
        scope: list.scope,
        awsId: list.awsId,
        ipVersion: list.ipVersion,
        usage: listUsage(list.uses),
        origin: listOrigin(list.name, list.description, recentRemovals),
        protected: isProtectedList(list.description),
        usedBy: list.uses.map((use) => ({ ...use })) as Prisma.InputJsonArray,
        entryCount: list.entries.length,
        truncated: list.truncated,
        lastSeenAt: at,
        missingSince: null,
      };
      const saved = await tx.wafList.upsert({
        where: { cloudAccountId_key: { cloudAccountId: row.id, key: list.key } },
        create: {
          tenantId: row.tenantId,
          cloudAccountId: row.id,
          kind: list.kind,
          key: list.key,
          firstSeenAt: at,
          ...fields,
        },
        update: fields,
        select: { id: true },
      });
      const active = await tx.wafListEntry.findMany({
        where: { listId: saved.id, removedAt: null },
        select: { id: true, value: true },
      });
      const diff = diffEntries(active, list.entries);
      if (diff.added.length > 0) {
        const { count } = await tx.wafListEntry.createMany({
          data: diff.added.map((entry) => ({
            tenantId: row.tenantId,
            listId: saved.id,
            kind: entry.kind,
            value: entry.value,
            firstSeenAt: at,
          })),
        });
        added += count;
      }
      if (diff.removed.length > 0) {
        const { count } = await tx.wafListEntry.updateMany({
          where: { id: { in: diff.removed }, removedAt: null },
          data: { removedAt: at },
        });
        removed += count;
      }
    }
    // As listas que sumiram de um escopo lido por inteiro: os valores delas saem.
    const stored = await tx.wafList.findMany({
      where: { cloudAccountId: row.id, missingSince: null },
      select: { id: true, key: true, scope: true, region: true },
    });
    for (const list of stored) {
      if (seen.has(list.key) || !wasFullyRead(list, complete)) continue;
      await tx.wafList.update({ where: { id: list.id }, data: { missingSince: at, entryCount: 0 } });
      const { count } = await tx.wafListEntry.updateMany({
        where: { listId: list.id, removedAt: null },
        data: { removedAt: at },
      });
      removed += count;
    }
    return { added, removed };
  }
}
