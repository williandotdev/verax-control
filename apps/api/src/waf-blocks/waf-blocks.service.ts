import { Injectable, Logger } from '@nestjs/common';
import {
  type Paginated,
  type WafAccountRead,
  type WafBlockEntry,
  type WafBlocksOverview,
  type WafBlocksQuery,
  type WafEntryKind,
  type WafListKind,
  type WafListOrigin,
  type WafListSummary,
  type WafListUsage,
  type WafReadState,
  type WafScope,
  wafWebAclSummarySchema,
} from '@verax/shared';
import { z } from 'zod';
import { toPaginated, toPrismaPage } from '../common/http/pagination.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';

const usedBySchema = z.array(z.object({ webAcl: z.string(), rule: z.string() }).loose());

/** `<Web ACL>/<regra>` de cada regra que usa a lista (até 20). */
function usedByOf(json: unknown): string[] {
  const parsed = usedBySchema.safeParse(json);
  if (!parsed.success) return [];
  return [...new Set(parsed.data.map((use) => `${use.webAcl}/${use.rule}`.slice(0, 260)))].slice(0, 20);
}

/**
 * A tela Bloqueios (só leitura): as listas do WAF do cliente da sessão e os valores delas, como a tarefa `waf-blocks`
 * os guardou. Tudo pelo escopo do cliente (`prisma.scoped()`).
 */
@Injectable()
export class WafBlocksService {
  private readonly logger = new Logger(WafBlocksService.name);

  constructor(private readonly prisma: PrismaService) {}

  async overview(): Promise<WafBlocksOverview> {
    const db = this.prisma.scoped();
    const [accounts, lists] = await Promise.all([
      db.cloudAccount.findMany({
        where: { provider: 'aws', status: 'active' },
        select: {
          accountId: true,
          wafReads: { select: { state: true, readAt: true, deniedAction: true, webAcls: true } },
        },
        orderBy: { accountId: 'asc' },
        take: 100,
      }),
      db.wafList.findMany({
        where: { missingSince: null },
        select: {
          id: true,
          kind: true,
          name: true,
          description: true,
          region: true,
          scope: true,
          usage: true,
          origin: true,
          protected: true,
          entryCount: true,
          usedBy: true,
          cloudAccount: { select: { accountId: true } },
        },
        orderBy: [{ usage: 'asc' }, { name: 'asc' }],
        take: 1000,
      }),
    ]);
    return {
      accounts: accounts.map((account): WafAccountRead => {
        const read = account.wafReads[0];
        if (read === undefined) {
          return {
            accountId: account.accountId,
            state: 'pending',
            readAt: null,
            deniedAction: null,
            webAcls: [],
          };
        }
        const webAcls = z.array(wafWebAclSummarySchema).max(50).safeParse(read.webAcls);
        if (!webAcls.success) this.logger.warn('resumo das Web ACLs fora do formato desta versão');
        return {
          accountId: account.accountId,
          state: read.state as WafReadState,
          readAt: read.readAt?.toISOString() ?? null,
          deniedAction: read.deniedAction,
          webAcls: webAcls.success ? webAcls.data : [],
        };
      }),
      lists: lists.map((list): WafListSummary => ({
        id: list.id,
        kind: list.kind as WafListKind,
        name: list.name,
        description: list.description,
        region: list.region,
        scope: list.scope as WafScope,
        usage: list.usage as WafListUsage,
        origin: list.origin as WafListOrigin,
        protected: list.protected,
        entryCount: list.entryCount,
        usedBy: usedByOf(list.usedBy),
        accountId: list.cloudAccount.accountId,
      })),
    };
  }

  async list(query: WafBlocksQuery): Promise<Paginated<WafBlockEntry>> {
    const db = this.prisma.scoped();
    const where: Prisma.WafListEntryWhereInput = {
      removedAt: query.state === 'active' ? null : { not: null },
      ...(query.kind !== undefined && { kind: query.kind }),
      ...(query.q !== undefined && { value: { startsWith: query.q.toLowerCase() } }),
      ...(query.listId !== undefined && { listId: query.listId }),
      list: {
        usage: query.usage,
        ...(query.state === 'active' && { missingSince: null }),
        ...(query.origin !== undefined && { origin: query.origin }),
      },
    };
    const [rows, total] = await Promise.all([
      db.wafListEntry.findMany({
        where,
        select: {
          id: true,
          kind: true,
          value: true,
          firstSeenAt: true,
          removedAt: true,
          list: {
            select: {
              id: true,
              name: true,
              kind: true,
              usage: true,
              origin: true,
              region: true,
              usedBy: true,
              cloudAccount: { select: { accountId: true } },
            },
          },
        },
        orderBy:
          query.state === 'active'
            ? [{ firstSeenAt: 'desc' }, { id: 'desc' }]
            : [{ removedAt: 'desc' }, { id: 'desc' }],
        ...toPrismaPage(query),
      }),
      db.wafListEntry.count({ where }),
    ]);
    return toPaginated(
      rows.map((row) => ({
        id: row.id,
        kind: row.kind as WafEntryKind,
        value: row.value,
        listId: row.list.id,
        listName: row.list.name,
        listKind: row.list.kind as WafListKind,
        usage: row.list.usage as WafListUsage,
        origin: row.list.origin as WafListOrigin,
        accountId: row.list.cloudAccount.accountId,
        region: row.list.region,
        usedBy: usedByOf(row.list.usedBy),
        since: row.firstSeenAt.toISOString(),
        removedAt: row.removedAt?.toISOString() ?? null,
        blockedRequests: null,
      })),
      total,
      query,
    );
  }
}
