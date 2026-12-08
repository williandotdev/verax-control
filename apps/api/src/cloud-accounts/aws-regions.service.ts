import { HttpStatus, Inject, Injectable } from '@nestjs/common';
import {
  AWS_MAX_ACCOUNT_REGIONS_LISTED,
  AWS_MAX_EXCLUDED_REGIONS,
  AWS_REGION_EXCLUDED_STATE_CODE,
  type AwsAccountRegion,
  type AwsAccountRegions,
  type AwsOnboardingErrorCode,
  type AwsSourceFeatures,
  type AwsSourceKind,
  isAwsRegion,
  isAwsSourceCollectable,
} from '@verax/shared';
import { lockAwsOnboarding, requestAwsDiscovery } from '../aws/discovery/discovery-runs.js';
import { readPriority, readRoom, takeRoom } from '../aws/discovery/discovery-store.js';
import { entersRole } from '../aws/onboarding/account-access.js';
import { SOURCE_SELECT, sourceDetails, type SourceRow } from '../aws/onboarding/onboarding-view.js';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { awsSourceFeatures } from '../common/config/web-logs.js';
import { ApiError } from '../common/http/api-error.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';

const NOT_FOUND = 'Conta não encontrada';

const ACCOUNT_SELECT = {
  id: true,
  tenantId: true,
  provider: true,
  status: true,
  regions: true,
  awsDiscoveredRegions: true,
  connection: true,
  connectionError: true,
  checkRequestedAt: true,
  ingestFrom: true,
} as const satisfies Prisma.CloudAccountSelect;
type AccountRow = Prisma.CloudAccountGetPayload<{ select: typeof ACCOUNT_SELECT }>;

/** A fonte que está na leitura: autorizada (pelo cliente ou por padrão) e não revogada. */
const READING = { authorizedAt: { not: null }, revokedAt: null } as const;

/** Quantas fontes a trilha lista por mudança (o total fica sempre no `count`), para o registro caber nela. */
const AUDIT_SOURCES_MAX = 100;

/** O que a trilha guarda de uma fonte que saiu ou voltou com a região: o que a identifica. Nenhum conteúdo de log. */
function sourceRef(row: Pick<SourceRow, 'id' | 'kind' | 'resourceId'>) {
  return { id: row.id, kind: row.kind, resourceId: row.resourceId };
}

function listed<T>(rows: readonly T[]): { count: number; sources: T[] } {
  return { count: rows.length, sources: rows.slice(0, AUDIT_SOURCES_MAX) };
}

/** O dia de hoje em UTC, para a coluna `DATE`: a fonte que volta com a região é lida a partir do dia da volta. */
function utcDay(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}

function refusal(status: HttpStatus, message: string, code: AwsOnboardingErrorCode): ApiError {
  return new ApiError(status, message, code);
}

/**
 * As regiões da leitura de uma conta AWS (a aba "Regiões"; `packages/shared/src/aws-regions.ts`), pelo escopo da
 * sessão, com as mesmas permissões e a mesma trilha das fontes em "Fora da leitura" (`aws-onboarding.service.ts`):
 * todos leem; administradores tiram e devolvem. A API nunca fala com a AWS: grava a escolha, e quem chama a AWS (o
 * worker) a respeita pela regra de `aws/onboarding/region-exclusions.ts`.
 *
 * - **Tirar uma região** (`exclude`): grava a exclusão com quem e quando, e as fontes dela que estavam na leitura saem
 *   (como no "Remover da leitura": revogadas, com o motivo `region_excluded`). A sondagem pedida numa delas é desfeita:
 *   nada é lido na região. Tirar nunca é bloqueado, nem com a conta desativada.
 * - **Devolver** (`include`): a exclusão sai, e as fontes que saíram com a região voltam à leitura a partir de hoje, sem
 *   histórico, nos mesmos tetos da leitura por padrão e pela mesma ordem de valor para a segurança. A que não cabe no
 *   teto, a de um tipo que este nó não coleta e o balanceador (que pede a ciência da estimativa de volume) ficam fora,
 *   como a que alguém tirou: voltam pelo "Voltar a ler". A que alguém tirou sozinha antes continua fora. Na conta em que
 *   o nó entra, uma descoberta é pedida, para a região ser lida de novo.
 * - O lock da conta (`lockAwsOnboarding`) serializa as duas com a autorização pelo painel e a gravação da descoberta.
 */
@Injectable()
export class AwsRegionsService {
  /** Célula compartilhada: a descoberta ainda não roda lá. */
  private readonly sharedCell: boolean;
  private readonly features: AwsSourceFeatures;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
    @Inject(APP_CONFIG)
    config: Pick<AppConfig, 'cell' | 'NODE_MODE' | 'AWS_WEB_LOGS_ENABLED'>,
  ) {
    this.sharedCell = config.cell !== null;
    this.features = awsSourceFeatures(config);
  }

  async get(id: string): Promise<AwsAccountRegions> {
    return this.view(await this.find(id));
  }

  async exclude(auth: RequestAuth, id: string, region: string): Promise<AwsAccountRegions> {
    this.audit.describe({
      action: 'cloud_account.aws_region_excluded',
      resourceType: 'cloud_account',
      resourceId: id,
    });
    const account = await this.find(id);
    await lockAwsOnboarding(this.prisma.db(), id);
    const db = this.prisma.scoped();
    const exclusions = await db.awsRegionExclusion.findMany({
      where: { cloudAccountId: id },
      select: { region: true },
    });
    if (exclusions.some((row) => row.region === region)) {
      throw refusal(HttpStatus.CONFLICT, 'Esta região já está fora da leitura.', 'REGION_ALREADY_EXCLUDED');
    }
    if (exclusions.length >= AWS_MAX_EXCLUDED_REGIONS) {
      throw refusal(
        HttpStatus.CONFLICT,
        'Esta conta já tem o máximo de regiões fora da leitura.',
        'REGION_LIMIT_REACHED',
      );
    }
    const now = new Date();
    const created = await db.awsRegionExclusion.create({
      data: {
        tenantId: account.tenantId,
        cloudAccountId: id,
        region,
        excludedAt: now,
        excludedBy: auth.userId,
      },
      select: { excludedAt: true },
    });
    // As fontes da região que estavam na leitura saem dela, com o motivo. As do cadastro não têm região (`global`).
    const reading = await db.awsSource.findMany({
      where: { cloudAccountId: id, region, origin: 'discovered', ...READING },
      select: SOURCE_SELECT,
      orderBy: [{ kind: 'asc' }, { resourceId: 'asc' }],
    });
    if (reading.length > 0) {
      await db.awsSource.updateMany({
        where: { id: { in: reading.map((row) => row.id) }, ...READING },
        data: {
          revokedAt: now,
          state: 'revoked',
          stateCode: AWS_REGION_EXCLUDED_STATE_CODE,
          stateSince: now,
        },
      });
    }
    // O "Tentar de novo" ainda sem resposta numa fonte da região: desfeito, para o worker não ler nada nela.
    await db.awsSource.updateMany({
      where: { cloudAccountId: id, region, probeRequestedAt: { not: null } },
      data: { probeRequestedAt: null },
    });
    this.audit.describe({
      before: { region, read: true },
      after: {
        region,
        read: false,
        excludedAt: created.excludedAt.toISOString(),
        revoked: listed(reading.map(sourceRef)),
      },
    });
    return this.view(account);
  }

  async include(id: string, region: string): Promise<AwsAccountRegions> {
    this.audit.describe({
      action: 'cloud_account.aws_region_included',
      resourceType: 'cloud_account',
      resourceId: id,
    });
    const account = await this.find(id);
    if (account.status !== 'active') {
      throw new ApiError(HttpStatus.BAD_REQUEST, 'Reative o monitoramento antes de devolver uma região.');
    }
    await lockAwsOnboarding(this.prisma.db(), id);
    const db = this.prisma.scoped();
    const exclusion = await db.awsRegionExclusion.findFirst({
      where: { cloudAccountId: id, region },
      select: { id: true, excludedAt: true, excludedBy: true },
    });
    if (exclusion === null) {
      throw refusal(HttpStatus.CONFLICT, 'Esta região já está na leitura.', 'REGION_NOT_EXCLUDED');
    }
    await db.awsRegionExclusion.delete({ where: { id: exclusion.id }, select: { id: true } });

    // As fontes que saíram com a região, pela ordem de valor para a segurança, enquanto couberem nos tetos.
    const left = await db.awsSource.findMany({
      where: { cloudAccountId: id, region, state: 'revoked', stateCode: AWS_REGION_EXCLUDED_STATE_CODE },
      select: SOURCE_SELECT,
      orderBy: [{ kind: 'asc' }, { resourceId: 'asc' }],
    });
    const ordered = left
      .map((row) => ({ row, kind: row.kind as AwsSourceKind, details: sourceDetails(row.details) }))
      .sort((a, b) => readPriority(a) - readPriority(b));
    const room = await readRoom(db, id, this.features);
    const back: SourceRow[] = [];
    const out: SourceRow[] = [];
    for (const { row, kind, details } of ordered) {
      const returns =
        kind !== 'elb_logs' &&
        isAwsSourceCollectable(kind, this.features) &&
        takeRoom(room, kind, details, this.features);
      (returns ? back : out).push(row);
    }
    const now = new Date();
    if (back.length > 0) {
      await db.awsSource.updateMany({
        where: { id: { in: back.map((row) => row.id) }, state: 'revoked' },
        data: {
          revokedAt: null,
          collectFrom: utcDay(now),
          state: 'authorized',
          stateCode: 'awaiting_collector',
          stateSince: now,
        },
      });
    }
    // As que não voltam ficam fora da leitura como a que alguém tirou: o motivo da região não vale mais.
    if (out.length > 0) {
      await db.awsSource.updateMany({
        where: { id: { in: out.map((row) => row.id) }, state: 'revoked' },
        data: { stateCode: null, stateSince: now },
      });
    }
    // A região volta a ser lida: na conta em que o nó entra, uma descoberta (se outra já não está pedida).
    const discovery =
      !this.sharedCell && account.checkRequestedAt === null && entersRole(account)
        ? await requestAwsDiscovery(this.prisma.db(), {
            tenantId: account.tenantId,
            cloudAccountId: id,
            trigger: 'scheduled',
            now,
          })
        : null;
    this.audit.describe({
      before: {
        region,
        read: false,
        excludedAt: exclusion.excludedAt.toISOString(),
        excludedBy: exclusion.excludedBy,
      },
      after: {
        region,
        read: true,
        restored: listed(back.map(sourceRef)),
        ...(out.length > 0 && { notRestored: listed(out.map(sourceRef)) }),
        collectFrom: now.toISOString().slice(0, 10),
        ...(discovery !== null && { discoveryRunId: discovery.run.id }),
      },
    });
    return this.view(account);
  }

  // --- Leitura ---

  private async find(id: string): Promise<AccountRow> {
    const row = await this.prisma.scoped().cloudAccount.findUnique({ where: { id }, select: ACCOUNT_SELECT });
    if (!row) throw new ApiError(HttpStatus.NOT_FOUND, NOT_FOUND);
    if (row.provider !== 'aws')
      throw new ApiError(HttpStatus.BAD_REQUEST, 'Só uma conta AWS tem regiões da AWS.');
    return row;
  }

  /**
   * As regiões da conta como a aba as mostra, sempre lidas de novo: as habilitadas que a última descoberta leu, as com
   * recurso ou fonte, as do cadastro, as das fontes conhecidas e as fora da leitura. Primeiro as com mais fontes.
   */
  private async view(account: AccountRow): Promise<AwsAccountRegions> {
    const db = this.prisma.scoped();
    const [current, completed, exclusions, all, reading] = await Promise.all([
      db.cloudAccount.findUnique({ where: { id: account.id }, select: ACCOUNT_SELECT }),
      db.awsDiscoveryRun.findFirst({
        where: { cloudAccountId: account.id, status: { in: ['succeeded', 'partial'] } },
        orderBy: [{ finishedAt: 'desc' }, { id: 'desc' }],
        select: { regions: true },
      }),
      db.awsRegionExclusion.findMany({
        where: { cloudAccountId: account.id },
        select: { region: true, excludedAt: true },
      }),
      db.awsSource.groupBy({
        by: ['region'],
        where: { cloudAccountId: account.id, origin: 'discovered' },
        _count: { _all: true },
      }),
      db.awsSource.groupBy({
        by: ['region'],
        where: { cloudAccountId: account.id, origin: 'discovered', ...READING },
        _count: { _all: true },
      }),
    ]);
    const row = current ?? account;
    const excludedAt = new Map(exclusions.map((item) => [item.region, item.excludedAt]));
    const sources = new Map(all.map((item) => [item.region, item._count._all]));
    const read = new Map(reading.map((item) => [item.region, item._count._all]));
    const known = new Set(
      [
        ...(completed?.regions ?? []),
        ...row.awsDiscoveredRegions,
        ...row.regions,
        ...sources.keys(),
        ...excludedAt.keys(),
      ].filter(isAwsRegion),
    );
    const regions = [...known]
      .map((region): AwsAccountRegion => ({
        region,
        read: !excludedAt.has(region),
        excludedAt: excludedAt.get(region)?.toISOString() ?? null,
        sources: sources.get(region) ?? 0,
        readSources: read.get(region) ?? 0,
      }))
      .sort((a, b) => b.sources - a.sources || a.region.localeCompare(b.region))
      .slice(0, AWS_MAX_ACCOUNT_REGIONS_LISTED);
    return { cloudAccountId: row.id, regions };
  }
}
