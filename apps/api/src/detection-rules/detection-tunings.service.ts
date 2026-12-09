import { ForbiddenException, Injectable } from '@nestjs/common';
import {
  AWS_WAF_LOG_GROUP_PREFIX,
  canReadDetectionRules,
  canWriteDetectionRules,
  DEFAULT_LOGIN_TUNING,
  type DetectionTuning,
  type DetectionTuningList,
  type DetectionTuningScenario,
  type DetectionTuningStored,
  type DetectionTuningWafSignal,
  type DetectionTuningWrite,
  isCoverageSourceOn,
  LOGIN_TUNING_SCENARIO,
  loginTuningSchema,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { sourceStates } from '../detection-coverage/coverage.js';
import type { Prisma } from '../generated/prisma/client.js';
import { loginTuningOf, visitorHeaderOf } from './tuning.js';

/** A primeira vez que o caso de uso ganha parâmetros neste cliente ("Implementar") e as mudanças seguintes. */
export const TUNING_IMPLEMENT_ACTION = 'detection_tuning.implement';
export const TUNING_UPDATE_ACTION = 'detection_tuning.update';

const TUNING_SELECT = {
  scenarioId: true,
  values: true,
  enabled: true,
  visitorHeader: true,
  createdAt: true,
  createdBy: true,
  updatedAt: true,
  updatedBy: true,
} as const satisfies Prisma.DetectionTuningSelect;
type TuningRow = Prisma.DetectionTuningGetPayload<{ select: typeof TUNING_SELECT }>;

/** O ajuste gravado como o contrato o descreve; fora do formato, como se não houvesse (vale o padrão). */
function storedOf(row: TuningRow | null): DetectionTuning['tuning'] {
  if (row === null) return null;
  const values = loginTuningSchema.safeParse(row.values);
  if (!values.success) return null;
  return {
    values: values.data,
    enabled: row.enabled,
    createdAt: row.createdAt.toISOString(),
    createdBy: row.createdBy,
    updatedAt: row.updatedAt.toISOString(),
    updatedBy: row.updatedBy,
  };
}

/**
 * Os parâmetros dos casos de uso do padrão da Verax no cliente da sessão (`@verax/shared` `detection-tuning.ts`). Ler é
 * dos administradores; implementar, mudar e desligar, do administrador do cliente e da equipe da Verax
 * (`canWriteDetectionRules`; a rota pede `cloud_accounts:write`). Toda escrita vai para a trilha do cliente, com o antes e
 * o depois. O worker lê o ajuste ligado a cada passagem (`tuning.ts`).
 */
@Injectable()
export class DetectionTuningsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  async list(auth: RequestAuth): Promise<DetectionTuningList> {
    if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
    const db = this.prisma.scoped();
    const [row, albSources] = await Promise.all([
      db.detectionTuning.findFirst({ where: { scenarioId: LOGIN_TUNING_SCENARIO }, select: TUNING_SELECT }),
      db.awsSource.findMany({
        where: { kind: 'elb_logs', cloudAccount: { status: 'active' } },
        select: { kind: true, state: true },
      }),
    ]);
    const alb = sourceStates({ awsSources: albSources, accounts: [], agents: [] }).get('alb') ?? 'missing';
    return {
      items: [this.itemOf(row, isCoverageSourceOn(alb))],
      canWrite: canWriteDetectionRules(auth.role),
    };
  }

  /** Implementa (a primeira vez) ou muda o ajuste; `enabled: false` desliga (vale o padrão) sem perder os valores. */
  async write(
    auth: RequestAuth,
    scenarioId: DetectionTuningScenario,
    input: DetectionTuningWrite,
  ): Promise<DetectionTuningStored> {
    const tenantId = this.prisma.scopeTenantId();
    this.audit.describe({ action: TUNING_UPDATE_ACTION, resourceType: 'tenant', resourceId: tenantId });
    if (!canWriteDetectionRules(auth.role)) throw new ForbiddenException();
    await this.lockTenant(tenantId);
    const db = this.prisma.scoped();
    const current = await db.detectionTuning.findFirst({ where: { scenarioId }, select: TUNING_SELECT });
    const values = { ...input.values } as Prisma.InputJsonObject;
    // Ausente (o painel de antes), fica o gravado; null apaga.
    const header = input.visitorHeader === undefined ? {} : { visitorHeader: input.visitorHeader };
    const row =
      current === null
        ? await db.detectionTuning.create({
            data: {
              scenarioId,
              values,
              enabled: input.enabled,
              ...header,
              // Quem implementou vem da sessão, nunca do corpo.
              createdBy: auth.userId,
              updatedBy: auth.userId,
            } as Prisma.DetectionTuningUncheckedCreateInput,
            select: TUNING_SELECT,
          })
        : await db.detectionTuning.update({
            where: { tenantId_scenarioId: { tenantId, scenarioId } },
            data: { values, enabled: input.enabled, ...header, updatedBy: auth.userId },
            select: TUNING_SELECT,
          });
    const after = storedOf(row);
    // O que a API grava passou pelo mesmo schema: fora dele, é defeito nosso.
    if (after === null) throw new Error('ajuste gravado fora do contrato');
    this.audit.describe({
      action: current === null ? TUNING_IMPLEMENT_ACTION : TUNING_UPDATE_ACTION,
      ...(current !== null && {
        before: { scenarioId, ...storedOf(current), visitorHeader: current.visitorHeader },
      }),
      after: { scenarioId, ...after, visitorHeader: row.visitorHeader },
    });
    return after;
  }

  /**
   * O sinal do WAF da 990406 no cliente da sessão: o cabeçalho do visitante gravado, o que o motor usa (com o ajuste
   * ligado) e se o log do WAF é lido pelas consultas agregadas. À parte da lista (`@verax/shared`, `detectionTuningWafSignalSchema`).
   */
  async wafSignal(auth: RequestAuth, scenarioId: DetectionTuningScenario): Promise<DetectionTuningWafSignal> {
    if (!canReadDetectionRules(auth.role)) throw new ForbiddenException();
    const db = this.prisma.scoped();
    const [row, groups] = await Promise.all([
      db.detectionTuning.findFirst({ where: { scenarioId }, select: { enabled: true, visitorHeader: true } }),
      db.awsSource.count({
        where: {
          kind: 'cloudwatch_log_group',
          resourceId: { startsWith: AWS_WAF_LOG_GROUP_PREFIX },
          authorizedAt: { not: null },
          revokedAt: null,
          state: 'collecting',
          cloudAccount: { status: 'active' },
        },
      }),
    ]);
    const stored = row?.visitorHeader ?? null;
    return {
      scenarioId,
      visitorHeader:
        stored !== null && visitorHeaderOf({ enabled: true, visitorHeader: stored }) !== null ? stored : null,
      effectiveVisitorHeader: visitorHeaderOf(row),
      wafOn: groups > 0,
    };
  }

  private itemOf(row: TuningRow | null, sourceOn: boolean): DetectionTuning {
    const tuning = storedOf(row);
    return {
      scenarioId: LOGIN_TUNING_SCENARIO,
      effective: loginTuningOf(row),
      defaults: DEFAULT_LOGIN_TUNING,
      tuning,
      sourceOn,
    };
  }

  /** Dois pedidos ao mesmo tempo não criam duas linhas (a segunda vira mudança da primeira). */
  private async lockTenant(tenantId: string): Promise<void> {
    await this.prisma.db()
      .$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`verax:detection-tunings:${tenantId}`}))`;
  }
}
