import { createHash } from 'node:crypto';
import { mitreTacticsOfTechnique } from '@verax/shared';
import { type ActiveException, matchingException } from '../alerts/exception-match.js';
import { type FindingDraft, severityOfLevel } from '../alerts/finding-draft.js';
import type { SeveritySignal } from '../alerts/severity-adjust.js';
import { errorKind } from '../common/logger/error-kind.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { type CompiledIoc, loadTenantDetections, type SharedIocSource } from './compile.js';
import {
  detectionResource,
  IOC_FINDING_RULE,
  IOC_FINDING_SOURCES,
  SHARED_FINDING_RULE,
  SHARED_RULE_LEVELS,
  TENANT_RULE_IDS,
  TENANT_RULES,
} from './tenant-rules.js';

/**
 * O endereço de uma lista de IOCs como origem de um alerta de outra fonte (990602): o passo depois da gravação de cada
 * achado (`FindingStore.persist`), para todos os coletores.
 *
 * - Barato: as regras de IOC de cada cliente (com o índice de redes das listas) ficam na memória e são relidas a cada
 *   minuto; o achado sem endereço, de outra fonte ou de uma regra por cliente nem chega a consultar nada.
 * - O achado novo acompanha o alerta: a mesma conta, a mesma fonte de log, o evento dele (o `alertEvent` enxuto e
 *   mascarado e o `rawEventId`) e o endereço; o recurso é a regra do cliente (`detection:<id>`), e o evento leva o nome dela e a regra do alerta. É um por regra,
 *   endereço e fonte de log, com a versão na hora cheia do alerta: a rajada de alertas do mesmo endereço é um achado em
 *   aberto, e a releitura do alerta cai na mesma chave.
 * - A exceção do cliente para a 990602 vale como em qualquer achado (a ampla, pelo `FindingStore`).
 * - Observando (a regra nova, nas primeiras 24 h), só conta: a regra soma a detecção, e nenhum achado é gravado.
 * - Nunca lança: a leitura que falha vira nenhuma regra e um aviso no log (só o tipo do erro), e o alerta segue como sempre.
 *
 * Com a lista gerenciada da inteligência compartilhada (`shared`): o alerta de origem com um indicador em vigor ganha o
 * sinal `ip_seen_elsewhere` na severidade ajustada (`sharedSignal`, eleva um degrau, fraco: até alto); os indicadores
 * confirmados em clientes bastantes (`SHARED_INTEL_ALERT_MIN_CUSTOMERS`) entram também como mais uma regra de IOC, com o
 * achado acompanhante 990605 ("Indicador visto em outro cliente da Verax, em outro alerta", nível 10).
 */

export interface IocCompanion {
  draft: FindingDraft;
  /** O id da regra do cliente. */
  ruleId: string;
  alerting: boolean;
  exception: ActiveException | null;
}

export interface IocWatchOptions {
  /** Quanto tempo as regras lidas de um cliente valem. */
  ttlMs?: number;
  logger?: { warn(fields: object, message: string): void };
  /** A lista gerenciada da inteligência compartilhada (`shared-intel/managed-list.ts`); sem ela, só as do cliente. */
  shared?: SharedIocSource;
}

interface TenantIocs {
  rules: readonly CompiledIoc[];
  exceptions: readonly ActiveException[];
}

const MAX_COUNTED = 5_000;
const NOTHING: TenantIocs = { rules: [], exceptions: [] };
const SOURCES: ReadonlySet<string> = new Set(IOC_FINDING_SOURCES);
/** O sinal da severidade vale também nos alertas do balanceador (o 990605 não: o tráfego já tem o 990604). */
const SIGNAL_SOURCES: ReadonlySet<string> = new Set([...IOC_FINDING_SOURCES, 'alb']);
const IOC_COMPANION_RULES = [IOC_FINDING_RULE, SHARED_FINDING_RULE];
const hourOf = (iso: string): string => {
  const at = new Date(iso);
  at.setUTCMinutes(0, 0, 0);
  return at.toISOString();
};

export class IocWatch {
  private readonly cache = new Map<string, { at: number; value: Promise<TenantIocs> }>();
  private readonly counted = new Set<string>();
  private readonly ttlMs: number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly options: IocWatchOptions = {},
  ) {
    this.ttlMs = options.ttlMs ?? 60_000;
  }

  /** A lista gerenciada da inteligência compartilhada (o painel e o motor do balanceador a leem daqui). */
  get shared(): SharedIocSource | undefined {
    return this.options.shared;
  }

  /** O alerta entra na procura: de uma fonte de detecção, com endereço, e não de uma regra por cliente. */
  static watches(draft: Pick<FindingDraft, 'sourceIp' | 'logSource' | 'ruleId'>): boolean {
    return draft.sourceIp !== null && SOURCES.has(draft.logSource) && !TENANT_RULE_IDS.has(draft.ruleId);
  }

  /** Os achados 990602 do alerta: um por regra de IOC cuja lista tem o endereço dele. */
  async companions(draft: FindingDraft, now: Date): Promise<IocCompanion[]> {
    if (!IocWatch.watches(draft) || draft.sourceIp === null) return [];
    const { rules, exceptions } = await this.forTenant(draft.tenantId, now);
    const ip = draft.sourceIp;
    return rules
      .filter((rule) => rule.findings && rule.index.hasText(ip))
      .map((rule) => {
        const companion = companionOf(draft, rule, ip);
        return {
          draft: companion,
          ruleId: rule.id,
          alerting: rule.alerting,
          exception: matchingException(companion, exceptions, now),
        };
      });
  }

  /**
   * O sinal da severidade ajustada: o endereço de origem do alerta está na lista gerenciada da inteligência compartilhada
   * (confirmado como atacante num incidente de outro cliente da Verax), com qualquer número de clientes. Eleva, fraco (no
   * máximo até alto). Null sem lista, sem endereço ou num achado das regras por cliente. Nunca lança.
   */
  async sharedSignal(
    draft: Pick<FindingDraft, 'tenantId' | 'sourceIp' | 'logSource' | 'ruleId'>,
    now: Date,
  ): Promise<SeveritySignal | null> {
    const shared = this.options.shared;
    const ip = draft.sourceIp;
    if (shared === undefined || ip === null || !SIGNAL_SOURCES.has(draft.logSource)) return null;
    if (TENANT_RULE_IDS.has(draft.ruleId)) return null;
    const list = await shared.forTenant(draft.tenantId, now);
    if (list === null || !list.signals.hasText(ip)) return null;
    return {
      code: 'ip_seen_elsewhere',
      direction: 'up',
      strength: 'weak',
      text: 'O IP de origem foi confirmado como atacante num incidente de outro cliente da Verax (proteção compartilhada).',
    };
  }

  /** Soma cada achado novo uma vez na contagem da regra (a lista gerenciada não tem contagem). Nunca lança. */
  async count(tenantId: string, companions: readonly IocCompanion[]): Promise<void> {
    for (const { draft, ruleId } of companions) {
      if (draft.ruleId === SHARED_FINDING_RULE) continue;
      const id = draft.recurrence?.sourceEventId ?? draft.sourceEventId;
      if (this.counted.has(id)) continue;
      if (this.counted.size >= MAX_COUNTED) this.counted.clear();
      this.counted.add(id);
      const at = new Date(draft.occurredAt);
      try {
        const db = this.prisma.forTenant(tenantId);
        await db.detectionRule.updateMany({ where: { id: ruleId }, data: { matchCount: { increment: 1 } } });
        await db.detectionRule.updateMany({
          where: { id: ruleId, OR: [{ lastMatchAt: null }, { lastMatchAt: { lt: at } }] },
          data: { lastMatchAt: at },
        });
      } catch (error) {
        this.options.logger?.warn(
          { err: errorKind(error) },
          'regras por cliente: falha ao somar a detecção de IOC',
        );
      }
    }
  }

  private forTenant(tenantId: string, now: Date): Promise<TenantIocs> {
    const cached = this.cache.get(tenantId);
    if (cached !== undefined && now.getTime() - cached.at < this.ttlMs) return cached.value;
    const value = this.read(tenantId, now);
    this.cache.set(tenantId, { at: now.getTime(), value });
    return value;
  }

  private async read(tenantId: string, now: Date): Promise<TenantIocs> {
    try {
      const detections = await loadTenantDetections(this.prisma, tenantId, now, this.options.shared);
      const rules = detections.iocs.filter((rule) => rule.findings);
      if (rules.length === 0) return NOTHING;
      const rows = await this.prisma.forTenant(tenantId).alertException.findMany({
        where: {
          ruleId: { in: IOC_COMPANION_RULES },
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        },
        select: { id: true, ruleId: true, field: true, value: true, expiresAt: true },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
      return {
        rules,
        exceptions: rows,
      };
    } catch (error) {
      this.options.logger?.warn(
        { err: errorKind(error) },
        'regras por cliente: falha na leitura das listas de IOCs; os alertas seguem sem elas',
      );
      return NOTHING;
    }
  }
}

/** O achado 990602 (990605, da lista gerenciada) de um alerta e de uma regra de IOC. */
export function companionOf(draft: FindingDraft, rule: CompiledIoc, ip: string): FindingDraft {
  const ruleId = rule.shared === true ? SHARED_FINDING_RULE : IOC_FINDING_RULE;
  const level = rule.shared === true ? SHARED_RULE_LEVELS[SHARED_FINDING_RULE] : rule.level;
  const identity = [ruleId, draft.accountId, rule.id, ip.toLowerCase(), draft.logSource, level].join('|');
  const key = `detection/ioc:${createHash('sha256').update(identity, 'utf8').digest('hex').slice(0, 40)}`;
  const version = hourOf(draft.occurredAt);
  return {
    tenantId: draft.tenantId,
    accountId: draft.accountId,
    source: draft.source,
    sourceEventId: key,
    ...(draft.rawEventId !== undefined && { rawEventId: draft.rawEventId }),
    // O evento do alerta, enxuto e mascarado (`alerts/alert-event.ts`): o detalhe do achado novo mostra o mesmo evento sem
    // o indexer, que só o tem por 7 dias.
    ...(draft.alertEvent !== undefined && { alertEvent: draft.alertEvent }),
    occurredAt: draft.occurredAt,
    severity: severityOfLevel(level),
    ruleId,
    ruleLevel: level,
    title: TENANT_RULES[ruleId].title,
    logSource: draft.logSource,
    eventName: `${rule.name} (alerta da regra ${draft.ruleId})`.slice(0, 256),
    region: draft.region,
    resource: detectionResource(rule.id),
    actorUser: draft.actorUser,
    actorType: draft.actorType,
    accessKeyId: draft.accessKeyId,
    sourceIp: ip,
    // A regra do cliente só traz a técnica: a tática sai da matriz do ATT&CK (`mitreTacticsOfTechnique`).
    mitreTactics: mitreTacticsOfTechnique(rule.technique),
    mitreTechniques: rule.technique === null ? [] : [rule.technique],
    recurrence: { lastSeenAt: version, chainKey: key, sourceEventId: `${key}@${version}` },
  };
}
