import { createHash } from 'node:crypto';
import {
  DETECTION_RULE_SPEC_SCHEMAS,
  DETECTION_RULES_LIMIT,
  DETECTION_LIST_ENTRIES_LIMIT,
  DETECTION_LISTS_LIMIT,
  type DetectionRateKey,
  type DetectionRuleKind,
  type DetectionRuleMode,
  detectionListFits,
  detectionSpecLists,
  detectionUaFamilies,
  type IocMatchSpec,
  isDetectionRuleObserving,
  type RouteRateSpec,
} from '@verax/shared';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { compileRouteGlob, type RouteGlob } from '../weblogs/routes.js';
import { IpIndex } from './ip-index.js';
import { SHARED_ALB_RULE, SHARED_INTEL_RULE_ID, SHARED_RULE_LEVELS } from './tenant-rules.js';

/**
 * As regras de um cliente como o worker as usa: lidas do banco a cada passagem (a mudança pelo painel vale na seguinte, sem
 * reiniciar), conferidas pelo schema do tipo (a linha fora do formato fica de fora, em vez de parar a coleta) e compiladas
 * (a rota em segmentos, os filtros em conjuntos, as listas num índice de redes).
 */

interface CompiledRule {
  /** O id da regra do cliente (`DetectionRule.id`). */
  id: string;
  name: string;
  level: number;
  technique: string | null;
  /** Fora da observação: o achado é gravado. Observando, só conta. */
  alerting: boolean;
}

export interface CompiledRouteRate extends CompiledRule {
  sourceId: string | null;
  host: string | null;
  /** O caminho como foi cadastrado (vai para a evidência). */
  path: string;
  glob: RouteGlob;
  methods: ReadonlySet<string> | null;
  /** As centenas do status (2 a 5). */
  statusClasses: ReadonlySet<number> | null;
  families: ReadonlySet<string> | null;
  key: DetectionRateKey;
  threshold: number;
  windowMinutes: number;
  /** As listas de isenção: o endereço delas não conta. */
  allow: IpIndex | null;
  /**
   * O que muda a contagem: a rota, o host e os filtros. O limite, a janela e as isenções não entram (as contagens por
   * minuto servem a qualquer limite): mudar um deles não zera o que já foi contado.
   */
  signature: string;
}

export interface CompiledIoc extends CompiledRule {
  /** Os endereços e as faixas das listas `ip_cidr`. */
  index: IpIndex;
  /** As impressões JA4 das listas `ja4` (procuradas no log do WAF, 990603). */
  ja4s: ReadonlySet<string>;
  albTraffic: boolean;
  findings: boolean;
  /**
   * A lista gerenciada pela Verax (inteligência compartilhada, `shared-intel/`): os achados saem como 990604 e 990605, e
   * nenhuma contagem é somada (não há linha de `DetectionRule`).
   */
  shared?: true;
}

/**
 * A lista gerenciada da inteligência compartilhada para um cliente (`shared-intel/managed-list.ts`): `index`, os
 * indicadores que geram alerta (confirmados em clientes bastantes); `signals`, todos os em vigor (elevam a severidade).
 */
export interface SharedIocSource {
  forTenant(tenantId: string, now: Date): Promise<{ index: IpIndex; signals: IpIndex } | null>;
}

/** O nome da lista gerenciada, no evento dos achados dela. */
export const SHARED_INTEL_RULE_NAME = 'Proteção compartilhada da Verax';

/** A lista gerenciada como uma regra de IOC: alerta sempre (a lista já é de indicadores confirmados). */
export function sharedIoc(index: IpIndex): CompiledIoc {
  return {
    id: SHARED_INTEL_RULE_ID,
    name: SHARED_INTEL_RULE_NAME,
    level: SHARED_RULE_LEVELS[SHARED_ALB_RULE],
    technique: null,
    alerting: true,
    index,
    // A lista da Verax só tem endereços: nenhuma impressão JA4 (fora desta fase).
    ja4s: new Set(),
    albTraffic: true,
    findings: true,
    shared: true,
  };
}

/** As regras de um cliente, de todos os balanceadores. */
export interface TenantDetections {
  routeRates: CompiledRouteRate[];
  iocs: CompiledIoc[];
}

/** O que vale para um balanceador: os limites dele (ou de todos) e as listas de IOCs procuradas no tráfego. */
export interface EngineDetections {
  routeRates: readonly CompiledRouteRate[];
  iocs: readonly CompiledIoc[];
}

export const NO_DETECTIONS: TenantDetections = { routeRates: [], iocs: [] };

export function detectionsForSource(all: TenantDetections, sourceId: string): EngineDetections {
  return {
    routeRates: all.routeRates.filter((rule) => rule.sourceId === null || rule.sourceId === sourceId),
    iocs: all.iocs.filter((rule) => rule.albTraffic),
  };
}

/** A linha do banco, só com o que a compilação usa. */
export interface DetectionRuleRow {
  id: string;
  kind: string;
  name: string;
  spec: unknown;
  level: number;
  mitre: string | null;
  mode: string;
  observeUntil: Date | null;
}

const sha = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 32);

/** Compila as regras já lidas, com os valores em vigor de cada lista. A regra que cita lista que não serve sai inteira. */
export function compileDetections(
  rows: readonly DetectionRuleRow[],
  lists: ReadonlyMap<string, { kind: string; purpose: string; values: readonly string[] }>,
  now: Date,
): TenantDetections {
  const out: TenantDetections = { routeRates: [], iocs: [] };
  for (const row of rows) {
    if (row.kind !== 'route_rate' && row.kind !== 'ioc_match') continue;
    const kind: DetectionRuleKind = row.kind;
    const parsed = DETECTION_RULE_SPEC_SCHEMAS[kind].safeParse(row.spec);
    if (!parsed.success) continue;
    const needed = detectionSpecLists(kind, parsed.data);
    const usable = needed.every((need) => {
      const list = lists.get(need.id);
      return list !== undefined && detectionListFits(need, list);
    });
    if (!usable) continue;
    // Só as listas de endereços entram no índice de redes; as de JA4, num conjunto à parte.
    const index = (ids: readonly string[]): IpIndex | null => {
      const addresses = ids.filter((id) => lists.get(id)?.kind === 'ip_cidr');
      if (addresses.length === 0) return null;
      const built = new IpIndex();
      for (const id of addresses) for (const value of lists.get(id)?.values ?? []) built.add(value);
      return built;
    };
    const base: CompiledRule = {
      id: row.id,
      name: row.name,
      level: row.level,
      technique: row.mitre,
      alerting: !isDetectionRuleObserving(
        { mode: row.mode as DetectionRuleMode, observeUntil: row.observeUntil },
        now,
      ),
    };
    if (kind === 'route_rate') {
      const spec = parsed.data as RouteRateSpec;
      out.routeRates.push({
        ...base,
        sourceId: spec.sourceId,
        host: spec.host,
        path: spec.path,
        glob: compileRouteGlob(spec.path),
        methods: spec.methods.length === 0 ? null : new Set(spec.methods),
        statusClasses:
          spec.statusClasses.length === 0
            ? null
            : new Set(spec.statusClasses.map((value) => Number(value.charAt(0)))),
        families: spec.userAgents.length === 0 ? null : new Set(detectionUaFamilies(spec.userAgents)),
        key: spec.key,
        threshold: spec.threshold,
        windowMinutes: spec.windowMinutes,
        allow: index(spec.allowListIds),
        signature: sha([
          row.id,
          spec.path,
          spec.host,
          spec.methods,
          spec.statusClasses,
          spec.userAgents,
          spec.key,
          spec.sourceId,
        ]),
      });
      continue;
    }
    const spec = parsed.data as IocMatchSpec;
    out.iocs.push({
      ...base,
      index: index(spec.listIds) ?? new IpIndex(),
      ja4s: new Set(
        spec.listIds.flatMap((id) => {
          const list = lists.get(id);
          return list?.kind === 'ja4' ? list.values : [];
        }),
      ),
      albTraffic: spec.albTraffic,
      findings: spec.findings,
    });
  }
  return out;
}

/**
 * As regras ligadas de um cliente, com os valores em vigor das listas que elas citam (os vencidos ficam de fora), lidas
 * no escopo dele. Os tetos do cadastro valem também aqui: uma linha a mais, gravada à mão, não passa. Com a lista
 * gerenciada da inteligência compartilhada (`shared`), ela entra como mais uma regra de IOC, no fim.
 */
export async function loadTenantDetections(
  prisma: PrismaService,
  tenantId: string,
  now: Date,
  shared?: SharedIocSource,
): Promise<TenantDetections> {
  const own = await loadOwnDetections(prisma, tenantId, now);
  const managed = shared === undefined ? null : await shared.forTenant(tenantId, now);
  // Só os indicadores que geram alerta entram como regra (os outros só elevam a severidade, `IocWatch.sharedSignal`).
  if (managed === null || managed.index.size === 0) return own;
  return { routeRates: own.routeRates, iocs: [...own.iocs, sharedIoc(managed.index)] };
}

async function loadOwnDetections(
  prisma: PrismaService,
  tenantId: string,
  now: Date,
): Promise<TenantDetections> {
  const db = prisma.forTenant(tenantId);
  const rows = await db.detectionRule.findMany({
    where: { enabled: true },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    take: DETECTION_RULES_LIMIT,
    select: {
      id: true,
      kind: true,
      name: true,
      spec: true,
      level: true,
      mitre: true,
      mode: true,
      observeUntil: true,
    },
  });
  if (rows.length === 0) return NO_DETECTIONS;
  const ids = new Set<string>();
  for (const row of rows) {
    const kind = row.kind as DetectionRuleKind;
    const schema = DETECTION_RULE_SPEC_SCHEMAS[kind] as
      (typeof DETECTION_RULE_SPEC_SCHEMAS)[DetectionRuleKind] | undefined;
    const parsed = schema?.safeParse(row.spec);
    if (parsed?.success === true) for (const need of detectionSpecLists(kind, parsed.data)) ids.add(need.id);
  }
  const lists = new Map<string, { kind: string; purpose: string; values: string[] }>();
  if (ids.size > 0) {
    const found = await db.detectionList.findMany({
      where: { id: { in: [...ids] } },
      take: DETECTION_LISTS_LIMIT,
      select: { id: true, kind: true, purpose: true },
    });
    for (const list of found) lists.set(list.id, { kind: list.kind, purpose: list.purpose, values: [] });
    if (lists.size > 0) {
      const entries = await db.detectionListEntry.findMany({
        where: {
          listId: { in: [...lists.keys()] },
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        },
        take: DETECTION_LISTS_LIMIT * DETECTION_LIST_ENTRIES_LIMIT,
        select: { listId: true, value: true },
      });
      for (const entry of entries) lists.get(entry.listId)?.values.push(entry.value);
    }
  }
  return compileDetections(rows, lists, now);
}
