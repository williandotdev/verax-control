import { SHARED_INTEL_PUBLIC_KEYS, type SharedIntelEntry, type SharedIntelStatus } from '@verax/shared';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { IpIndex } from '../detection-rules/ip-index.js';
import { indicatorAddress, isExcludedOnNode } from './excluded-networks.js';
import { tenantAllowIndex } from './indicators.js';
import { openSharedIntelList, type SharedIntelRefusal } from './signed-list.js';

/**
 * A lista de IOCs gerenciada pela Verax (inteligência compartilhada) como o nó a usa: a última lista assinada que a
 * sincronização trouxe (`ControlPlaneSync.sharedIntel`), conferida de novo a cada leitura (chave fixada, assinatura,
 * contrato e validade), sem:
 * - os indicadores vencidos (`expiresOn` antes de hoje);
 * - os que o próprio nó mandou e só ele confirmou (`customers` 1 e o valor em `sharedIntelReported`): não foram vistos
 *   em outro cliente;
 * - os das grandes nuvens e CDNs e das redes possivelmente compartilhadas (`excluded-networks.ts`; a tabela de ASN deste
 *   nó pode ser mais nova que a de quem mandou);
 * - os que caem numa lista de isenção (`allow`) do cliente.
 *
 * Só endereços nesta fase (o JA4 entra quando alguma fonte o tiver). O cliente não edita a lista: ela não está nas
 * tabelas das regras dele, e a tela só mostra se está ligada e quantos indicadores tem.
 */

export interface ManagedList {
  version: string;
  issuedAt: string;
  /** Os indicadores de endereço em vigor neste nó (antes das isenções de cada cliente). */
  entries: readonly SharedIntelEntry[];
}

export interface TenantManagedList {
  version: string;
  issuedAt: string;
  index: IpIndex;
  size: number;
}

export interface ManagedListOptions {
  /** As chaves fixadas (os testes passam a deles). */
  trustedKeys?: readonly string[];
  logger?: { warn(fields: object, message: string): void };
}

const today = (now: Date): string => now.toISOString().slice(0, 10);

/** A lista em vigor no nó, ou null (nenhuma, recusada ou vencida). Lê o banco; nunca lança para o chamador. */
export async function loadManagedList(
  prisma: PrismaService,
  now: Date,
  options: ManagedListOptions = {},
  cache?: { version: string | null; list: ManagedList | null; reported: string },
): Promise<{
  list: ManagedList | null;
  refusal: SharedIntelRefusal | null;
  version: string | null;
  reported: string;
}> {
  const head = await prisma.controlPlaneSync.findUnique({
    where: { id: 'node' },
    select: { sharedIntelVersion: true, sharedIntelReported: true },
  });
  const version = head?.sharedIntelVersion ?? null;
  const reported = (head?.sharedIntelReported ?? []).join(',');
  if (version === null) return { list: null, refusal: null, version: null, reported };
  // A mesma versão e o mesmo "mandado por este nó": a lista já conferida vale, só sem os que venceram desde então.
  if (
    cache !== undefined &&
    cache.version === version &&
    cache.reported === reported &&
    cache.list !== null
  ) {
    const fresh = cache.list.entries.filter((entry) => entry.expiresOn >= today(now));
    return { list: { ...cache.list, entries: fresh }, refusal: null, version, reported };
  }
  const row = await prisma.controlPlaneSync.findUnique({
    where: { id: 'node' },
    select: { sharedIntel: true },
  });
  const opened = openSharedIntelList(
    row?.sharedIntel ?? null,
    now,
    options.trustedKeys ?? SHARED_INTEL_PUBLIC_KEYS,
  );
  if (!opened.ok) return { list: null, refusal: opened.reason, version, reported };
  const own = new Set(head?.sharedIntelReported ?? []);
  const entries = opened.list.entries.filter(
    (entry) =>
      entry.kind === 'ip' &&
      entry.expiresOn >= today(now) &&
      !(entry.customers <= 1 && own.has(entry.value)) &&
      !isExcludedOnNode(entry.value),
  );
  return {
    list: { version: opened.list.version, issuedAt: opened.list.issuedAt, entries },
    refusal: null,
    version,
    reported,
  };
}

/**
 * A lista gerenciada, guardada na memória do processo pela versão (a assinatura de até 240 KB é conferida uma vez por
 * versão e de novo quando a lista muda no banco); o que é de cada cliente (as isenções dele) por um minuto.
 */
export class ManagedListSource {
  private cached: { version: string | null; list: ManagedList | null; reported: string; at: number } | null =
    null;
  private readonly tenants = new Map<
    string,
    { at: number; version: string; value: TenantManagedList | null }
  >();
  private warned: SharedIntelRefusal | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly options: ManagedListOptions & { ttlMs?: number } = {},
  ) {}

  private get ttlMs(): number {
    return this.options.ttlMs ?? 60_000;
  }

  /** A lista do nó (sem as isenções de um cliente). Nunca lança: a falha vira nenhuma lista e um aviso. */
  async nodeList(now: Date): Promise<ManagedList | null> {
    if (this.cached !== null && now.getTime() - this.cached.at < this.ttlMs) return this.cached.list;
    try {
      const loaded = await loadManagedList(
        this.prisma,
        now,
        this.options,
        this.cached === null ? undefined : this.cached,
      );
      if (loaded.refusal !== null && this.warned !== loaded.refusal) {
        this.warned = loaded.refusal;
        this.options.logger?.warn(
          { code: `shared_intel_${loaded.refusal}` },
          'inteligência compartilhada: a lista guardada não vale (fica sem a proteção compartilhada)',
        );
      }
      if (loaded.refusal === null) this.warned = null;
      this.cached = {
        version: loaded.version,
        list: loaded.list,
        reported: loaded.reported,
        at: now.getTime(),
      };
      return loaded.list;
    } catch (error) {
      this.options.logger?.warn(
        { err: error instanceof Error ? error.name : 'unknown' },
        'inteligência compartilhada: falha ao ler a lista; os alertas seguem sem ela',
      );
      this.cached = { version: null, list: null, reported: '', at: now.getTime() };
      return null;
    }
  }

  /** A lista para um cliente: a do nó sem o que cai nas listas de isenção dele. Null sem lista ou sem indicador. */
  async forTenant(tenantId: string, now: Date): Promise<TenantManagedList | null> {
    const list = await this.nodeList(now);
    if (list === null) return null;
    const held = this.tenants.get(tenantId);
    if (held !== undefined && held.version === list.version && now.getTime() - held.at < this.ttlMs) {
      return held.value;
    }
    let value: TenantManagedList | null = null;
    try {
      const allow = await tenantAllowIndex(this.prisma, tenantId, now);
      const index = new IpIndex();
      for (const entry of list.entries) {
        if (allow.hasText(indicatorAddress(entry.value))) continue;
        index.add(entry.value);
      }
      value =
        index.size === 0 ? null : { version: list.version, issuedAt: list.issuedAt, index, size: index.size };
    } catch (error) {
      this.options.logger?.warn(
        { err: error instanceof Error ? error.name : 'unknown' },
        'inteligência compartilhada: falha ao ler as isenções do cliente; os alertas seguem sem a lista',
      );
    }
    if (this.tenants.size >= 1_000) this.tenants.clear();
    this.tenants.set(tenantId, { at: now.getTime(), version: list.version, value });
    return value;
  }

  /** A situação para o painel (`GET /v1/shared-intel`), sem nenhum indicador. */
  async status(tenantId: string, syncing: boolean, now: Date): Promise<SharedIntelStatus> {
    const row = await this.prisma.controlPlaneSync.findUnique({
      where: { id: 'node' },
      select: { sharedIntelContribute: true },
    });
    const contributing = syncing && row?.sharedIntelContribute === true;
    if (!syncing) return { state: 'off', indicators: 0, updatedAt: null, contributing: false };
    const list = await this.nodeList(now);
    if (list === null) return { state: 'waiting', indicators: 0, updatedAt: null, contributing };
    const tenant = await this.forTenant(tenantId, now);
    return {
      state: 'on',
      indicators: Math.min(tenant?.size ?? 0, list.entries.length),
      updatedAt: list.issuedAt,
      contributing,
    };
  }
}
