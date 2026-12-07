import type { KeyObject } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { SHARED_INTEL_PUBLIC_KEYS } from '@verax/shared';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { newUlid } from '../common/ulid.js';
import { COLLECTIONS } from '../firestore/collections.js';
import {
  DOCUMENT_STORE,
  type DocumentReader,
  type DocumentStore,
  parseDocument,
} from '../firestore/document-store.js';
import { parseEd25519PrivateKey } from '../internal/internal-token.js';
import { NODE_SYNC_ACTIVE_STATES } from '../node-sync/node-sync-states.js';
import { NODE_SYNC_STATE_DOC, nodeSyncStateSchema } from '../node-sync/node-sync.schema.js';
import { TenantStore } from '../tenants/tenant-store.js';
import {
  aggregateSharedIntel,
  type SharedIntelContribution,
  sharedIntelListOf,
  sharedIntelPublicX,
  signSharedIntelList,
} from './shared-intel.js';
import {
  NODE_SYNC_SHARED_INTEL_DOC,
  nodeSharedIntelSchema,
  type PublishedSharedIntel,
  publishedSharedIntelSchema,
  SHARED_INTEL_CURRENT_DOC,
} from './shared-intel.schema.js';

/** A lista é refeita quando a publicada passa disto: os indicadores novos chegam aos outros nós em até 1 h. */
export const SHARED_INTEL_REFRESH_MS = 60 * 60 * 1000;
/** Clientes lidos por estado numa publicação. */
const TENANTS_PER_STATE = 500;

/** Só o nome do erro no log (a mensagem pode citar um documento). */
const errorKind = (error: unknown): string => (error instanceof Error ? error.name.slice(0, 40) : 'unknown');

/**
 * A lista assinada da inteligência compartilhada, no cp-worker (docs/ARQUITETURA.md, "Inteligência compartilhada"). Sem
 * agendador próprio: a sincronização de um nó que anuncia `shared_intel` pede a lista (`current`), e ela é refeita
 * quando a publicada passou de 1 h. Refazer é ler o que cada cliente ativo mandou (`nodeSync/sharedIntel`) e os IPs de
 * saída dos nós (`nodeSync/state`, que são da Verax), juntar (`aggregateSharedIntel`), assinar e gravar
 * `sharedIntel/current` numa transação que confere se outra chamada já publicou.
 *
 * Desligada (`SHARED_INTEL_ENABLED=false`, o padrão): não publica, e os nós não mandam nada. Nunca lança: a falha fica no
 * log (só o tipo do erro) e a sincronização segue com a lista que havia.
 */
@Injectable()
export class SharedIntelPublisher {
  private readonly key: KeyObject | null;
  private pinnedChecked = false;

  constructor(
    @Inject(DOCUMENT_STORE) private readonly store: DocumentStore,
    private readonly tenants: TenantStore,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @InjectPinoLogger(SharedIntelPublisher.name) private readonly logger: PinoLogger,
  ) {
    const pem = config.SHARED_INTEL_ENABLED ? config.SHARED_INTEL_SIGNING_KEY : undefined;
    // A configuração já conferiu a chave na partida (`env.schema.ts`).
    this.key = pem === undefined ? null : parseEd25519PrivateKey(pem);
  }

  /** Ligada: pede os indicadores aos nós e publica a lista. */
  get enabled(): boolean {
    return this.key !== null;
  }

  /** A lista em vigor (refeita se passou de 1 h), ou null: desligada, ou nenhuma publicada ainda. Nunca lança. */
  async current(): Promise<PublishedSharedIntel | null> {
    if (this.key === null) return null;
    const now = this.clock.now();
    let published: PublishedSharedIntel | undefined;
    try {
      published = await this.read(this.store);
    } catch (error) {
      this.logger.error(
        { event: 'shared_intel_read_failed', err: errorKind(error) },
        'inteligência compartilhada: a lista publicada não foi lida',
      );
    }
    if (published !== undefined && now.getTime() - published.issuedAt.getTime() < SHARED_INTEL_REFRESH_MS) {
      return published;
    }
    try {
      return await this.publish(this.key, now);
    } catch (error) {
      this.logger.error(
        { event: 'shared_intel_publish_failed', err: errorKind(error) },
        'inteligência compartilhada: a lista não foi refeita; segue a anterior',
      );
      return published ?? null;
    }
  }

  private async read(reader: DocumentReader): Promise<PublishedSharedIntel | undefined> {
    const data = await reader.get(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC);
    return data === undefined
      ? undefined
      : parseDocument(publishedSharedIntelSchema, COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC, data);
  }

  private async publish(key: KeyObject, now: Date): Promise<PublishedSharedIntel> {
    this.checkPinned(key);
    const { contributions, egressIps, invalid } = await this.collect();
    const excluded = [...egressIps, ...(this.config.SHARED_INTEL_EXCLUDED_CIDRS ?? [])];
    const { entries, counts } = aggregateSharedIntel(contributions, { now, excluded });
    const version = newUlid(now.getTime());
    const list = sharedIntelListOf(version, entries, now);
    const doc = publishedSharedIntelSchema.parse({
      version,
      issuedAt: now,
      notAfter: new Date(list.notAfter),
      entries: entries.length,
      signed: signSharedIntelList(key, list),
    });
    const written = await this.store.runTransaction(async (tx) => {
      const current = await this.read(tx);
      // Outra chamada publicou no meio: vale a dela.
      if (current !== undefined && now.getTime() - current.issuedAt.getTime() < SHARED_INTEL_REFRESH_MS) {
        return current;
      }
      tx.set(COLLECTIONS.sharedIntel, SHARED_INTEL_CURRENT_DOC, doc);
      return doc;
    });
    if (written === doc) {
      this.logger.info(
        {
          event: 'shared_intel_published',
          version,
          entries: entries.length,
          contributors: contributions.filter((item) => item.indicators.length > 0).length,
          invalidContributions: invalid,
          ...counts,
        },
        'inteligência compartilhada: lista publicada',
      );
    }
    return written;
  }

  /** O que cada cliente ativo mandou e os IPs de saída dos nós. Documento fora do formato fica de fora (contado). */
  private async collect(): Promise<{
    contributions: SharedIntelContribution[];
    egressIps: string[];
    invalid: number;
  }> {
    const contributions: SharedIntelContribution[] = [];
    const egressIps = new Set<string>();
    let invalid = 0;
    for (const state of NODE_SYNC_ACTIVE_STATES) {
      for (const tenant of await this.tenants.listInState(state, { limit: TENANTS_PER_STATE })) {
        const collection = COLLECTIONS.nodeSync(tenant.id);
        const [intelData, stateData] = await Promise.all([
          this.store.get(collection, NODE_SYNC_SHARED_INTEL_DOC),
          this.store.get(collection, NODE_SYNC_STATE_DOC),
        ]);
        const nodeState = nodeSyncStateSchema.safeParse(stateData);
        if (nodeState.success) for (const ip of nodeState.data.egressIps) egressIps.add(ip);
        if (intelData === undefined) continue;
        const intel = nodeSharedIntelSchema.safeParse(intelData);
        if (intel.success) contributions.push({ indicators: intel.data.indicators });
        else invalid += 1;
      }
    }
    return { contributions, egressIps: [...egressIps], invalid };
  }

  /** Uma vez por processo: a chave de assinatura sem a parte pública fixada no nó faz os nós recusarem toda lista. */
  private checkPinned(key: KeyObject): void {
    if (this.pinnedChecked) return;
    this.pinnedChecked = true;
    if (!SHARED_INTEL_PUBLIC_KEYS.includes(sharedIntelPublicX(key))) {
      this.logger.error(
        { event: 'shared_intel_key_not_pinned' },
        'inteligência compartilhada: a chave de assinatura não está fixada no nó (SHARED_INTEL_PUBLIC_KEYS); os nós recusam a lista',
      );
    }
  }
}
