import { Inject, Injectable } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../common/clock.js';
import { isUlid, newUlid } from '../common/ulid.js';
import { COLLECTIONS } from '../firestore/collections.js';
import {
  DOCUMENT_STORE,
  DocumentAlreadyExistsError,
  type DocumentReader,
  type DocumentStore,
  equalValues,
  parseDocument,
} from '../firestore/document-store.js';
import { canTransition } from './tenant-transitions.js';
import {
  billingModeOf,
  type ContractAmendment,
  contractAmendmentSchema,
  type ContractTermsSnapshot,
  contractTermsSnapshotSchema,
  hostingOf,
  isSlugFree,
  publicSubdomainOf,
  type SlugDocument,
  slugDocumentSchema,
  type Tenant,
  type TenantLock,
  type TenantRecord,
  tenantSchema,
  type TenantState,
  type TenantTransition,
  transitionSchema,
} from './tenant.schema.js';

/** Os prazos que o `tick` varre junto com o estado (os índices compostos de `collections.ts`). */
export type DueField = 'billing.graceUntil' | 'lifecycle.deleteAfter' | 'lifecycle.cryptoDestroyAfter';

/** Quem pediu a operação, para a auditoria. */
export interface AuditContext {
  actor: string;
  requestId?: string;
}

/** Campos que o `TenantStore` preenche sozinho na criação. */
export type NewTenant = Omit<
  Tenant,
  'state' | 'stateUpdatedAt' | 'createdAt' | 'updatedAt' | 'lock' | 'previousPublicSubdomains'
>;

export interface CreateTenantOptions {
  /** O que criou o cliente (ex.: `checkout.session.completed`). */
  reason: string;
  eventId?: string;
  audit: AuditContext;
  /**
   * O id reservado no checkout (`slugs/{slug}.tenantId`, o `client_reference_id` da sessão): a reserva vira o cliente
   * com o mesmo id. Sem ele, um ULID novo.
   */
  tenantId?: string;
  /**
   * O estado em que o cliente nasce: `pending` (o padrão: o checkout e o contrato direto na infraestrutura da Verax) ou
   * `waiting_customer_install` (o contrato direto com o ambiente na infraestrutura do cliente, que nunca provisiona).
   * O schema do cliente recusa `waiting_customer_install` sem `hosting = customer`.
   */
  initialState?: 'pending' | 'waiting_customer_install';
}

export interface TransitionRequest {
  to: TenantState;
  reason: string;
  eventId?: string;
  audit: AuditContext;
  /**
   * Mudanças que acompanham a transição (ex.: `billing.graceUntil` ao entrar em `past_due`), aplicadas sobre o
   * documento relido na transação. Recebe uma cópia profunda dele: pode editá-la no lugar ou devolver outro objeto.
   * Não pode mexer em `state` nem nos carimbos de tempo (o store os define) nem nos campos de
   * `IMMUTABLE_IN_TRANSITION`.
   */
  mutate?: (tenant: Tenant) => Tenant;
}

/**
 * Uma mudança decidida sobre o documento relido na transação (`TenantStore.change`). Com `to`, é uma transição de
 * estado (tabela, `transitions` e auditoria `tenant.transition`); sem `to`, só campos mudam (auditoria `tenant.update`
 * com os nomes dos campos, sem registro em `transitions`), e `mutate` é obrigatório.
 */
export interface TenantChange {
  to?: TenantState;
  reason: string;
  eventId?: string;
  audit: AuditContext;
  mutate?: (tenant: Tenant) => Tenant;
  /**
   * Só sem `to`: a razão social pode mudar (sincronizada da Stripe pelo `customer.updated`). O CNPJ, o slug e o
   * aceite continuam imutáveis.
   */
  allowLegalNameChange?: boolean;
}

/** O que o serviço do console decide num aditivo (`TenantStore.amend`). */
export interface AmendmentDecision {
  /** O documento inteiro depois do aditivo (o estado muda só quando muda onde o ambiente roda). */
  next: Tenant;
  /** O motivo da transição, quando há (`contract_amended_hosting`). */
  reason: string;
  note?: string;
  /** Os limites do nó mudaram com o ambiente já instalado: o nó em execução ainda não os tem. */
  nodeLimitsPending: boolean;
}

export interface TenantChangeResult {
  /** O documento depois da mudança (igual ao relido quando nada mudou). */
  tenant: TenantRecord;
  /** O documento relido na transação, antes da mudança. */
  before: TenantRecord;
  changed: boolean;
  transitioned: boolean;
}

export class TenantNotFoundError extends Error {
  constructor(readonly tenantId: string) {
    super(`cliente não encontrado: ${tenantId}`);
    this.name = 'TenantNotFoundError';
  }
}

export class SlugTakenError extends Error {
  constructor(readonly slug: string) {
    super(`subdomínio já em uso: ${slug}`);
    this.name = 'SlugTakenError';
  }
}

/** O id reservado já tem cliente (outra entrega do mesmo checkout chegou antes). */
export class TenantAlreadyExistsError extends Error {
  constructor(readonly tenantId: string) {
    super(`cliente já existe: ${tenantId}`);
    this.name = 'TenantAlreadyExistsError';
  }
}

export class InvalidTransitionError extends Error {
  constructor(
    readonly tenantId: string,
    readonly from: TenantState,
    readonly to: TenantState,
  ) {
    super(`transição não permitida para o cliente ${tenantId}: ${from} -> ${to}`);
    this.name = 'InvalidTransitionError';
  }
}

export class LockHeldError extends Error {
  constructor(
    readonly tenantId: string,
    readonly owner: string,
    readonly expiresAt: Date,
  ) {
    super(`cliente ${tenantId} travado por ${owner} até ${expiresAt.toISOString()}`);
    this.name = 'LockHeldError';
  }
}

export class LockNotHeldError extends Error {
  constructor(
    readonly tenantId: string,
    readonly owner: string,
  ) {
    super(`${owner} não tem a trava do cliente ${tenantId}`);
    this.name = 'LockNotHeldError';
  }
}

/**
 * O que uma transição nunca muda: a identidade do cliente (`slug`, `company`), o endereço público (só a troca do
 * console o muda: `recordPublicSubdomain`), o aceite dos textos legais
 * (`consent`), onde o ambiente roda (`hosting`: decidido no cadastro), a data de criação e a trava, que tem fluxo
 * próprio (`acquireLock`/`renewLock`/`releaseLock`).
 */
export const IMMUTABLE_IN_TRANSITION = [
  'slug',
  'publicSubdomain',
  'previousPublicSubdomains',
  'company',
  'consent',
  'hosting',
  'createdAt',
  'lock',
] as const;

/** Campos de primeiro nível que mudaram entre dois documentos (para a auditoria: só os nomes, nunca os valores). */
function changedFields(before: Tenant, after: Tenant): string[] {
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  return [...keys]
    .filter((key) => !equalValues(before[key as keyof Tenant], after[key as keyof Tenant]))
    .sort();
}

/**
 * Repositório de `tenants` (plano §3 e §4b): toda mudança de estado acontece numa transação que relê o documento,
 * confere a tabela de transições, grava o documento inteiro validado, o registro em `transitions` e a auditoria.
 * Duas transações concorrentes sobre o mesmo cliente: uma commita, a outra relê o estado novo e é recusada (ou, em
 * `change`, decide de novo sobre ele).
 *
 * A `lock` dos passos do provisionamento (dono = `runId`, 20 min renovados) é independente das transições: os
 * campos de cobrança nunca disputam a trava (plano §4b), e uma trava vencida é tomada por quem chegar.
 *
 * Os ids de `transitions` (e da auditoria) são ULIDs do instante da escrita: a listagem por `at` desempata pelo id,
 * então dois registros do mesmo milissegundo saem na mesma ordem no Firestore e no dublê.
 */
@Injectable()
export class TenantStore {
  constructor(
    @Inject(DOCUMENT_STORE) private readonly store: DocumentStore,
    @Inject(CLOCK) private readonly clock: Clock,
    private readonly audit: AuditService,
  ) {}

  /**
   * Cria o cliente em `pending` (ou em `options.initialState`) e toma o subdomínio em `slugs/{slug}` na mesma transação. O slug precisa estar livre
   * ou reservado para o mesmo checkout (`consent.checkoutSessionId` e, com `options.tenantId`, o mesmo id); uma
   * reserva vencida de outro checkout também conta como livre. Caso contrário, `SlugTakenError`, e nada é gravado.
   * Com o id reservado já usado por um cliente, `TenantAlreadyExistsError`.
   */
  async create(input: NewTenant, options: CreateTenantOptions): Promise<TenantRecord> {
    const now = this.clock.now();
    if (options.tenantId !== undefined && !isUlid(options.tenantId)) {
      throw new TypeError('id de cliente reservado inválido');
    }
    const id = options.tenantId ?? newUlid(now.getTime());
    const initialState = options.initialState ?? 'pending';
    // O endereço público igual ao slug é a ausência do campo (uma forma só no documento).
    const { publicSubdomain: requested, ...rest } = input;
    const tenant = tenantSchema.parse({
      ...rest,
      ...(requested === undefined || requested === input.slug ? {} : { publicSubdomain: requested }),
      state: initialState,
      stateUpdatedAt: now,
      createdAt: now,
      updatedAt: now,
    });
    const publicLabel = tenant.publicSubdomain;
    const taken = slugDocumentSchema.parse({
      state: 'taken',
      tenantId: id,
      checkoutSessionId: tenant.consent?.checkoutSessionId,
      updatedAt: now,
    });
    try {
      await this.store.runTransaction(async (tx) => {
        // Leituras antes de qualquer escrita, como o Firestore exige.
        const existing = options.tenantId === undefined ? undefined : await tx.get(COLLECTIONS.tenants, id);
        const current = await this.readSlug(tx, tenant.slug);
        const currentPublic = publicLabel === undefined ? undefined : await this.readSlug(tx, publicLabel);
        if (existing !== undefined) throw new TenantAlreadyExistsError(id);
        if (current === undefined) tx.create(COLLECTIONS.slugs, tenant.slug, taken);
        else if (slugAvailableFor(current, tenant, options.tenantId, now))
          tx.set(COLLECTIONS.slugs, tenant.slug, taken);
        else throw new SlugTakenError(tenant.slug);
        if (publicLabel !== undefined) {
          // O endereço público no mesmo registro: o rótulo é de um cliente só, seja slug, seja endereço.
          const takenPublic = publicAddressTaken(id, now);
          if (currentPublic === undefined) tx.create(COLLECTIONS.slugs, publicLabel, takenPublic);
          else if (isSlugFree(currentPublic, now)) tx.set(COLLECTIONS.slugs, publicLabel, takenPublic);
          else throw new SlugTakenError(publicLabel);
        }
        tx.create(COLLECTIONS.tenants, id, tenant);
        tx.create(
          COLLECTIONS.transitions(id),
          newUlid(now.getTime()),
          transitionSchema.parse({
            from: null,
            to: initialState,
            reason: options.reason,
            eventId: options.eventId,
            at: now,
          }),
        );
        this.audit.record(tx, {
          actor: options.audit.actor,
          action: 'tenant.create',
          tenantId: id,
          details: {
            slug: tenant.slug,
            ...(publicLabel === undefined ? {} : { publicSubdomain: publicLabel }),
            size: tenant.configuration.size,
            priceTableVersion: tenant.pricing.priceTableVersion,
            // Contrato direto: a referência da tabela e o contratado (negociado ou não), em centavos.
            ...(tenant.contractPricing === undefined ? {} : { contractPricing: tenant.contractPricing }),
            billingMode: billingModeOf(tenant),
            hosting: hostingOf(tenant),
            to: initialState,
            reason: options.reason,
            eventId: options.eventId,
          },
          requestId: options.audit.requestId,
        });
      });
    } catch (error) {
      if (error instanceof DocumentAlreadyExistsError) {
        // Duas criações simultâneas: as duas leem livre e a segunda falha no commit do `create`.
        if (error.documents.includes(`${COLLECTIONS.tenants}/${id}`)) throw new TenantAlreadyExistsError(id);
        if (error.documents.includes(`${COLLECTIONS.slugs}/${tenant.slug}`)) {
          throw new SlugTakenError(tenant.slug);
        }
        if (publicLabel !== undefined && error.documents.includes(`${COLLECTIONS.slugs}/${publicLabel}`)) {
          throw new SlugTakenError(publicLabel);
        }
      }
      throw error;
    }
    return { id, ...tenant };
  }

  async get(tenantId: string): Promise<TenantRecord | undefined> {
    const data = await this.store.get(COLLECTIONS.tenants, tenantId);
    if (data === undefined) return undefined;
    return { id: tenantId, ...parseDocument(tenantSchema, COLLECTIONS.tenants, tenantId, data) };
  }

  async require(tenantId: string): Promise<TenantRecord> {
    const tenant = await this.get(tenantId);
    if (tenant === undefined) throw new TenantNotFoundError(tenantId);
    return tenant;
  }

  async findBySlug(slug: string): Promise<TenantRecord | undefined> {
    return this.findOne('slug', slug);
  }

  /** O cliente do Customer da Stripe (consulta por igualdade: o índice simples do Firestore basta). */
  async findByStripeCustomer(customerId: string): Promise<TenantRecord | undefined> {
    return this.findOne('stripe.customerId', customerId);
  }

  /** O cliente da assinatura da Stripe. */
  async findByStripeSubscription(subscriptionId: string): Promise<TenantRecord | undefined> {
    return this.findOne('stripe.subscriptionId', subscriptionId);
  }

  /** O cliente do código de instalação (o SHA-256 em hexadecimal; `enrollment/`), pelo índice simples. */
  async findByEnrollmentCodeHash(codeHash: string): Promise<TenantRecord | undefined> {
    return this.findOne('enrollment.codeHash', codeHash);
  }

  /** O cliente da chave do nó na VM do cliente (o SHA-256 em hexadecimal; `enrollment/`), pelo índice simples. */
  async findByNodeKeyHash(nodeKeyHash: string): Promise<TenantRecord | undefined> {
    return this.findOne('enrollment.nodeKeyHash', nodeKeyHash);
  }

  /**
   * Os clientes com a conta de serviço do nó deste ID único (`resources.serviceAccountUniqueId`, o `sub` do token do nó
   * gerenciado; `node-sync/`), pelo índice simples. Até 2: quem chama recusa quando há mais de um (a conta é de um nó
   * só; dois clientes com o mesmo ID é um erro a investigar, nunca um a escolher).
   */
  async findByServiceAccountUniqueId(uniqueId: string): Promise<TenantRecord[]> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      where: [{ field: 'resources.serviceAccountUniqueId', op: '==', value: uniqueId }],
      limit: 2,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /**
   * Os clientes num estado, para o `tick` (CP-11). Com `due`, só os que têm o prazo (`billing.graceUntil`,
   * `lifecycle.deleteAfter` ou `lifecycle.cryptoDestroyAfter`) até `due.at`, pelo índice composto (estado, prazo) de
   * `collections.ts`; sem, a igualdade pelo índice simples. Até `limit` por chamada (o `tick` seguinte pega o resto).
   */
  async listInState(
    state: TenantState,
    options: { due?: { field: DueField; at: Date }; limit?: number } = {},
  ): Promise<TenantRecord[]> {
    const where = [
      { field: 'state', op: '==' as const, value: state },
      ...(options.due === undefined
        ? []
        : [{ field: options.due.field, op: '<=' as const, value: options.due.at }]),
    ];
    const docs = await this.store.query(COLLECTIONS.tenants, {
      where,
      ...(options.due === undefined ? {} : { orderBy: { field: options.due.field } }),
      limit: options.limit ?? 500,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /** Os contratos diretos com o cancelamento marcado até `at` (`lifecycle.cancelScheduledFor`, índice simples). */
  async listCancelScheduled(at: Date, limit = 500): Promise<TenantRecord[]> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      where: [{ field: 'lifecycle.cancelScheduledFor', op: '<=', value: at }],
      limit,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /**
   * Os clientes com uma execução da exclusão em andamento ou parada (`lifecycle.run`, índice simples): só os que ainda
   * têm trabalho, nunca os milhares já terminados.
   */
  async listWithLifecycleRun(limit = 500): Promise<TenantRecord[]> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      where: [{ field: 'lifecycle.run.startedAt', op: '>=', value: new Date(0) }],
      limit,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /**
   * Os clientes cuja VM o plano de controle parou ou mandou parar (`lifecycle.nodeStoppedAt` ou
   * `lifecycle.nodeStopRequestedAt`), em qualquer estado: duas consultas de índice simples, sem repetição.
   */
  async listNodeStopped(limit = 500): Promise<TenantRecord[]> {
    const found = new Map<string, TenantRecord>();
    for (const field of ['lifecycle.nodeStoppedAt', 'lifecycle.nodeStopRequestedAt']) {
      const docs = await this.store.query(COLLECTIONS.tenants, {
        where: [{ field, op: '>=', value: new Date(0) }],
        limit,
      });
      for (const doc of docs) {
        found.set(doc.id, {
          id: doc.id,
          ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
        });
      }
    }
    return [...found.values()];
  }

  /**
   * Os clientes mais novos primeiro (o console do responsável), até `limit`. Um documento fora do formato não derruba
   * a lista: sai em `unreadable` (só o id), para o responsável ver que existe e investigar.
   */
  async listRecent(limit: number): Promise<{ tenants: TenantRecord[]; unreadable: string[] }> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      orderBy: { field: 'createdAt', direction: 'desc' },
      limit,
    });
    const tenants: TenantRecord[] = [];
    const unreadable: string[] = [];
    for (const { id, data } of docs) {
      const parsed = tenantSchema.safeParse(data);
      if (parsed.success) tenants.push({ id, ...parsed.data });
      else unreadable.push(id);
    }
    return { tenants, unreadable };
  }

  /**
   * Uma página de todos os clientes em ordem de subdomínio, depois de `after` (exclusive), com até `limit` documentos:
   * a varredura da recópia da senha do e-mail dos nós. O `slug` é único e nunca muda, então a ordem é estável e o
   * último `slug` de uma página é o cursor da seguinte, mesmo com os documentos mudando no meio (a recópia regrava
   * `resources.nodeMailPasswordAt`, que por isso não serve de cursor). Desigualdade e ordenação no mesmo campo: o
   * índice simples do Firestore basta. Uma página mais curta que `limit` é a última.
   */
  async listPageBySlug(after: string | undefined, limit: number): Promise<TenantRecord[]> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      ...(after === undefined ? {} : { where: [{ field: 'slug', op: '>' as const, value: after }] }),
      orderBy: { field: 'slug' },
      limit,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /** O documento `slugs/{slug}`, se existir. */
  async getSlug(slug: string): Promise<SlugDocument | undefined> {
    return this.readSlug(this.store, slug);
  }

  /**
   * O cliente cujo endereço público é este rótulo agora (o `publicSubdomain` ou, sem ele, o slug). Um slug que deixou
   * de ser o endereço (o cliente ganhou outro) não acha ninguém: o endereço antigo não leva mais ao cliente.
   */
  async findByPublicSubdomain(label: string): Promise<TenantRecord | undefined> {
    const found = await this.findOne('publicSubdomain', label);
    if (found !== undefined) return found;
    const bySlug = await this.findBySlug(label);
    return bySlug !== undefined && publicSubdomainOf(bySlug) === label ? bySlug : undefined;
  }

  /**
   * Os clientes com endereço público diferente do slug (`publicSubdomain` presente), até `limit`: a frota na AWS acha os
   * nós pela etiqueta (o slug) e troca o endereço por este. Desigualdade num campo só: o índice simples basta.
   */
  async listWithPublicSubdomain(limit = 1000): Promise<TenantRecord[]> {
    const docs = await this.store.query(COLLECTIONS.tenants, {
      where: [{ field: 'publicSubdomain', op: '>', value: '' }],
      limit,
    });
    return docs.map((doc) => ({
      id: doc.id,
      ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data),
    }));
  }

  /**
   * Registra o subdomínio público do cliente (o console, depois de a infraestrutura já atender o endereço novo: o DNS,
   * o túnel, a pasta do painel e a configuração do nó, `docs/runbooks/subdominio-publico.md`). Numa transação: relê o
   * cliente, toma `slugs/{to}` (livre, ou já deste cliente: o slug dele ou um endereço anterior; de outro, recusa com
   * `SlugTakenError`), grava o rótulo novo e põe o de antes em `previousPublicSubdomains` (continua tomado por este
   * cliente). Idempotente: o rótulo que já é o de agora não grava nada (`changed: false`). Daí em diante, todo endereço
   * que o plano de controle monta (e-mail, console, frota, retorno do OAuth) usa o novo. Auditado com o antes e o depois.
   */
  async recordPublicSubdomain(
    tenantId: string,
    to: string,
    audit: AuditContext & { by: string },
  ): Promise<{ tenant: TenantRecord; from: string; changed: boolean }> {
    try {
      return await this.store.runTransaction(async (tx) => {
        const current = await this.read(tx, tenantId);
        const registry = await this.readSlug(tx, to);
        const from = publicSubdomainOf(current);
        if (to === from) return { tenant: { id: tenantId, ...current }, from, changed: false };
        const now = this.clock.now();
        const ours = registry?.state === 'taken' && registry.tenantId === tenantId;
        if (!ours) {
          if (!isSlugFree(registry, now)) throw new SlugTakenError(to);
          if (registry === undefined) tx.create(COLLECTIONS.slugs, to, publicAddressTaken(tenantId, now));
          else tx.set(COLLECTIONS.slugs, to, publicAddressTaken(tenantId, now));
        }
        const previous = [
          ...(current.previousPublicSubdomains ?? []).filter((entry) => entry.subdomain !== to),
          { subdomain: from, until: now, by: audit.by },
        ].slice(-MAX_PREVIOUS_PUBLIC_SUBDOMAINS);
        const { publicSubdomain: _before, previousPublicSubdomains: _old, ...rest } = current;
        const next = tenantSchema.parse({
          ...rest,
          ...(to === current.slug ? {} : { publicSubdomain: to }),
          previousPublicSubdomains: previous,
          updatedAt: now,
        });
        tx.set(COLLECTIONS.tenants, tenantId, next);
        this.audit.record(tx, {
          actor: audit.actor,
          action: 'tenant.public_subdomain_changed',
          tenantId,
          details: { from, to },
          requestId: audit.requestId,
        });
        return { tenant: { id: tenantId, ...next }, from, changed: true };
      });
    } catch (error) {
      if (
        error instanceof DocumentAlreadyExistsError &&
        error.documents.includes(`${COLLECTIONS.slugs}/${to}`)
      ) {
        throw new SlugTakenError(to);
      }
      throw error;
    }
  }

  /** Muda o estado conforme a tabela de transições, gravando `transitions` e a auditoria na mesma transação. */
  async transition(tenantId: string, request: TransitionRequest): Promise<TenantRecord> {
    return (await this.change(tenantId, () => request)).tenant;
  }

  /**
   * Decide e aplica uma mudança sobre o documento relido dentro da transação: `decide` recebe uma cópia dele e
   * devolve a mudança, ou `undefined` para não gravar nada. No Firestore a transação pode repetir (contenção), e
   * `decide` roda de novo sobre o estado novo: precisa ser pura. É o que deixa duas entregas de eventos diferentes do
   * mesmo cliente, ao mesmo tempo, chegarem ao mesmo resultado em qualquer ordem.
   */
  async change(
    tenantId: string,
    decide: (current: TenantRecord) => TenantChange | undefined,
  ): Promise<TenantChangeResult> {
    return this.store.runTransaction(async (tx) => {
      const current = await this.read(tx, tenantId);
      const before: TenantRecord = { id: tenantId, ...current };
      const request = decide(structuredClone(before));
      if (request === undefined) return { tenant: before, before, changed: false, transitioned: false };
      const now = this.clock.now();
      const transitioning = request.to !== undefined;
      if (request.to !== undefined && !canTransition(current.state, request.to)) {
        throw new InvalidTransitionError(tenantId, current.state, request.to);
      }
      if (!transitioning && request.mutate === undefined) {
        throw new TypeError('uma mudança sem transição precisa de mutate');
      }
      // A mutação recebe uma cópia profunda: uma edição no lugar (`tenant.slug = ...`, `tenant.lock.owner = ...`,
      // mesmo por trás de uma cópia rasa) nunca alcança `current`, que é a referência da comparação dos campos
      // imutáveis e o `from` da transição.
      const mutated = request.mutate === undefined ? current : request.mutate(structuredClone(current));
      for (const key of IMMUTABLE_IN_TRANSITION) {
        const allowed =
          key === 'company' &&
          !transitioning &&
          request.allowLegalNameChange === true &&
          mutated.company.cnpj === current.company.cnpj;
        if (!allowed && !equalValues(mutated[key], current[key])) {
          throw new TypeError(`a mutação de uma transição não pode mexer em ${key}`);
        }
      }
      if (request.to === undefined) {
        const next = tenantSchema.parse({ ...mutated, state: current.state });
        const fields = changedFields(current, next);
        if (fields.length === 0) return { tenant: before, before, changed: false, transitioned: false };
        const written = tenantSchema.parse({ ...next, updatedAt: now });
        tx.set(COLLECTIONS.tenants, tenantId, written);
        this.audit.record(tx, {
          actor: request.audit.actor,
          action: 'tenant.update',
          tenantId,
          details: { state: current.state, fields, reason: request.reason, eventId: request.eventId },
          requestId: request.audit.requestId,
        });
        return { tenant: { id: tenantId, ...written }, before, changed: true, transitioned: false };
      }
      const next = tenantSchema.parse({ ...mutated, state: request.to, stateUpdatedAt: now, updatedAt: now });
      tx.set(COLLECTIONS.tenants, tenantId, next);
      tx.create(
        COLLECTIONS.transitions(tenantId),
        newUlid(now.getTime()),
        transitionSchema.parse({
          from: current.state,
          to: request.to,
          reason: request.reason,
          eventId: request.eventId,
          at: now,
        }),
      );
      this.audit.record(tx, {
        actor: request.audit.actor,
        action: 'tenant.transition',
        tenantId,
        details: { from: current.state, to: request.to, reason: request.reason, eventId: request.eventId },
        requestId: request.audit.requestId,
      });
      return { tenant: { id: tenantId, ...next }, before, changed: true, transitioned: true };
    });
  }

  /**
   * Um aditivo do contrato direto, numa transação: `decide` recebe uma cópia do documento relido e devolve o documento
   * depois do aditivo (ou lança a recusa, que nada grava). Como `change`, `decide` pode rodar de novo (contenção) e
   * precisa ser pura. É o único caminho que muda `hosting` (antes de qualquer instalação: quem decide é o serviço do
   * console, e o schema do cliente amarra `hosting`, o modo da tabela e `waiting_customer_install`); a identidade, o
   * aceite, a data de criação e a trava continuam imutáveis. Grava na mesma transação o cliente, o aditivo em
   * `tenants/{id}/amendments` (o contrato antes e depois, sem segredo), a transição de estado quando há (pela tabela) e a
   * auditoria `tenant.contract_amended` com o antes e o depois.
   */
  async amend(
    tenantId: string,
    decide: (current: TenantRecord) => AmendmentDecision,
    audit: AuditContext & { by: string },
  ): Promise<{ tenant: TenantRecord; before: TenantRecord; amendment: ContractAmendment & { id: string } }> {
    return this.store.runTransaction(async (tx) => {
      const current = await this.read(tx, tenantId);
      const before: TenantRecord = { id: tenantId, ...current };
      const decision = decide(structuredClone(before));
      const { id: _id, ...mutated } = decision.next as TenantRecord;
      for (const key of IMMUTABLE_IN_TRANSITION) {
        if (key === 'hosting') continue;
        if (!equalValues(mutated[key], current[key])) {
          throw new TypeError(`um aditivo não pode mexer em ${key}`);
        }
      }
      if (mutated.state !== current.state && !canTransition(current.state, mutated.state)) {
        throw new InvalidTransitionError(tenantId, current.state, mutated.state);
      }
      const now = this.clock.now();
      const transitioned = mutated.state !== current.state;
      const written = tenantSchema.parse({
        ...mutated,
        ...(transitioned ? { stateUpdatedAt: now } : {}),
        updatedAt: now,
      });
      const amendmentId = newUlid(now.getTime());
      const amendment = contractAmendmentSchema.parse({
        at: now,
        by: audit.by,
        ...(decision.note === undefined ? {} : { note: decision.note }),
        before: termsOf(current),
        after: termsOf(written),
        stateBefore: current.state,
        stateAfter: written.state,
        nodeLimitsPending: decision.nodeLimitsPending,
      });
      tx.set(COLLECTIONS.tenants, tenantId, written);
      tx.create(COLLECTIONS.amendments(tenantId), amendmentId, amendment);
      if (transitioned) {
        tx.create(
          COLLECTIONS.transitions(tenantId),
          newUlid(now.getTime()),
          transitionSchema.parse({
            from: current.state,
            to: written.state,
            reason: decision.reason,
            at: now,
          }),
        );
      }
      this.audit.record(tx, {
        actor: audit.actor,
        action: 'tenant.contract_amended',
        tenantId,
        details: {
          amendmentId,
          reason: decision.reason,
          before: amendment.before,
          after: amendment.after,
          ...(transitioned ? { from: current.state, to: written.state } : {}),
          nodeLimitsPending: amendment.nodeLimitsPending,
          ...(amendment.note === undefined ? {} : { note: amendment.note }),
        },
        requestId: audit.requestId,
      });
      return { tenant: { id: tenantId, ...written }, before, amendment: { id: amendmentId, ...amendment } };
    });
  }

  /** Os aditivos do contrato, do mais antigo ao mais novo (empate em `at` sai pelo id). */
  async listAmendments(tenantId: string): Promise<(ContractAmendment & { id: string })[]> {
    const collection = COLLECTIONS.amendments(tenantId);
    const docs = await this.store.query(collection, { orderBy: { field: 'at' } });
    return docs.map(({ id, data }) => ({
      id,
      ...parseDocument(contractAmendmentSchema, collection, id, data),
    }));
  }

  /**
   * Devolve o subdomínio tomado por este cliente (`taken` → `released`): o cliente foi cancelado sem nunca ter
   * provisionado nada (boleto do 1.º ciclo vencido, plano §4b), e outro pode reservar o nome. Idempotente: se o slug
   * não está tomado por este cliente, não mexe e devolve `false`.
   */
  async releaseSlug(tenantId: string, slug: string, reason: string, audit: AuditContext): Promise<boolean> {
    return this.store.runTransaction(async (tx) => {
      const current = await this.readSlug(tx, slug);
      if (current?.state !== 'taken' || current.tenantId !== tenantId) return false;
      tx.set(
        COLLECTIONS.slugs,
        slug,
        slugDocumentSchema.parse({ state: 'released', tenantId, updatedAt: this.clock.now() }),
      );
      this.audit.record(tx, {
        actor: audit.actor,
        action: 'tenant.slug_released',
        tenantId,
        details: { slug, reason },
        requestId: audit.requestId,
      });
      return true;
    });
  }

  /** Histórico de estados, do mais antigo ao mais novo (empate em `at` sai pelo id, nos dois backends). */
  async listTransitions(tenantId: string): Promise<TenantTransition[]> {
    const collection = COLLECTIONS.transitions(tenantId);
    const docs = await this.store.query(collection, { orderBy: { field: 'at' } });
    return docs.map(({ id, data }) => parseDocument(transitionSchema, collection, id, data));
  }

  /** Toma a trava se estiver livre, vencida ou já for do mesmo dono (renovação implícita). */
  async acquireLock(tenantId: string, owner: string, ttlMs: number): Promise<TenantLock> {
    return this.store.runTransaction(async (tx) => {
      const tenant = await this.read(tx, tenantId);
      const now = this.clock.now();
      const current = tenant.lock;
      if (current !== undefined && current.owner !== owner && current.expiresAt.getTime() > now.getTime()) {
        throw new LockHeldError(tenantId, current.owner, current.expiresAt);
      }
      return this.writeLock(tx, tenantId, tenant, { owner, expiresAt: new Date(now.getTime() + ttlMs) }, now);
    });
  }

  /** Estende a trava de quem a tem; vencida ou de outro dono, recusa (o passo precisa adquirir de novo). */
  async renewLock(tenantId: string, owner: string, ttlMs: number): Promise<TenantLock> {
    return this.store.runTransaction(async (tx) => {
      const tenant = await this.read(tx, tenantId);
      const now = this.clock.now();
      if (!this.holds(tenant, owner, now)) throw new LockNotHeldError(tenantId, owner);
      return this.writeLock(tx, tenantId, tenant, { owner, expiresAt: new Date(now.getTime() + ttlMs) }, now);
    });
  }

  /** Solta a trava do dono. Sem trava é idempotente; trava de outro dono é recusada e fica como está. */
  async releaseLock(tenantId: string, owner: string): Promise<void> {
    await this.store.runTransaction(async (tx) => {
      const tenant = await this.read(tx, tenantId);
      if (tenant.lock === undefined) return;
      if (tenant.lock.owner !== owner) throw new LockNotHeldError(tenantId, owner);
      const { lock: _released, ...rest } = tenant;
      tx.set(COLLECTIONS.tenants, tenantId, tenantSchema.parse({ ...rest, updatedAt: this.clock.now() }));
    });
  }

  private async findOne(field: string, value: string): Promise<TenantRecord | undefined> {
    const [doc] = await this.store.query(COLLECTIONS.tenants, {
      where: [{ field, op: '==', value }],
      limit: 1,
    });
    if (doc === undefined) return undefined;
    return { id: doc.id, ...parseDocument(tenantSchema, COLLECTIONS.tenants, doc.id, doc.data) };
  }

  private holds(tenant: Tenant, owner: string, now: Date): boolean {
    return (
      tenant.lock !== undefined &&
      tenant.lock.owner === owner &&
      tenant.lock.expiresAt.getTime() > now.getTime()
    );
  }

  private writeLock(
    tx: { set(collection: string, id: string, data: Tenant): void },
    tenantId: string,
    tenant: Tenant,
    lock: TenantLock,
    now: Date,
  ): TenantLock {
    tx.set(COLLECTIONS.tenants, tenantId, tenantSchema.parse({ ...tenant, lock, updatedAt: now }));
    return lock;
  }

  private async read(reader: DocumentReader, tenantId: string): Promise<Tenant> {
    const data = await reader.get(COLLECTIONS.tenants, tenantId);
    if (data === undefined) throw new TenantNotFoundError(tenantId);
    return parseDocument(tenantSchema, COLLECTIONS.tenants, tenantId, data);
  }

  private async readSlug(reader: DocumentReader, slug: string): Promise<SlugDocument | undefined> {
    const data = await reader.get(COLLECTIONS.slugs, slug);
    if (data === undefined) return undefined;
    return parseDocument(slugDocumentSchema, COLLECTIONS.slugs, slug, data);
  }
}

/** O contrato de um cliente como o aditivo o registra (só contratos do modelo por GB/dia chegam a um aditivo). */
function termsOf(tenant: Tenant): ContractTermsSnapshot {
  return contractTermsSnapshotSchema.parse({
    hosting: hostingOf(tenant),
    configuration: tenant.configuration,
    limits: tenant.limits,
    pricing: tenant.pricing,
    ...(tenant.contractPricing === undefined ? {} : { contractPricing: tenant.contractPricing }),
    ...(tenant.contractTerm === undefined ? {} : { contractTerm: tenant.contractTerm }),
  });
}

/** Quantos endereços públicos anteriores o cliente guarda (os mais novos; o registro em `slugs/` fica com todos). */
const MAX_PREVIOUS_PUBLIC_SUBDOMAINS = 20;

/** O documento `slugs/{rótulo}` de um endereço público tomado por um cliente (sem prazo: nunca vence). */
function publicAddressTaken(tenantId: string, now: Date): SlugDocument {
  return slugDocumentSchema.parse({ state: 'taken', tenantId, publicAddress: true, updatedAt: now });
}

/**
 * Reserva do mesmo checkout (a mesma sessão e, com id reservado, o mesmo id), ou subdomínio livre (liberado, ou
 * reserva de outro já vencida que o TTL ainda não apagou): o slug pode ser tomado.
 */
function slugAvailableFor(
  current: SlugDocument,
  tenant: Tenant,
  reservedId: string | undefined,
  now: Date,
): boolean {
  const sameCheckout =
    current.state === 'reserved' &&
    current.checkoutSessionId !== undefined &&
    current.checkoutSessionId === tenant.consent?.checkoutSessionId &&
    (reservedId === undefined || current.tenantId === reservedId);
  return sameCheckout || isSlugFree(current, now);
}
