import { Inject, Injectable } from '@nestjs/common';
import {
  NODE_SYNC_INTERVAL_SECONDS,
  NODE_SYNC_MAX_CLOCK_SKEW_MS,
  NODE_SYNC_MAX_SOURCES,
  NODE_SYNC_MAX_USERS,
  NODE_SYNC_POLL_MAX_SECONDS,
  NODE_SYNC_POLL_MIN_SECONDS,
  NODE_SYNC_PROTOCOL,
  NODE_SYNC_RESPONSE_MAX_BYTES,
  type NodeSyncAwsIdentity,
  type NodeSyncCredentialReport,
  type NodeSyncDesiredSource,
  type NodeSyncDesiredUser,
  nodeSyncDesiredSourceSchema,
  nodeSyncDesiredUserSchema,
  type NodeSyncRequest,
  type NodeSyncResponse,
  nodeSyncResponseSchema,
  type NodeSyncSourceCode,
  type NodeSyncSourceReport,
  type NodeSyncUserReport,
  respondsTo,
} from '@verax/shared';
import type { z } from 'zod';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { AuditService } from '../audit/audit.service.js';
import { cloudflareOauthSettings, isTenantReleased } from '../cloudflare-oauth/cloudflare-oauth-settings.js';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { enrollmentHash, nodeKeyValid, sameHash } from '../enrollment/enrollment.js';
import { COLLECTIONS } from '../firestore/collections.js';
import { issueForSync, readForSync } from '../detection-ai/ai-session.js';
import {
  DOCUMENT_STORE,
  type DocumentReader,
  type DocumentStore,
  type DocumentTransaction,
  equalValues,
  parseDocument,
} from '../firestore/document-store.js';
import { SharedIntelPublisher } from '../shared-intel/shared-intel-publisher.js';
import {
  NODE_SYNC_SHARED_INTEL_DOC,
  nodeSharedIntelSchema,
  type PublishedSharedIntel,
} from '../shared-intel/shared-intel.schema.js';
import { TenantStore } from '../tenants/tenant-store.js';
import { hostingOf, type TenantRecord } from '../tenants/tenant.schema.js';
import { AwsNodeIdentityUnavailableError, AwsNodeIdentityVerifier } from './aws-node-identity.js';
import { NodeIdentityVerifier } from './node-identity.js';
import { NODE_SYNC_ACTIVE_STATES } from './node-sync-states.js';
import {
  type LogSource,
  type NodeSyncAuthKind,
  logSourceReportSchema,
  logSourceSchema,
  type LogSourceSecret,
  logSourceSecretSchema,
  NODE_SYNC_CLOUDFLARE_OAUTH_DOC,
  NODE_SYNC_DESIRED_DOC,
  NODE_SYNC_STATE_DOC,
  nodeCloudflareOauthSchema,
  nodeSyncDesiredSchema,
  type NodeSyncState,
  nodeSyncStateSchema,
  type NodeUser,
  nodeUserReportSchema,
  nodeUserSchema,
  type NodeUserSecret,
  nodeUserSecretSchema,
  STORED_NODE_CAPABILITIES,
} from './node-sync.schema.js';

/** O que a sincronização recusa, cada um com o seu status (`internal-node-sync.controller.ts`). */
export type NodeSyncRefusal =
  'invalid_request' | 'clock_skew' | 'unauthenticated' | 'not_found' | 'stale_sequence';

export type NodeSyncOutcome =
  | { ok: true; response: NodeSyncResponse }
  | { ok: false; reason: NodeSyncRefusal }
  | { ok: false; reason: 'too_soon'; retryAfterSeconds: number };

/** Uma chamada aceita por cliente a cada 20 s (`nodeSync/state.lastSeenAt`): mais que isso é 429 com `Retry-After`. */
export const NODE_SYNC_MIN_INTERVAL_MS = 20_000;

/**
 * Os códigos da credencial que o nó não vai mudar tentando de novo a mesma revisão: o envelope consumido sai do
 * Firestore (o console mostra "reenviar"). `source_unavailable` e `internal_error` ficam: o nó tenta de novo.
 */
export const TERMINAL_CREDENTIAL_CODES: ReadonlySet<NodeSyncSourceCode> = new Set([
  'credential_unreadable',
  'credential_rejected_invalid',
  'credential_rejected_inactive',
  'credential_rejected_expired',
  'credential_rejected_not_yet_valid',
  'credential_rejected_no_account_access',
  'credential_rejected_wrong_identity',
  'credential_kind_not_allowed',
  'vault_disabled',
]);

/**
 * A ordem dos itens na resposta, do que pede ação ao que só confirma (o nó nunca deduz remoção da ausência: o que fica
 * de fora espera a próxima chamada). Quando a resposta inteira não cabe no que o nó lê, saem primeiro os que pedem ação;
 * o nó aplica, conta, e na volta seguinte esses passam para o fim, abrindo lugar para os adiados.
 */
const TIER = {
  /** Fonte com a credencial pendente. */
  sourceCredential: 0,
  /** Usuário pedido ainda sem resultado (pequeno, e com prazo: `notAfter`). */
  user: 1,
  /** Fonte numa revisão que o nó ainda não processou (ou nunca relatou). */
  sourcePending: 2,
  /** Fonte que falhou nesta revisão: o nó tenta de novo pela regra dele. */
  sourceFailed: 3,
  /** Fonte já aplicada (ou removida) nesta revisão. */
  sourceInSync: 4,
} as const;

interface ResponseItem {
  tier: (typeof TIER)[keyof typeof TIER];
  id: string;
  /** Bytes do item no JSON, com a vírgula que o separa do anterior. */
  bytes: number;
  envelope: boolean;
  source?: NodeSyncDesiredSource;
  user?: NodeSyncDesiredUser;
}

function jsonBytes(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value), 'utf8');
}

/** A credencial da fonte, conferida contra o relato do nó, saiu do Firestore? */
function credentialConsumed(
  report: NodeSyncCredentialReport | null | undefined,
  secret: LogSourceSecret,
): boolean {
  if (report === null || report === undefined || report.revision === null) return false;
  if (report.revision < secret.revision) return false;
  return report.outcome === 'applied' || (report.code !== null && TERMINAL_CREDENTIAL_CODES.has(report.code));
}

/** A última revisão da credencial do console que o nó disse ter aplicado (0: nenhuma). */
function appliedCredentialRevision(report: NodeSyncSourceReport | undefined): number {
  const credential = report?.credential;
  if (credential === null || credential === undefined || credential.revision === null) return 0;
  return credential.outcome === 'applied' ? credential.revision : 0;
}

/**
 * Outra instalação do nó (uma reinstalação, com o banco novo): o cliente do banco do nó ou a impressão digital da chave
 * do cofre mudou, com o valor guardado e o do pedido presentes. A sequência do nó novo recomeça do 1.
 */
function isNewInstallation(state: NodeSyncState, node: NodeSyncRequest['node']): boolean {
  const tenantChanged =
    state.nodeTenantId !== null && node.tenantId !== null && state.nodeTenantId !== node.tenantId;
  const keyChanged =
    state.vaultKey !== null &&
    node.vaultKey !== null &&
    state.vaultKey.fingerprint !== node.vaultKey.fingerprint;
  return tenantChanged || keyChanged;
}

function retryAfterSeconds(elapsedMs: number): number {
  const waitMs = NODE_SYNC_MIN_INTERVAL_MS - Math.max(0, elapsedMs);
  return Math.min(NODE_SYNC_MIN_INTERVAL_MS / 1000, Math.max(1, Math.ceil(waitMs / 1000)));
}

async function readCollection<T extends z.ZodType>(
  reader: DocumentReader,
  collection: string,
  schema: T,
): Promise<Map<string, z.infer<T>>> {
  const docs = await reader.query(collection);
  const result = new Map<string, z.infer<T>>();
  for (const doc of [...docs].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
    result.set(doc.id, parseDocument(schema, collection, doc.id, doc.data));
  }
  return result;
}

/** O que a transação contou, para a linha de log (nunca um envelope, uma chave ou um e-mail). */
interface SyncCounts {
  unknownSources: number;
  unknownUsers: number;
  reportsWritten: number;
  consumedEnvelopes: number;
  sentEnvelopes: number;
  /** Itens que não couberam na resposta (vão na próxima chamada). */
  deferredItems: number;
  responseBytes: number;
  invalidItems: number;
  identityChanged: boolean;
  /** Outra instalação (outro cliente no banco do nó ou outra chave do cofre): a sequência recomeçou. */
  newInstallation: boolean;
  firstSeen: boolean;
  /**
   * Inteligência compartilhada: os indicadores que o nó mandou, os que são novos em relação à contribuição anterior dele
   * (para notar um nó inundando a lista), se foram aceitos e se a lista foi na resposta.
   */
  sharedIntelIndicators: number;
  sharedIntelNew: number;
  sharedIntelAccepted: boolean;
  sharedIntelListSent: boolean;
}

type ApplyResult =
  | { ok: true; response: NodeSyncResponse; counts: SyncCounts }
  | { ok: false; reason: 'stale_sequence' }
  | { ok: false; reason: 'too_soon'; retryAfterSeconds: number };

type Refuse = (reason: 'unauthenticated' | 'not_found', detail: string, tenantId?: string) => Resolution;

type Resolution = { ok: true; tenant: TenantRecord } | { ok: false; reason: 'unauthenticated' | 'not_found' };

/**
 * A sincronização do nó dedicado no cp-worker (o cp-public só repassa; docs/ARQUITETURA.md, "Sincronização com o plano
 * de controle"):
 *
 * 1. a credencial é conferida de novo aqui, independente do cp-public, e o cliente sai **só** dela: o token do nó
 *    gerenciado (assinatura, `aud`, `sub` → `resources.serviceAccountUniqueId`, o projeto e o nome da VM), a assinatura
 *    do papel da instância do nó na AWS (conferida no STS: o papel `verax-node-<slug>` da conta dos nós → o cliente do
 *    slug) ou a chave do nó da VM do cliente (o hash, como no `report` do registro). Credencial de uma plataforma com o
 *    corpo da outra: 401. Cliente fora dos estados com nó, da célula (`placement`) ou de outra hospedagem: 404;
 * 2. o `sentAt` dentro de ±10 min do relógio do plano de controle e, na transação, a `sequence` maior que a última
 *    aceita (409 `stale_sequence`) e no máximo uma chamada a cada 20 s (429). Uma instalação nova (outro cliente no
 *    banco do nó ou outra chave do cofre, as duas identidades presentes) recomeça a sequência: é aceita com qualquer
 *    `sequence`, desde que o `sentAt` seja mais novo que o da última chamada aceita (senão 409: um pedido capturado da
 *    instalação anterior não troca a identidade de volta);
 * 3. grava `nodeSync/state`; com outro cliente no banco do nó ou outra chave do cofre (reinstalação), audita
 *    `node_sync.identity_changed` e descarta os envelopes pendentes, que não abririam mais;
 * 4. grava os relatos só dos itens que existem sob este cliente (os outros são ignorados e contados no log) e apaga os
 *    envelopes consumidos;
 * 5. responde o estado desejado das capacidades que o nó anunciou (a de `cloudflare_oauth` é a configuração do app, só
 *    para o nó gerenciado de um cliente liberado, e `null` para os outros), conferido com os schemas estritos do protocolo e
 *    dentro do que o nó lê (`NODE_SYNC_RESPONSE_MAX_BYTES`): o que não cabe fica para a próxima chamada, nunca um 503;
 * 6. com `shared_intel` (a inteligência compartilhada, `shared-intel/`): ligada, guarda os indicadores que o nó
 *    gerenciado de cliente mandou (`nodeSync/sharedIntel`, sob o cliente) e pede que ele continue mandando
 *    (`contribute`); o nó na VM do cliente (`node_key`: o cliente tem a chave e o banco) só recebe a lista, e o que ele
 *    mandar é descartado. Desligada, apaga o que havia e responde `enabled: false` (o nó apaga a lista dele). A lista
 *    assinada vai na resposta só quando o nó tem outra versão.
 */
@Injectable()
export class NodeSyncService {
  constructor(
    @Inject(DOCUMENT_STORE) private readonly store: DocumentStore,
    private readonly tenants: TenantStore,
    private readonly audit: AuditService,
    private readonly verifier: NodeIdentityVerifier,
    private readonly awsVerifier: AwsNodeIdentityVerifier,
    private readonly sharedIntel: SharedIntelPublisher,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @InjectPinoLogger(NodeSyncService.name) private readonly logger: PinoLogger,
  ) {}

  /** O nó gerenciado na GCP (`POST /internal/node-sync/managed`): o token de identidade do Google da conta do nó. */
  async syncManaged(token: string, request: NodeSyncRequest, requestId?: string): Promise<NodeSyncOutcome> {
    const resolved = await this.resolveManaged(
      token,
      request,
      this.refuser('gcp_identity', requestId),
      requestId,
    );
    return this.syncResolved(resolved, 'gcp_identity', request, requestId);
  }

  /** A VM do cliente (`POST /internal/node-sync/customer`): a chave do nó que o registro entregou. */
  async syncCustomer(
    nodeKey: string,
    request: NodeSyncRequest,
    requestId?: string,
  ): Promise<NodeSyncOutcome> {
    const resolved = await this.resolveCustomer(nodeKey, request, this.refuser('node_key', requestId));
    return this.syncResolved(resolved, 'node_key', request, requestId);
  }

  /**
   * O nó na AWS (`POST /internal/node-sync/aws`): a assinatura do papel da instância, conferida no STS. O STS fora do ar
   * (ou a conta dos nós sem configurar) lança `AwsNodeIdentityUnavailableError`: 503, e o nó tenta de novo.
   */
  async syncAws(
    identity: NodeSyncAwsIdentity,
    request: NodeSyncRequest,
    requestId?: string,
  ): Promise<NodeSyncOutcome> {
    const resolved = await this.resolveAws(
      identity,
      request,
      this.refuser('aws_identity', requestId),
      requestId,
    );
    return this.syncResolved(resolved, 'aws_identity', request, requestId);
  }

  /** O caminho comum depois da credencial conferida: o relógio, a transação e o log. */
  private async syncResolved(
    resolved: Resolution,
    authKind: NodeSyncAuthKind,
    request: NodeSyncRequest,
    requestId: string | undefined,
  ): Promise<NodeSyncOutcome> {
    if (!resolved.ok) return resolved;
    const tenant = resolved.tenant;
    const now = this.clock.now();
    if (Math.abs(Date.parse(request.sentAt) - now.getTime()) > NODE_SYNC_MAX_CLOCK_SKEW_MS) {
      this.logger.info(
        { event: 'node_sync_refused', tenantId: tenant.id, reason: 'clock_skew', requestId },
        'sincronização do nó recusada',
      );
      return { ok: false, reason: 'clock_skew' };
    }
    // A lista da inteligência compartilhada fora da transação do nó (refazê-la lê todos os clientes).
    const published = respondsTo(request.capabilities, 'shared_intel')
      ? await this.sharedIntel.current()
      : null;
    const result = await this.store.runTransaction((tx) =>
      this.apply(tx, tenant, authKind, request, now, requestId, published),
    );
    if (!result.ok) {
      this.logger.info(
        { event: 'node_sync_refused', tenantId: tenant.id, reason: result.reason, requestId },
        'sincronização do nó recusada',
      );
      return result;
    }
    const { counts } = result;
    if (counts.invalidItems > 0) {
      this.logger.error(
        { event: 'node_sync_invalid_desired', tenantId: tenant.id, items: counts.invalidItems, requestId },
        'item desejado fora do protocolo ficou fora da resposta',
      );
    }
    this.logger.info(
      {
        event: 'node_sync',
        tenantId: tenant.id,
        authKind,
        sequence: request.sequence,
        generation: result.response.generation,
        sources: request.sources.length,
        users: request.users.length,
        ...counts,
        requestId,
      },
      'sincronização do nó',
    );
    return { ok: true, response: result.response };
  }

  /*
   * O cliente sai da credencial, conferida aqui; nada do corpo escolhe o cliente (só a plataforma é cruzada). Cada
   * credencial tem a sua rota e a sua entrada (`syncManaged`, `syncCustomer`), e as duas autenticam por inteiro: o
   * token do Google do nó gerenciado (assinatura, audiência, conta de serviço, projeto e VM) e a chave do registro da VM
   * do cliente (o hash guardado no registro). Nada no worker lê do corpo qual das duas é.
   */

  /** A recusa com o motivo no log (nunca a credencial), no formato de `Resolution`. */
  private refuser(authKind: NodeSyncAuthKind, requestId: string | undefined): Refuse {
    return (reason, detail, tenantId) => {
      this.logger.warn(
        { event: 'node_sync_refused', reason: detail, authKind, tenantId, requestId },
        'sincronização do nó recusada',
      );
      return { ok: false, reason };
    };
  }

  /** O nó gerenciado na GCP: o token do Google confere a assinatura, e a conta de serviço, o projeto e a VM dele. */
  private async resolveManaged(
    token: string,
    request: NodeSyncRequest,
    refuse: Refuse,
    requestId: string | undefined,
  ): Promise<Resolution> {
    const verification = await this.verifier.verify(token);
    if (!verification.ok) return refuse('unauthenticated', `token_${verification.reason}`);
    const identity = verification.identity;
    if (request.node.platform !== 'gcp') return refuse('unauthenticated', 'platform_mismatch');
    if (request.node.serviceAccountId !== identity.serviceAccountId) {
      return refuse('unauthenticated', 'service_account_mismatch');
    }
    const candidates = await this.tenants.findByServiceAccountUniqueId(identity.serviceAccountId);
    if (candidates.length > 1) {
      // A conta de serviço é de um nó só: dois clientes com ela é um erro de dados, nunca um a escolher.
      this.logger.error(
        {
          event: 'node_sync_identity_ambiguous',
          tenantIds: candidates.map((candidate) => candidate.id),
          requestId,
        },
        'dois clientes com a mesma conta de serviço do nó',
      );
      return { ok: false, reason: 'not_found' };
    }
    const tenant = candidates[0];
    if (tenant === undefined) return refuse('not_found', 'unknown_service_account');
    if (hostingOf(tenant) !== 'verax') return refuse('unauthenticated', 'hosting_mismatch', tenant.id);
    if (
      tenant.resources?.nodesProject !== identity.projectId ||
      tenant.resources.instanceName !== identity.instanceName
    ) {
      return refuse('unauthenticated', 'instance_mismatch', tenant.id);
    }
    if (tenant.placement !== undefined || !NODE_SYNC_ACTIVE_STATES.has(tenant.state)) {
      return refuse('not_found', 'tenant_not_eligible', tenant.id);
    }
    return { ok: true, tenant };
  }

  /**
   * O nó na AWS: a sessão de instância do papel `verax-node-<slug>` na conta dos nós (o STS diz), e o cliente desse slug,
   * hospedado pela Verax. O corpo tem de ser o de um nó na AWS (`platform: 'aws'`, sem conta de serviço do Google).
   */
  private async resolveAws(
    identity: NodeSyncAwsIdentity,
    request: NodeSyncRequest,
    refuse: Refuse,
    requestId: string | undefined,
  ): Promise<Resolution> {
    let verification;
    try {
      verification = await this.awsVerifier.verify(identity);
    } catch (error) {
      if (error instanceof AwsNodeIdentityUnavailableError) {
        this.logger.warn(
          { event: 'node_sync_aws_unavailable', reason: error.reason, requestId },
          'sincronização do nó na AWS sem a conferência no STS',
        );
      }
      throw error;
    }
    if (!verification.ok) {
      const code = verification.code === undefined ? '' : `_${verification.code}`;
      return refuse('unauthenticated', `aws_${verification.reason}${code}`);
    }
    const node = verification.identity;
    if (request.node.platform !== 'aws') return refuse('unauthenticated', 'platform_mismatch');
    if (request.node.serviceAccountId !== null) return refuse('unauthenticated', 'service_account_mismatch');
    const tenant = await this.tenants.findBySlug(node.slug);
    if (tenant === undefined) return refuse('not_found', 'unknown_node_role');
    if (hostingOf(tenant) !== 'verax') return refuse('unauthenticated', 'hosting_mismatch', tenant.id);
    if (tenant.placement !== undefined || !NODE_SYNC_ACTIVE_STATES.has(tenant.state)) {
      return refuse('not_found', 'tenant_not_eligible', tenant.id);
    }
    this.logger.debug(
      {
        event: 'node_sync_aws_identity',
        tenantId: tenant.id,
        instanceId: node.instanceId,
        roleId: node.roleId,
        requestId,
      },
      'nó na AWS conferido no STS',
    );
    return { ok: true, tenant };
  }

  /** A VM do cliente: a chave do registro (o hash dela guardado no registro do cliente). */
  private async resolveCustomer(
    nodeKey: string,
    request: NodeSyncRequest,
    refuse: Refuse,
  ): Promise<Resolution> {
    const nodeKeyHash = enrollmentHash(nodeKey);
    const tenant = await this.tenants.findByNodeKeyHash(nodeKeyHash);
    if (tenant === undefined || !sameHash(tenant.enrollment?.nodeKeyHash, nodeKeyHash)) {
      return refuse('unauthenticated', 'unknown_node_key');
    }
    if (hostingOf(tenant) !== 'customer') return refuse('unauthenticated', 'hosting_mismatch', tenant.id);
    if (request.node.platform !== 'vm') return refuse('unauthenticated', 'platform_mismatch', tenant.id);
    if (tenant.placement !== undefined || !nodeKeyValid(tenant, nodeKeyHash)) {
      return refuse('not_found', 'tenant_not_eligible', tenant.id);
    }
    return { ok: true, tenant };
  }

  /** A transação: lê tudo do cliente, confere a sequência e o intervalo, grava e monta a resposta. */
  private async apply(
    tx: DocumentTransaction,
    tenant: TenantRecord,
    authKind: NodeSyncAuthKind,
    request: NodeSyncRequest,
    now: Date,
    requestId: string | undefined,
    published: PublishedSharedIntel | null,
  ): Promise<ApplyResult> {
    const tenantId = tenant.id;
    const stateCollection = COLLECTIONS.nodeSync(tenantId);
    const stateData = await tx.get(stateCollection, NODE_SYNC_STATE_DOC);
    const state =
      stateData === undefined
        ? undefined
        : parseDocument(nodeSyncStateSchema, stateCollection, NODE_SYNC_STATE_DOC, stateData);
    const node = request.node;
    const newInstallation = state !== undefined && isNewInstallation(state, node);
    if (newInstallation) {
      // A sequência recomeça com a instalação; o `sentAt` é que tem de andar para a frente.
      if (Date.parse(request.sentAt) <= state.lastSentAt.getTime())
        return { ok: false, reason: 'stale_sequence' };
    } else if (state !== undefined && request.sequence <= state.sequence) {
      return { ok: false, reason: 'stale_sequence' };
    }
    if (state !== undefined) {
      const elapsed = now.getTime() - state.lastSeenAt.getTime();
      if (elapsed < NODE_SYNC_MIN_INTERVAL_MS) {
        return { ok: false, reason: 'too_soon', retryAfterSeconds: retryAfterSeconds(elapsed) };
      }
    }
    const desiredData = await tx.get(stateCollection, NODE_SYNC_DESIRED_DOC);
    const desired =
      desiredData === undefined
        ? undefined
        : parseDocument(nodeSyncDesiredSchema, stateCollection, NODE_SYNC_DESIRED_DOC, desiredData);
    const sources = await readCollection(tx, COLLECTIONS.logSources(tenantId), logSourceSchema);
    const sourceSecrets = await readCollection(
      tx,
      COLLECTIONS.logSourceSecrets(tenantId),
      logSourceSecretSchema,
    );
    const sourceReports = await readCollection(
      tx,
      COLLECTIONS.logSourceReports(tenantId),
      logSourceReportSchema,
    );
    const users = await readCollection(tx, COLLECTIONS.nodeUsers(tenantId), nodeUserSchema);
    const userSecrets = await readCollection(tx, COLLECTIONS.nodeUserSecrets(tenantId), nodeUserSecretSchema);
    const userReports = await readCollection(tx, COLLECTIONS.nodeUserReports(tenantId), nodeUserReportSchema);
    const sharedIntelData =
      request.sharedIntel === undefined
        ? undefined
        : await tx.get(stateCollection, NODE_SYNC_SHARED_INTEL_DOC);
    // A conversa com a IA (`detection-ai/`): só para o nó que anuncia a capacidade.
    const detectionAiRead = respondsTo(request.capabilities, 'detection_ai')
      ? await readForSync(tx, tenantId, now)
      : undefined;

    const counts: SyncCounts = {
      unknownSources: 0,
      unknownUsers: 0,
      reportsWritten: 0,
      consumedEnvelopes: 0,
      sentEnvelopes: 0,
      deferredItems: 0,
      responseBytes: 0,
      invalidItems: 0,
      identityChanged: false,
      newInstallation,
      firstSeen: state === undefined,
      sharedIntelIndicators: request.sharedIntel?.indicators.length ?? 0,
      sharedIntelNew: 0,
      sharedIntelAccepted: false,
      sharedIntelListSent: false,
    };
    const previousFingerprint = state?.vaultKey?.fingerprint ?? null;
    const fingerprint = node.vaultKey?.fingerprint ?? null;
    counts.identityChanged =
      state !== undefined && (state.nodeTenantId !== node.tenantId || previousFingerprint !== fingerprint);

    // --- os relatos, só dos itens deste cliente --------------------------------------------------------------------
    const sourceReportsById = new Map<string, NodeSyncSourceReport>();
    for (const report of request.sources) {
      if (!sources.has(report.id)) {
        counts.unknownSources += 1;
        continue;
      }
      sourceReportsById.set(report.id, report);
      const previous = sourceReports.get(report.id);
      if (previous === undefined || !equalValues(previous.report, report)) {
        tx.set(
          COLLECTIONS.logSourceReports(tenantId),
          report.id,
          logSourceReportSchema.parse({ report, reportedAt: now }),
        );
        counts.reportsWritten += 1;
      }
    }
    const userReportsById = new Map<string, NodeSyncUserReport>();
    for (const report of request.users) {
      if (!users.has(report.requestId)) {
        counts.unknownUsers += 1;
        continue;
      }
      userReportsById.set(report.requestId, report);
      const previous = userReports.get(report.requestId);
      if (previous === undefined || !equalValues(previous.report, report)) {
        tx.set(
          COLLECTIONS.nodeUserReports(tenantId),
          report.requestId,
          nodeUserReportSchema.parse({ report, reportedAt: now }),
        );
        counts.reportsWritten += 1;
      }
    }

    // --- os envelopes consumidos -----------------------------------------------------------------------------------
    const consumedSources = new Set<string>();
    for (const [id, secret] of sourceSecrets) {
      const source = sources.get(id);
      const consumed =
        counts.identityChanged ||
        source === undefined ||
        source.state === 'removed' ||
        credentialConsumed(sourceReportsById.get(id)?.credential, secret);
      if (consumed) consumedSources.add(id);
    }
    const consumedUsers = new Set<string>();
    for (const [id] of userSecrets) {
      const user = users.get(id);
      const consumed =
        counts.identityChanged ||
        user === undefined ||
        userReportsById.has(id) ||
        user.notAfter.getTime() <= now.getTime();
      if (consumed) consumedUsers.add(id);
    }
    for (const id of consumedSources) tx.delete(COLLECTIONS.logSourceSecrets(tenantId), id);
    for (const id of consumedUsers) tx.delete(COLLECTIONS.nodeUserSecrets(tenantId), id);
    counts.consumedEnvelopes = consumedSources.size + consumedUsers.size;

    // --- o estado do nó --------------------------------------------------------------------------------------------
    const vaultKey =
      node.vaultKey === null
        ? null
        : {
            ...node.vaultKey,
            since: state?.vaultKey?.fingerprint === node.vaultKey.fingerprint ? state.vaultKey.since : now,
          };
    const nextState: NodeSyncState = nodeSyncStateSchema.parse({
      lastSeenAt: now,
      lastSentAt: new Date(request.sentAt),
      sequence: request.sequence,
      authKind,
      platform: node.platform,
      commit: node.commit,
      capabilities: request.capabilities.filter((capability) => STORED_NODE_CAPABILITIES.has(capability)),
      nodeTenantId: node.tenantId,
      vaultKey,
      serviceAccountId: node.serviceAccountId,
      egressIps: node.egressIps,
      audience: node.audience,
      error: node.error,
    });
    tx.set(stateCollection, NODE_SYNC_STATE_DOC, nextState);
    const announcesOauth = respondsTo(request.capabilities, 'cloudflare_oauth');
    if (announcesOauth) {
      tx.set(
        stateCollection,
        NODE_SYNC_CLOUDFLARE_OAUTH_DOC,
        nodeCloudflareOauthSchema.parse({ sequence: request.sequence, seenAt: now }),
      );
    }
    // --- a inteligência compartilhada: o que o nó gerenciado mandou fica sob o cliente, só com ela ligada ----------
    const sharedIntelContribute = this.sharedIntelContributes(authKind);
    if (request.sharedIntel !== undefined) {
      const previous = nodeSharedIntelSchema.safeParse(sharedIntelData);
      if (sharedIntelContribute) {
        const indicators = request.sharedIntel.indicators;
        const before = new Set(
          previous.success ? previous.data.indicators.map((item) => `${item.kind}|${item.value}`) : [],
        );
        counts.sharedIntelNew = indicators.filter((item) => !before.has(`${item.kind}|${item.value}`)).length;
        counts.sharedIntelAccepted = true;
        if (!previous.success || !equalValues(previous.data.indicators, indicators)) {
          tx.set(
            stateCollection,
            NODE_SYNC_SHARED_INTEL_DOC,
            nodeSharedIntelSchema.parse({ indicators, reportedAt: now }),
          );
        }
      } else if (sharedIntelData !== undefined) {
        // Desligada, ou um nó que não contribui: o que ele mandou antes deixa de existir aqui.
        tx.delete(stateCollection, NODE_SYNC_SHARED_INTEL_DOC);
      }
    }
    if (counts.identityChanged) {
      this.audit.record(tx, {
        actor: 'system',
        action: 'node_sync.identity_changed',
        tenantId,
        details: {
          previousNodeTenantId: state?.nodeTenantId ?? null,
          nodeTenantId: node.tenantId,
          previousFingerprint,
          fingerprint,
          previousKeyVersion: state?.vaultKey?.version ?? null,
          keyVersion: node.vaultKey?.version ?? null,
          discardedEnvelopes: counts.consumedEnvelopes,
          newInstallation,
          previousSequence: state?.sequence ?? null,
          sequence: request.sequence,
        },
        requestId,
      });
    }

    // --- a resposta ------------------------------------------------------------------------------------------------
    const usable = (secret: LogSourceSecret | NodeUserSecret): boolean =>
      node.vaultKey !== null &&
      secret.fingerprint === node.vaultKey.fingerprint &&
      secret.nodeTenantId === node.tenantId;
    const items: ResponseItem[] = [];
    if (respondsTo(request.capabilities, 'log_sources')) {
      items.push(
        ...this.sourceItems(sources, sourceSecrets, consumedSources, sourceReportsById, usable, counts),
      );
    }
    if (respondsTo(request.capabilities, 'users')) {
      items.push(...this.userItems(users, userSecrets, consumedUsers, userReports, usable, now, counts));
    }
    // A lista vai inteira no esqueleto (tem teto próprio, `SHARED_INTEL_MAX_PAYLOAD_LENGTH`): as fontes e os usuários
    // ficam com o resto do limite. Só quando o nó não tem esta versão.
    const listSent =
      published !== null &&
      request.sharedIntel !== undefined &&
      request.sharedIntel.listVersion !== published.version;
    counts.sharedIntelListSent = listSent;
    const response = this.fit(
      {
        protocol: NODE_SYNC_PROTOCOL,
        generation: desired?.generation ?? 0,
        pollAfterSeconds: NODE_SYNC_INTERVAL_SECONDS,
        ...(respondsTo(request.capabilities, 'log_sources') ? { sources: [] } : {}),
        ...(respondsTo(request.capabilities, 'users') ? { users: [] } : {}),
        ...(announcesOauth ? { cloudflareOauth: this.cloudflareOauthOf(tenant, authKind) } : {}),
        ...(request.sharedIntel !== undefined
          ? {
              sharedIntel: {
                enabled: this.sharedIntel.enabled,
                contribute: sharedIntelContribute,
                list: listSent && published !== null ? published.signed : null,
              },
            }
          : {}),
        ...(detectionAiRead === undefined
          ? {}
          : { detectionAi: issueForSync(tx, tenantId, detectionAiRead, now) }),
      },
      items,
      counts,
    );
    // O que sai é o que o protocolo aceita: um erro aqui é do plano de controle (503), nunca uma resposta torta.
    return { ok: true, response: nodeSyncResponseSchema.parse(response), counts };
  }

  /**
   * O plano de controle aceita os indicadores deste nó? Ligada, e só o nó gerenciado (`gcp_identity`: a identidade da
   * GCP, a imagem e o banco são da Verax). O nó na VM do cliente (`node_key`) tem a chave e o banco nas mãos do cliente,
   * que poderia mandar endereços à escolha dele, e o que ele mandasse viraria detecção nos outros clientes: ele só
   * recebe a lista. O nó da própria Verax (`PLAN=interno`) fica de fora pelo lado dele (`contributesSharedIntel`).
   */
  private sharedIntelContributes(authKind: NodeSyncAuthKind): boolean {
    return this.sharedIntel.enabled && authKind === 'gcp_identity';
  }

  /**
   * A configuração do app do Cloudflare para este nó, ou `null` (desligada): só o nó gerenciado de um cliente liberado.
   * Nada dela é segredo.
   */
  private cloudflareOauthOf(
    tenant: TenantRecord,
    authKind: NodeSyncAuthKind,
  ): NonNullable<NodeSyncResponse['cloudflareOauth']> | null {
    const settings = cloudflareOauthSettings(this.config);
    if (settings === null || authKind !== 'gcp_identity' || !isTenantReleased(settings, tenant)) return null;
    return settings.config;
  }

  /**
   * Monta a resposta dentro do que o nó lê: os itens na ordem de `TIER` (e pelo id dentro de cada um), cada um só se
   * couber inteiro no que sobra de `NODE_SYNC_RESPONSE_MAX_BYTES` e no teto de itens do protocolo. O que fica de fora
   * vai na próxima chamada, com `pollAfterSeconds` no mínimo; ausência nunca é remoção.
   */
  private fit(base: NodeSyncResponse, items: ResponseItem[], counts: SyncCounts): NodeSyncResponse {
    // O esqueleto com o maior `pollAfterSeconds` possível: o tamanho final nunca passa do que foi contado.
    let used = jsonBytes({ ...base, pollAfterSeconds: NODE_SYNC_POLL_MAX_SECONDS });
    const sources: NodeSyncDesiredSource[] = [];
    const users: NodeSyncDesiredUser[] = [];
    const ordered = [...items].sort((a, b) => a.tier - b.tier || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    for (const item of ordered) {
      const full =
        item.source !== undefined
          ? sources.length >= NODE_SYNC_MAX_SOURCES
          : users.length >= NODE_SYNC_MAX_USERS;
      if (full || used + item.bytes > NODE_SYNC_RESPONSE_MAX_BYTES) {
        counts.deferredItems += 1;
        continue;
      }
      used += item.bytes;
      if (item.envelope) counts.sentEnvelopes += 1;
      if (item.source !== undefined) sources.push(item.source);
      if (item.user !== undefined) users.push(item.user);
    }
    const byId = <T>(list: T[], id: (item: T) => string): T[] =>
      list.sort((a, b) => (id(a) < id(b) ? -1 : id(a) > id(b) ? 1 : 0));
    const response: NodeSyncResponse = { ...base };
    if (base.sources !== undefined) response.sources = byId(sources, (source) => source.id);
    if (base.users !== undefined) response.users = byId(users, (user) => user.requestId);
    if (counts.deferredItems > 0) response.pollAfterSeconds = NODE_SYNC_POLL_MIN_SECONDS;
    counts.responseBytes = jsonBytes(response);
    return response;
  }

  /** As fontes desejadas, com a credencial pendente quando a revisão dela é mais nova que a última aplicada. */
  private sourceItems(
    sources: ReadonlyMap<string, LogSource>,
    secrets: ReadonlyMap<string, LogSourceSecret>,
    consumed: ReadonlySet<string>,
    reports: ReadonlyMap<string, NodeSyncSourceReport>,
    usable: (secret: LogSourceSecret) => boolean,
    counts: SyncCounts,
  ): ResponseItem[] {
    const items: ResponseItem[] = [];
    for (const [id, source] of sources) {
      const secret = secrets.get(id);
      const report = reports.get(id);
      const pending =
        source.state === 'active' &&
        secret !== undefined &&
        !consumed.has(id) &&
        usable(secret) &&
        secret.revision > appliedCredentialRevision(report);
      const parsed = nodeSyncDesiredSourceSchema.safeParse({
        id,
        revision: source.revision,
        state: source.state,
        spec: source.spec,
        credential: pending
          ? { revision: secret.revision, kind: secret.kind, envelope: secret.envelope }
          : null,
      });
      if (!parsed.success) {
        counts.invalidItems += 1;
        continue;
      }
      const tier = pending
        ? TIER.sourceCredential
        : report === undefined || report.revision < source.revision
          ? TIER.sourcePending
          : report.outcome === 'failed'
            ? TIER.sourceFailed
            : TIER.sourceInSync;
      items.push({ tier, id, bytes: jsonBytes(parsed.data) + 1, envelope: pending, source: parsed.data });
    }
    return items;
  }

  /** Os usuários pedidos ainda sem resultado, no prazo e com o envelope para a chave atual do nó. */
  private userItems(
    users: ReadonlyMap<string, NodeUser>,
    secrets: ReadonlyMap<string, NodeUserSecret>,
    consumed: ReadonlySet<string>,
    stored: ReadonlyMap<string, { report: NodeSyncUserReport }>,
    usable: (secret: NodeUserSecret) => boolean,
    now: Date,
    counts: SyncCounts,
  ): ResponseItem[] {
    const items: ResponseItem[] = [];
    for (const [id, user] of users) {
      const secret = secrets.get(id);
      if (secret === undefined || consumed.has(id) || !usable(secret)) continue;
      if (stored.get(id)?.report.outcome === 'created') continue;
      if (user.notAfter.getTime() <= now.getTime()) continue;
      const parsed = nodeSyncDesiredUserSchema.safeParse({
        requestId: id,
        name: user.name,
        email: user.email,
        role: user.role,
        envelope: secret.envelope,
        notAfter: user.notAfter.toISOString(),
      });
      if (!parsed.success) {
        counts.invalidItems += 1;
        continue;
      }
      items.push({
        tier: TIER.user,
        id,
        bytes: jsonBytes(parsed.data) + 1,
        envelope: true,
        user: parsed.data,
      });
    }
    return items;
  }
}
