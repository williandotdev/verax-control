import type { Prisma } from '../../generated/prisma/client.js';

/**
 * Models com dado de cliente (coluna `tenantId`). Todo acesso a eles numa requisição de usuário passa pelo
 * escopo do cliente. O meta-teste lê o `schema.prisma` e falha se um model com `tenantId` ficar fora daqui.
 */
export const TENANT_SCOPED_MODELS = [
  'user',
  'auditLog',
  'cloudAccount',
  'protectedResource',
  'alertException',
  // Exceções amplas a partir de um caso (casos, PR-9).
  'scopedException',
  'finding',
  'findingComment',
  'incident',
  // O histórico do incidente (comentários e eventos): a pessoa grava pelo escopo da sessão; a triagem em massa, pelo do
  // cliente da operação.
  'incidentEvent',
  'postureScan',
  'postureFailure',
  'inventorySnapshot',
  'ingestUsage',
  // Volume por dia (CE-09). Só o sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'ingestUsageDay',
  'awsVolumeObject',
  'ingestHealth',
  'cloudCredential',
  'wazuhAgent',
  'notification',
  'notificationPreference',
  'notificationDigest',
  'escalationContactToken',
  // Célula (CE-01): o endereço do cliente. Só o sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'tenantHost',
  'tenantPlan',
  'tenantRetentionState',
  // Célula (CE-05): o estado gravado pelo canal do plano de controle e a identidade do cliente na nuvem. Só o sistema
  // grava (`SYSTEM_WRITTEN_MODELS`).
  'cellTenantState',
  'tenantCloudIdentity',
  'cellTenantBootstrap',
  // Nó dedicado: o resultado de cada item do console que a sincronização com o plano de controle trouxe. Só o worker
  // grava (`SYSTEM_WRITTEN_MODELS`).
  'controlPlaneSyncItem',
  // Onboarding self-service da AWS: as execuções da descoberta e as fontes de log de cada conta. O painel pede a
  // descoberta e autoriza as fontes (pelo escopo da sessão); o worker grava o que descobriu (pelo escopo do cliente da
  // conta).
  'awsDiscoveryRun',
  'awsSource',
  // As regiões fora da leitura de cada conta AWS: o painel tira e devolve (pelo escopo da sessão); o worker só lê.
  'awsRegionExclusion',
  // Conexão do Cloudflare por OAuth: as tentativas (o painel começa e conclui, pela sessão) e as concessões, com os tokens
  // cifrados (o worker grava; a API só solta e manda revogar). As zonas, só o sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'cloudflareConnectAttempt',
  'cloudflareGrant',
  'cloudflareZone',
  // Casos (agrupamento dos alertas), que só o sistema grava (`SYSTEM_WRITTEN_MODELS`), e a triagem em massa: a pessoa
  // pede pela API (pelo escopo da sessão) e o worker executa (pelo escopo do cliente da operação).
  'alertCase',
  'triageOperation',
  'triageOperationItem',
  // Ataques web pelos logs do ALB: a configuração do cliente (o painel grava, pelo escopo da sessão) e o que só o sistema
  // grava (`SYSTEM_WRITTEN_MODELS`): os objetos já lidos, a evidência do achado, o resumo do dia, o tráfego por país e as
  // origens suspeitas.
  'webSourceSettings',
  // O pedido é do painel; o resultado, do worker (como nas fontes).
  'webSourceEstimate',
  // O log de acesso do ALB ligado pelo painel: o pedido é do painel; o resultado, do worker (como na estimativa).
  'webAlbLogging',
  'webTrustedSource',
  'webRoute',
  'webLogObject',
  'findingEvidence',
  'webEngineState',
  'webTrafficSlot',
  'webTrafficHour',
  'webSuspectOrigin',
  'webAddressHour',
  // Regras de detecção por cliente e os parâmetros dos casos de uso: os administradores (do cliente e da Verax) cadastram
  // pelo escopo da sessão; o worker lê pelo escopo do cliente e só soma a contagem das detecções da regra.
  'detectionRule',
  'detectionList',
  'detectionListEntry',
  'detectionTuning',
  // Bloqueios do WAF (só leitura). Só o sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'wafRead',
  'wafList',
  'wafListEntry',
  // O bloqueio com aprovação: o interruptor e as entradas a API grava (a pedido); a pilha lida, só o sistema.
  'wafBlockSettings',
  'wafBlocker',
  'wafBlock',
  // O histórico do cliente (a linha de base): só o sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'tenantBaselineTrack',
  'tenantBaseline',
  // Plano de correções e aceite de risco: a Verax cria e planeja as ações, o cliente define o responsável, atualiza o
  // status e aceita riscos, tudo pelo escopo da sessão.
  'remediationAction',
  'remediationEvent',
  'riskAcceptance',
  // O log do WAF lido de passagem: o volume varrido por dia e as requisições barradas dos IPs das listas de bloqueio. Só o
  // sistema grava (`SYSTEM_WRITTEN_MODELS`).
  'analyzedUsageDay',
  'wafBlockedCount',
  // A 990406 à espera do log do WAF (o achado pronto até a conferência, e depois só a decisão, por 24 h). Só o sistema
  // grava (`SYSTEM_WRITTEN_MODELS`, `weblogs/collect/login-checks.ts`).
  'webLoginCheck',
  // Revisão trimestral dos acessos privilegiados: o administrador do cliente inicia, decide e conclui (pelo escopo da
  // sessão).
  'accessReview',
  'accessReviewItem',
  // Mapa de riscos e diagnóstico de maturidade (vCISO): a equipe da Verax grava pelo escopo da sessão, com o cliente
  // escolhido; o cliente lê e comenta pelo dele.
  'risk',
  'riskComment',
  'riskReview',
  'maturityAssessment',
] as const;
export type TenantScopedModel = (typeof TENANT_SCOPED_MODELS)[number];

const SCOPED = new Set<string>(TENANT_SCOPED_MODELS);

/**
 * Models de cliente que só o sistema grava: o endereço do cliente na célula (CE-01, `tenants/tenant-host.ts`: uma escrita
 * pelo escopo poderia levar o endereço de um cliente para outro lugar), o plano do cliente (CE-02, `TenantPlan`, do
 * `node.conf` ou do plano de controle), o estado do expurgo dele e, na célula (CE-05), o que o canal do plano de controle
 * gravou e a conta de serviço do cliente (`TenantCloudIdentity`, de onde sai o token que lê a AWS dele). O volume por dia
 * (CE-09) também: é a base da cobrança da franquia, e só os coletores e a tarefa `aws-volume` o gravam
 * (`usage/usage-meter.ts`, `usage/aws-volume.ts`). E, no nó dedicado, o resultado de cada item da sincronização com o
 * plano de controle (`ControlPlaneSyncItem`, a tarefa `control-plane-sync` e a exclusão da conta do console pelo
 * cliente, `control-plane-sync/deleted-in-panel.ts`). Os casos (`AlertCase`) também: quem abre e sela um caso é o
 * sistema (a pessoa só divide um, por `cases/case-split-store.ts`), e as contagens são dos gatilhos da tabela de alertas; a
 * pessoa trata os alertas. Nos ataques web pelos logs do ALB, o que sai da leitura: os objetos já tratados, o tráfego por
 * país e as origens suspeitas (`weblogs/store/`), a evidência do achado (`alerts/finding-evidence.ts`) e o resumo do dia.
 * E as zonas do
 * Cloudflare (`CloudflareZone`, o que o worker leu de cada uma). E o histórico do cliente (`baseline/`), que sai dos alertas
 * gravados. E a 990406 à espera do log do WAF (`WebLoginCheck`, `weblogs/collect/login-checks.ts`). E as requisições
 * barradas que a tarefa do log do WAF conta (`WafBlockedCount`, `waf-insights/blocked-counts.ts`). No escopo do cliente, só
 * a leitura passa; a gravação é recusada mesmo que um service a tente, e quem grava usa o cliente base, fora do escopo
 * (`tenants/tenant-host.ts`, `plan/tenant-plan.ts`, `retention/`, `cell/`, `usage/`, `control-plane-sync/`, `cases/`,
 * `weblogs/store/`, `alerts/finding-evidence.ts`, `cloudflare/`, `baseline/`).
 */
export const SYSTEM_WRITTEN_MODELS = [
  'tenantHost',
  'tenantPlan',
  'tenantRetentionState',
  'cellTenantState',
  'tenantCloudIdentity',
  'cellTenantBootstrap',
  'ingestUsageDay',
  'awsVolumeObject',
  'controlPlaneSyncItem',
  'cloudflareZone',
  'alertCase',
  'webLogObject',
  'findingEvidence',
  'webEngineState',
  'webTrafficSlot',
  'webTrafficHour',
  'webSuspectOrigin',
  'webAddressHour',
  'wafRead',
  'wafList',
  'wafListEntry',
  'wafBlocker',
  'tenantBaselineTrack',
  'tenantBaseline',
  'analyzedUsageDay',
  'wafBlockedCount',
  'webLoginCheck',
] as const;
const SYSTEM_WRITTEN = new Set<string>(SYSTEM_WRITTEN_MODELS);
const READ_OPERATIONS = new Set([
  'findUnique',
  'findUniqueOrThrow',
  'findFirst',
  'findFirstOrThrow',
  'findMany',
  'count',
  'aggregate',
  'groupBy',
]);

/** Campos do cadastro do cliente que o escopo não grava: o estado é do cadastro da Verax e do ciclo de vida. */
const TENANT_ROOT_SYSTEM_FIELDS = ['id', 'status'] as const;

/** O próprio cliente: no escopo, o model `tenant` só alcança a linha do cliente da sessão, sem criar. */
const TENANT_ROOT_MODEL = 'tenant';

/** Operações que filtram por `where`. */
const WHERE_OPERATIONS = new Set([
  'findUnique',
  'findUniqueOrThrow',
  'findFirst',
  'findFirstOrThrow',
  'findMany',
  'count',
  'aggregate',
  'groupBy',
  'update',
  'updateMany',
  'updateManyAndReturn',
  'delete',
  'deleteMany',
]);
const CREATE_OPERATIONS = new Set(['create', 'createMany', 'createManyAndReturn']);
const KNOWN_OPERATIONS = new Set([...WHERE_OPERATIONS, ...CREATE_OPERATIONS, 'upsert']);

export class TenantScopeViolation extends Error {}

type Args = Record<string, unknown>;

function assertTenantNotChanged(data: unknown, tenantId: string): void {
  if (typeof data !== 'object' || data === null) return;
  const record = data as Record<string, unknown>;
  if ('tenant' in record) throw new TenantScopeViolation('relação com cliente não pode vir na escrita');
  if ('tenantId' in record && record['tenantId'] !== tenantId) {
    throw new TenantScopeViolation('tentativa de gravar dado em outro cliente');
  }
}

function withTenant(data: unknown, tenantId: string): Record<string, unknown> {
  assertTenantNotChanged(data, tenantId);
  return { ...(data as Record<string, unknown>), tenantId };
}

/** Acrescenta o filtro do cliente a cada operação. O `tenantId` vindo da chamada é sempre sobrescrito. */
export function scopeArgs(operation: string, args: Args | undefined, tenantId: string): Args {
  if (!KNOWN_OPERATIONS.has(operation)) {
    throw new TenantScopeViolation(`operação ${operation} não suportada no escopo do cliente`);
  }
  const scoped: Args = { ...(args ?? {}) };

  if (WHERE_OPERATIONS.has(operation) || operation === 'upsert') {
    scoped['where'] = { ...(scoped['where'] ?? {}), tenantId };
  }
  if (operation.startsWith('update') || operation === 'upsert') {
    const update = operation === 'upsert' ? scoped['update'] : scoped['data'];
    // Alterar dado de um cliente nunca pode mover o registro para outro.
    assertTenantNotChanged(update, tenantId);
  }
  if (operation === 'create') scoped['data'] = withTenant(scoped['data'], tenantId);
  if (operation === 'createMany' || operation === 'createManyAndReturn') {
    const rows = Array.isArray(scoped['data']) ? scoped['data'] : [scoped['data']];
    scoped['data'] = rows.map((row) => withTenant(row, tenantId));
  }
  if (operation === 'upsert') scoped['create'] = withTenant(scoped['create'], tenantId);
  return scoped;
}

/**
 * Restringe o model `tenant` ao cliente da sessão. O filtro entra num `AND`, sem trocar o `id` pedido: pedir
 * outro cliente dá "não encontrado", nunca o próprio no lugar dele.
 */
export function scopeTenantRootArgs(operation: string, args: Args | undefined, tenantId: string): Args {
  if (!WHERE_OPERATIONS.has(operation)) {
    throw new TenantScopeViolation(`operação ${operation} não permitida no cadastro do cliente`);
  }
  const scoped: Args = { ...(args ?? {}) };
  const where = (scoped['where'] ?? {}) as Args;
  const and = where['AND'] === undefined ? [] : Array.isArray(where['AND']) ? where['AND'] : [where['AND']];
  scoped['where'] = { ...where, AND: [...(and as unknown[]), { id: tenantId }] };
  const data = scoped['data'];
  if (typeof data === 'object' && data !== null) {
    for (const field of TENANT_ROOT_SYSTEM_FIELDS) {
      if (field in data)
        throw new TenantScopeViolation(`o ${field} do cliente não muda pelo escopo do cliente`);
    }
  }
  return scoped;
}

type Scoper = (operation: string, args: Args | undefined) => Args;

function scopeDelegate(delegate: object, scope: Scoper): object {
  return new Proxy(delegate, {
    get(target, property, receiver) {
      const value: unknown = Reflect.get(target, property, receiver);
      if (typeof value !== 'function' || typeof property !== 'string') return value;
      return (args?: Args) => (value as (args: Args) => unknown).call(target, scope(property, args));
    },
  });
}

/**
 * Cliente do banco restrito a um cliente da Verax (T2.5, regra 4). Funciona sobre o cliente base ou sobre a
 * transação da requisição. Só existem nele:
 * - os models de `TENANT_SCOPED_MODELS`, filtrados por `tenantId` (os de `SYSTEM_WRITTEN_MODELS`, só para leitura);
 * - o model `tenant`, restrito à linha do próprio cliente.
 *
 * Os demais models (sessões, contas, tokens) e os métodos `$` (SQL cru, transações, extensões) escapariam do
 * filtro: no escopo do cliente, acessá-los lança `TenantScopeViolation`. Quem precisa deles usa `db()`.
 */
export function scopeToTenant(db: Prisma.TransactionClient, tenantId: string): Prisma.TransactionClient {
  if (!tenantId) throw new TenantScopeViolation('escopo sem cliente');
  return new Proxy(db, {
    get(target, property, receiver) {
      if (typeof property !== 'string') return Reflect.get(target, property, receiver) as unknown;
      if (property.startsWith('$')) {
        throw new TenantScopeViolation(`${property} não é permitido no escopo do cliente`);
      }
      const value: unknown = Reflect.get(target, property, receiver);
      if (typeof value !== 'object' || value === null) return value;
      if (SYSTEM_WRITTEN.has(property)) {
        return scopeDelegate(value, (operation, args) => {
          if (!READ_OPERATIONS.has(operation)) {
            throw new TenantScopeViolation(
              `${property} é gravado só pelo sistema, fora do escopo do cliente`,
            );
          }
          return scopeArgs(operation, args, tenantId);
        });
      }
      if (SCOPED.has(property)) {
        return scopeDelegate(value, (operation, args) => scopeArgs(operation, args, tenantId));
      }
      if (property === TENANT_ROOT_MODEL) {
        return scopeDelegate(value, (operation, args) => scopeTenantRootArgs(operation, args, tenantId));
      }
      throw new TenantScopeViolation(`${property} não existe no escopo do cliente`);
    },
  });
}
