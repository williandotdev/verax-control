import { AWS_READER_AUDIENCE } from '@verax/shared';
import { AwsAccessKeyCheck } from '../aws/aws-key-check.js';
import { CloudflareTokenCheck } from '../cloudflare/cloudflare-token-check.js';
import type { WorkerEnv } from '../common/config/env.schema.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { GcpServiceAccountKeyCheck } from '../gcp/gcp-key-check.js';
import type { TenantPlans } from '../plan/tenant-plan.js';
import type { ScheduledTask } from '../worker/scheduler.js';
import type { SyncLogger } from './apply-source.js';
import {
  CONTROL_PLANE_SYNC_BUDGET_MS,
  CONTROL_PLANE_SYNC_TASK,
  CONTROL_PLANE_SYNC_TICK_MS,
  ControlPlaneSync,
  type ControlPlaneSyncOptions,
} from './control-plane-sync.js';
import { panelCredentialChecks, type SourceCredentialChecks } from './credential-checks.js';

/** O que o worker passa além da configuração (os testes trocam a conferência e o token). */
export interface ControlPlaneSyncTaskDeps {
  prisma: PrismaService;
  plans: TenantPlans;
  logger: SyncLogger;
  checks?: SourceCredentialChecks;
  idToken?: ControlPlaneSyncOptions['idToken'];
  fetch?: typeof fetch;
}

type ControlPlaneSyncEnv = Pick<
  WorkerEnv,
  | 'controlPlaneSync'
  | 'NODE_PLATFORM'
  | 'PLAN'
  | 'SYNC_SOURCES'
  | 'credentialsKeyring'
  | 'NODE_EGRESS_IPS'
  | 'NODE_SA_UNIQUE_ID'
  | 'AWS_WEB_IDENTITY_AUDIENCE'
>;

/**
 * O nó anuncia a capacidade `cloudflare_oauth`? Só o nó dedicado gerenciado de cliente (a sincronização não existe na
 * célula), com as chaves do cofre e o coletor que vai ler as contas. Na VM própria, o Cloudflare é lido só por token
 * colado; o nó da própria Verax (`PLAN=interno`) também fica de fora.
 */
export function announcesCloudflareOauth(
  config: Pick<ControlPlaneSyncEnv, 'NODE_PLATFORM' | 'PLAN' | 'SYNC_SOURCES' | 'credentialsKeyring'>,
): boolean {
  return (
    config.NODE_PLATFORM === 'gcp' &&
    config.PLAN !== 'interno' &&
    config.credentialsKeyring !== null &&
    config.SYNC_SOURCES.includes('cloudflare')
  );
}

/**
 * O nó manda os indicadores dos incidentes confirmados à inteligência compartilhada? Só o nó dedicado gerenciado de
 * cliente (na GCP, com a identidade que o plano de controle confere). Fica de fora o nó na VM do cliente: o cliente tem a
 * chave do nó e o banco, e poderia mandar endereços à escolha dele, que virariam detecção nos outros clientes. E o nó da
 * própria Verax (`PLAN=interno`), onde a equipe simula ataques. Os dois recebem a lista do mesmo jeito.
 */
export function contributesSharedIntel(config: Pick<ControlPlaneSyncEnv, 'NODE_PLATFORM' | 'PLAN'>): boolean {
  return config.NODE_PLATFORM === 'gcp' && config.PLAN !== 'interno';
}

/**
 * A tarefa `control-plane-sync` do worker, ou null com a sincronização desligada (`CONTROL_PLANE_SYNC`, que a
 * configuração recusa na célula). No nó da GCP, o token do Google vem do metadata (`fetchNodeSyncToken`); no nó na AWS,
 * a assinatura do papel da instância é feita a cada chamada (`signNodeSyncAwsIdentity`); os dois módulos, com o SDK do
 * STS, só são carregados aqui. Na VM própria, a chave do nó já lida pela configuração. As credenciais do console são
 * conferidas na origem com as mesmas conferências do painel.
 */
export async function controlPlaneSyncTask(
  config: ControlPlaneSyncEnv,
  deps: ControlPlaneSyncTaskDeps,
): Promise<ScheduledTask | null> {
  const sync = config.controlPlaneSync;
  const platform = config.NODE_PLATFORM;
  if (sync === null) return null;
  let idToken = deps.idToken;
  if (idToken === undefined && sync.credential.kind === 'gcp_identity') {
    const { fetchNodeSyncToken } = await import('../aws/web-identity.js');
    idToken = (audience, signal) => fetchNodeSyncToken(audience, signal);
  }
  if (idToken === undefined && sync.credential.kind === 'aws_identity') {
    const { signNodeSyncAwsIdentity } = await import('../aws/node-sync-identity.js');
    idToken = (audience, signal) => signNodeSyncAwsIdentity(audience, signal);
  }
  const task = new ControlPlaneSync(deps.prisma, {
    config: sync,
    platform,
    keyring: config.credentialsKeyring,
    node: {
      egressIps: config.NODE_EGRESS_IPS ?? [],
      serviceAccountId: config.NODE_SA_UNIQUE_ID ?? null,
      audience: config.AWS_WEB_IDENTITY_AUDIENCE ?? AWS_READER_AUDIENCE,
    },
    plans: deps.plans,
    announceCloudflareOauth: announcesCloudflareOauth(config),
    // A inteligência compartilhada em todo nó que sincroniza (todos recebem a lista); os indicadores só saem do nó
    // gerenciado de cliente, e só quando o plano de controle pede.
    announceSharedIntel: true,
    contributeSharedIntel: contributesSharedIntel(config),
    // A conversa com a IA em todo nó que sincroniza: o plano de controle só manda o token ao cliente em que a Verax ligou.
    announceDetectionAi: true,
    checks:
      deps.checks ??
      panelCredentialChecks(
        new CloudflareTokenCheck(),
        new AwsAccessKeyCheck(),
        new GcpServiceAccountKeyCheck(),
      ),
    logger: deps.logger,
    ...(idToken !== undefined && { idToken }),
    ...(deps.fetch !== undefined && { fetch: deps.fetch }),
  });
  return {
    name: CONTROL_PLANE_SYNC_TASK,
    intervalMs: CONTROL_PLANE_SYNC_TICK_MS,
    budgetMs: CONTROL_PLANE_SYNC_BUDGET_MS,
    run: (signal) => task.runOnce(signal),
  };
}
