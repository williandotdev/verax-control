import { describe, expect, it } from 'vitest';
import { ControlPlaneNodeKey } from '../common/config/control-plane-sync.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import type { VaultKeyring } from '../credentials/credential-keys.js';
import { fixedTenantPlans } from '../plan/tenant-plan.js';
import { SOURCE_RETRY_MAX_MS, sourceRetryDelayMs } from './apply-source.js';
import {
  CONTROL_PLANE_SYNC_BUDGET_MS,
  CONTROL_PLANE_SYNC_TASK,
  CONTROL_PLANE_SYNC_TICK_MS,
  FAILURE_RETRY_MAX_MS,
  failureRetryDelayMs,
  vaultKeyOf,
} from './control-plane-sync.js';
import {
  announcesCloudflareOauth,
  contributesSharedIntel,
  controlPlaneSyncTask,
} from './control-plane-sync-task.js';

const silent = { info: () => undefined, warn: () => undefined, error: () => undefined };
const deps = { prisma: {} as PrismaService, plans: fixedTenantPlans(null), logger: silent };
const base = {
  NODE_PLATFORM: 'gcp' as const,
  PLAN: 'essencial' as const,
  SYNC_SOURCES: ['gcp' as const, 'wazuh' as const, 'cloudflare' as const],
  credentialsKeyring: null,
  NODE_EGRESS_IPS: undefined,
  NODE_SA_UNIQUE_ID: '123456789012345678901',
  AWS_WEB_IDENTITY_AUDIENCE: undefined,
};
const sync = {
  origin: 'https://conta.exemplo.com.br',
  url: 'https://conta.exemplo.com.br/v1/node-sync',
  commit: 'c'.repeat(40),
  users: true,
};

describe('tarefa control-plane-sync no agendador do worker', () => {
  it('desligada (sem CONTROL_PLANE_SYNC), não entra no agendador', async () => {
    expect(await controlPlaneSyncTask({ ...base, controlPlaneSync: null }, deps)).toBeNull();
  });

  it('ligada: o nome, o tique de 15 s e o orçamento de 60 s, nas três plataformas', async () => {
    for (const config of [
      { ...base, controlPlaneSync: { ...sync, credential: { kind: 'gcp_identity' as const } } },
      {
        ...base,
        NODE_PLATFORM: 'aws' as const,
        NODE_SA_UNIQUE_ID: undefined,
        controlPlaneSync: { ...sync, credential: { kind: 'aws_identity' as const } },
      },
      {
        ...base,
        NODE_PLATFORM: 'vm' as const,
        NODE_SA_UNIQUE_ID: undefined,
        controlPlaneSync: {
          ...sync,
          credential: { kind: 'node_key' as const, key: new ControlPlaneNodeKey('k'.repeat(43)) },
        },
      },
    ]) {
      const task = await controlPlaneSyncTask(config, { ...deps, idToken: () => Promise.resolve('x.y.z') });
      expect(task).toMatchObject({
        name: CONTROL_PLANE_SYNC_TASK,
        intervalMs: CONTROL_PLANE_SYNC_TICK_MS,
        budgetMs: CONTROL_PLANE_SYNC_BUDGET_MS,
      });
      expect(CONTROL_PLANE_SYNC_TICK_MS).toBeLessThan(CONTROL_PLANE_SYNC_BUDGET_MS);
    }
  });

  it('anuncia o OAuth do Cloudflare só no nó gerenciado de cliente, com o cofre e o coletor', () => {
    const keyring = {} as VaultKeyring;
    const managed = { ...base, credentialsKeyring: keyring };
    expect(announcesCloudflareOauth(managed)).toBe(true);
    expect(announcesCloudflareOauth(base)).toBe(false);
    expect(announcesCloudflareOauth({ ...managed, NODE_PLATFORM: 'vm' })).toBe(false);
    expect(announcesCloudflareOauth({ ...managed, PLAN: 'interno' })).toBe(false);
    expect(announcesCloudflareOauth({ ...managed, SYNC_SOURCES: ['gcp', 'wazuh'] })).toBe(false);
  });

  it('manda os indicadores da inteligência compartilhada só do nó gerenciado de cliente', () => {
    expect(contributesSharedIntel(base)).toBe(true);
    // A VM do cliente (ele controla a chave e o banco) e o nó da própria Verax só recebem a lista.
    expect(contributesSharedIntel({ ...base, NODE_PLATFORM: 'vm' })).toBe(false);
    expect(contributesSharedIntel({ ...base, PLAN: 'interno' })).toBe(false);
  });

  it('no nó na AWS, a credencial de cada chamada é a assinatura do papel da instância', async () => {
    const task = await controlPlaneSyncTask(
      {
        ...base,
        NODE_PLATFORM: 'aws',
        NODE_SA_UNIQUE_ID: undefined,
        controlPlaneSync: { ...sync, credential: { kind: 'aws_identity' } },
      },
      deps,
    );
    // Sem a dependência do teste, a tarefa carrega o módulo da assinatura (o SDK do STS) e entra no agendador.
    expect(task?.name).toBe(CONTROL_PLANE_SYNC_TASK);
  });

  it('esperas: 1, 2, 4... minutos, até 30', () => {
    expect([1, 2, 3, 4, 5, 6, 7, 20].map(failureRetryDelayMs)).toEqual([
      60_000,
      120_000,
      240_000,
      480_000,
      960_000,
      1_800_000,
      1_800_000,
      FAILURE_RETRY_MAX_MS,
    ]);
    expect([1, 2, 3, 10].map(sourceRetryDelayMs)).toEqual([60_000, 120_000, 240_000, SOURCE_RETRY_MAX_MS]);
  });

  it('sem o cofre, o nó informa vaultKey null', () => {
    expect(vaultKeyOf(null)).toBeNull();
  });
});
