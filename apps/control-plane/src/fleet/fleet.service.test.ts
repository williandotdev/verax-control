import type { PinoLogger } from 'nestjs-pino';
import { describe, expect, it } from 'vitest';
import { demoTenant } from '../../test/support/tenant-store-contract.js';
import { FakeClock } from '../../test/support/fake-clock.js';
import { AuditService } from '../audit/audit.service.js';
import type { CellStore } from '../cells/cell-store.js';
import { MemoryDocumentStore } from '../firestore/memory-document-store.js';
import { TenantStore } from '../tenants/tenant-store.js';
import type { FleetCloud } from './fleet-cloud.js';
import type { FleetHosts, FleetPlan } from './fleet-plan.js';
import { FleetService } from './fleet.service.js';
import type { FleetStore } from './fleet-store.js';
import type { RolloutEngine } from './rollout-engine.js';

const START = new Date('2026-12-10T12:00:00.000Z');
const SETTINGS = { releaseBucket: '', apiDomainPrefix: 'api-', zoneName: 'veraxsistemas.com.br' };

/**
 * O plano da frota na AWS: os nós vêm da nuvem pela etiqueta (o slug), e o serviço leva à nuvem o endereço público de
 * cada cliente que tem um diferente do slug, lido do registro dos clientes.
 */
describe('frota: o plano descoberto pela nuvem', () => {
  it('leva o slug ao subdomínio público só dos clientes que têm um', async () => {
    const documents = new MemoryDocumentStore();
    const clock = new FakeClock(START);
    const tenants = new TenantStore(documents, clock, new AuditService(documents, clock));
    await tenants.create(
      { ...demoTenant('cliente-demo-a'), publicSubdomain: 'k3m9q2xa' },
      { reason: 'teste', audit: { actor: 'system' } },
    );
    await tenants.create(demoTenant('cliente-demo-b', '22333444000181'), {
      reason: 'teste',
      audit: { actor: 'system' },
    });
    const calls: { hosts: FleetHosts; labels: ReadonlyMap<string, string> | undefined }[] = [];
    const empty: FleetPlan = { nodes: [], excluded: [] };
    const cloud = {
      discoverPlan: (hosts: FleetHosts, labels?: ReadonlyMap<string, string>) => {
        calls.push({ hosts, labels });
        return Promise.resolve(empty);
      },
    } as unknown as FleetCloud;
    const service = new FleetService(
      {} as FleetStore,
      {} as RolloutEngine,
      tenants,
      {} as CellStore,
      clock,
      cloud,
      SETTINGS,
      {} as PinoLogger,
    );

    expect(await service.plan()).toBe(empty);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.hosts).toBe(SETTINGS);
    expect([...(calls[0]?.labels ?? [])]).toEqual([['cliente-demo-a', 'k3m9q2xa']]);
  });
});
