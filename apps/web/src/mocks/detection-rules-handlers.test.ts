import {
  DEFAULT_LOGIN_TUNING,
  detectionListEntriesAddResultSchema,
  detectionListEntriesSchema,
  detectionListListSchema,
  detectionListSchema,
  detectionRuleListSchema,
  detectionRuleSchema,
  detectionTuningListSchema,
  detectionTuningStoredSchema,
} from '@verax/shared';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { ApiRequestError } from '@/lib/api-client';
import { api } from '@/lib/api';
import { DEMO_DETECTION_IDS } from './detection-rules-handlers';
import { DEMO_TENANTS, demoMe } from './fixtures';
import { createHandlers } from './handlers';

/**
 * As regras de detecção por cliente na demonstração (`detection-rules-handlers.ts`), pelas rotas e com os schemas do
 * contrato: o cliente HTTP recusa a resposta que não bate.
 */

const ALFA = DEMO_TENANTS[0]?.id ?? '';
const BETA = DEMO_TENANTS[1]?.id ?? '';

const server = setupServer();
beforeAll(() => server.listen());
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
});
afterAll(() => server.close());

const verax = (tenantId = ALFA) =>
  server.use(...createHandlers({ me: demoMe('admin_verax', { scopeTenantId: tenantId }) }));
const status = (promise: Promise<unknown>) =>
  promise.then(
    () => 0,
    (error: ApiRequestError) => error.status,
  );
const entries = (listId: string) =>
  api.get(`/v1/detection-lists/${listId}/entries?page=1&pageSize=50`, detectionListEntriesSchema);

describe('regras de detecção na demonstração', () => {
  it('a Alfa tem as regras e as listas fictícias, só com endereços e domínios de documentação', async () => {
    server.use(...createHandlers({ me: demoMe('admin_cliente') }));
    const rules = await api.get('/v1/detection-rules', detectionRuleListSchema);
    expect(rules.items.map((rule) => rule.name)).toEqual([
      'Força bruta no login',
      'Checkout em excesso',
      'Ferramentas de varredura na API',
      'Endereços do incidente de novembro',
    ]);
    const lists = await api.get('/v1/detection-lists', detectionListListSchema);
    expect(lists.items.map((list) => [list.name, list.entries])).toEqual([
      ['IOCs do incidente de novembro', 5],
      ['Monitoramento e escritório', 2],
      ['Domínios de phishing da campanha', 3],
    ]);
    const values = await Promise.all(lists.items.map((list) => entries(list.id)));
    for (const { value } of values.flatMap((page) => page.items)) {
      expect(value).toMatch(/^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)|\.example$/);
    }
    expect(values[0]?.items.filter((entry) => !entry.active)).toHaveLength(1);
    // Desde 08/12/2026, o administrador do cliente também cadastra ("Implementar").
    expect(await status(api.delete(`/v1/detection-rules/${DEMO_DETECTION_IDS.scannerRule}`))).toBe(0);
  });

  it('quem não administra não lê nem grava, e a Beta começa sem regra', async () => {
    server.use(...createHandlers({ me: demoMe('analista_cliente') }));
    expect(await status(api.get('/v1/detection-rules'))).toBe(403);
    expect(await status(api.delete(`/v1/detection-rules/${DEMO_DETECTION_IDS.scannerRule}`))).toBe(403);
    server.resetHandlers();
    verax(BETA);
    expect((await api.get('/v1/detection-rules', detectionRuleListSchema)).items).toEqual([]);
  });

  it('a equipe da Verax cria, muda e apaga, como a API', async () => {
    verax();
    const list = await api.post(
      '/v1/detection-lists',
      { name: 'Isenção do parceiro', kind: 'ip_cidr', purpose: 'allow' },
      detectionListSchema,
    );
    const added = await api.post(
      `/v1/detection-lists/${list.id}/entries`,
      { entries: [{ value: '198.51.100.20' }, { value: '198.51.100.20/32' }, { value: '192.0.2.0/24' }] },
      detectionListEntriesAddResultSchema,
    );
    expect(added).toEqual({ added: 2, duplicates: 1 });
    expect((await entries(list.id)).items.map((entry) => entry.value).sort()).toEqual([
      '192.0.2.0/24',
      '198.51.100.20/32',
    ]);
    expect(
      await status(api.post(`/v1/detection-lists/${list.id}/entries`, { entries: [{ value: 'nada' }] })),
    ).toBe(400);

    const rule = await api.post(
      '/v1/detection-rules',
      {
        kind: 'route_rate',
        name: 'Busca pesada',
        level: 9,
        spec: {
          specVersion: 1,
          sourceId: null,
          host: null,
          path: '/api/busca',
          methods: ['GET'],
          statusClasses: [],
          userAgents: [],
          key: 'client',
          threshold: 120,
          windowMinutes: 1,
          allowListIds: [list.id],
        },
      },
      detectionRuleSchema,
    );
    expect(rule.observing).toBe(true);
    expect(await status(api.delete(`/v1/detection-lists/${list.id}`))).toBe(409);
    const now = await api.patch(
      `/v1/detection-rules/${rule.id}`,
      { mode: 'alert', observeHours: 0 },
      detectionRuleSchema,
    );
    expect(now).toMatchObject({ observing: false, observeUntil: null });
    await api.delete(`/v1/detection-rules/${rule.id}`);
    await api.delete(`/v1/detection-lists/${list.id}`);
    expect((await api.get('/v1/detection-lists', detectionListListSchema)).items).toHaveLength(3);
  });
});

describe('parâmetros dos casos de uso na demonstração', () => {
  const tunings = () => api.get('/v1/detection-tunings', detectionTuningListSchema);

  it('o administrador do cliente implementa, muda e desliga; o padrão volta a valer desligado', async () => {
    server.use(...createHandlers({ me: demoMe('admin_cliente') }));
    const before = await tunings();
    expect(before.canWrite).toBe(true);
    expect(before.items).toEqual([
      {
        scenarioId: 'SC-0002',
        effective: DEFAULT_LOGIN_TUNING,
        defaults: DEFAULT_LOGIN_TUNING,
        tuning: null,
        sourceOn: true,
      },
    ]);
    const values = {
      ...DEFAULT_LOGIN_TUNING,
      failuresThenSuccess: { failures: 5, windowMinutes: 30 },
    };
    const stored = await api.put(
      '/v1/detection-tunings/SC-0002',
      { values, enabled: true },
      detectionTuningStoredSchema,
    );
    expect(stored).toMatchObject({ values, enabled: true, createdBy: 'demo-admin_cliente' });
    expect((await tunings()).items[0]?.effective).toEqual(values);
    await api.put('/v1/detection-tunings/SC-0002', { values, enabled: false }, detectionTuningStoredSchema);
    const off = (await tunings()).items[0];
    expect(off?.effective).toEqual(DEFAULT_LOGIN_TUNING);
    expect(off?.tuning).toMatchObject({ values, enabled: false });
    // Fora dos limites ou de outro caso de uso, 400.
    const bad = { ...values, failuresThenSuccess: { failures: 2, windowMinutes: 30 } };
    expect(await status(api.put('/v1/detection-tunings/SC-0002', { values: bad, enabled: true }))).toBe(400);
    expect(await status(api.put('/v1/detection-tunings/SC-0001', { values, enabled: true }))).toBe(400);
  });

  it('a Beta, sem os logs do balanceador, vê a fonte desligada; quem não administra não lê nem grava', async () => {
    verax(BETA);
    expect((await tunings()).items[0]?.sourceOn).toBe(false);
    server.resetHandlers();
    server.use(...createHandlers({ me: demoMe('analista_cliente') }));
    expect(await status(tunings())).toBe(403);
    expect(
      await status(api.put('/v1/detection-tunings/SC-0002', { values: DEFAULT_LOGIN_TUNING, enabled: true })),
    ).toBe(403);
  });
});
