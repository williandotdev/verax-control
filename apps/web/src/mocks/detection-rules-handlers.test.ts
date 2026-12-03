import {
  detectionListEntriesAddResultSchema,
  detectionListEntriesSchema,
  detectionListListSchema,
  detectionListSchema,
  detectionRuleListSchema,
  detectionRuleSchema,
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
    // O administrador do cliente só lê.
    expect(await status(api.delete(`/v1/detection-rules/${DEMO_DETECTION_IDS.scannerRule}`))).toBe(403);
  });

  it('quem não administra não lê, e a Beta começa sem regra', async () => {
    server.use(...createHandlers({ me: demoMe('analista_cliente') }));
    expect(await status(api.get('/v1/detection-rules'))).toBe(403);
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
