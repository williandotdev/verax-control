import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { DetectionList, DetectionRule, SharedIntelStatus } from '@verax/shared';
import { http, HttpResponse, type RequestHandler } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseEntryLines, ruleState, ruleSummary } from '@/features/detection-rules/detection-rules-labels';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { demoMe } from '@/mocks/fixtures';
import { createHandlers } from '@/mocks/handlers';
import { routes } from '@/routes/router';

const FORM_TIMEOUT = 15_000;
const LIST: DetectionList = {
  id: '0193b7a4-6f1c-7a00-8000-0000000000e1',
  name: 'IOCs do incidente',
  kind: 'ip_cidr',
  purpose: 'ioc',
  description: null,
  entries: 2,
  createdAt: '2026-11-30T10:00:00.000Z',
  createdBy: 'demo-admin_verax',
  updatedAt: '2026-11-30T10:00:00.000Z',
  updatedBy: 'demo-admin_verax',
};
const RULE: DetectionRule = {
  id: '0193b7a4-6f1c-7a00-8000-0000000000e2',
  kind: 'route_rate',
  name: 'Consulta pública',
  spec: {
    specVersion: 1,
    sourceId: null,
    host: null,
    path: '/api/v2/lookup',
    methods: ['GET'],
    statusClasses: [],
    userAgents: ['script'],
    key: 'client',
    threshold: 300,
    windowMinutes: 1,
    allowListIds: [],
  },
  level: 10,
  mitre: 'T1499.002',
  mode: 'alert',
  observeUntil: null,
  observing: false,
  enabled: true,
  matchCount: 3,
  lastMatchAt: '2026-11-30T11:00:00.000Z',
  createdAt: '2026-11-30T10:00:00.000Z',
  createdBy: 'demo-admin_verax',
  updatedAt: '2026-11-30T10:00:00.000Z',
  updatedBy: 'demo-admin_verax',
};

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
});
afterAll(() => server.close());

function renderAs(
  role: 'admin_verax' | 'admin_cliente' | 'analista_cliente',
  posted: unknown[] = [],
  /** Respostas que valem antes das da demonstração (a primeira da lista ganha). */
  first: RequestHandler[] = [],
) {
  const me = demoMe(
    role,
    role === 'admin_verax' ? { scopeTenantId: '018f2c1e-0000-7000-8000-00000000a1fa' } : {},
  );
  server.use(
    ...first,
    http.get(`${API_URL}/v1/detection-rules`, () => HttpResponse.json({ items: [RULE], limit: 50 })),
    http.get(`${API_URL}/v1/detection-lists`, () => HttpResponse.json({ items: [LIST], limit: 20 })),
    http.post(`${API_URL}/v1/detection-rules`, async ({ request }) => {
      const body = (await request.json()) as Record<string, unknown>;
      posted.push(body);
      return HttpResponse.json(
        { ...RULE, id: '0193b7a4-6f1c-7a00-8000-0000000000e3', ...body },
        { status: 201 },
      );
    }),
    ...createHandlers({ me }),
  );
  const router = createMemoryRouter(routes, { initialEntries: ['/cadastros/regras'] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe('regras de detecção do cliente (painel)', () => {
  it('os textos: o resumo de cada tipo, o estado e os valores colados', () => {
    expect(ruleSummary(RULE)).toBe('/api/v2/lookup (GET · UA: script): 300 em 1 min por endereço');
    expect(
      ruleSummary(
        {
          ...RULE,
          kind: 'ioc_match',
          spec: { specVersion: 1, listIds: [LIST.id], albTraffic: true, findings: true },
        },
        [LIST],
      ),
    ).toBe('IOCs do incidente, no tráfego do balanceador e alertas das outras fontes');
    expect(ruleState(RULE)).toBe('Alertando');
    expect(ruleState({ ...RULE, enabled: false })).toBe('Desligada');
    expect(ruleState({ ...RULE, mode: 'observe', observing: true })).toBe('Observando (até mudar o modo)');
    expect(parseEntryLines(' 198.51.100.7 \n\n198.51.100.7\n203.0.113.0/24')).toEqual({
      values: ['198.51.100.7', '203.0.113.0/24'],
      overflow: false,
    });
    expect(parseEntryLines(Array.from({ length: 501 }, (_, i) => `v${i}`).join('\n')).overflow).toBe(true);
  });

  it('o administrador do cliente vê as regras e as listas, sem cadastrar', async () => {
    renderAs('admin_cliente');
    expect(await screen.findByRole('heading', { level: 1, name: 'Casos de uso' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Exclusivos deste cliente' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Regras de detecção do cliente' });
    expect(within(table).getByText('Consulta pública')).toBeInTheDocument();
    expect(within(table).getByText('10 (alta)')).toBeInTheDocument();
    expect(await screen.findByText('IOCs do incidente')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Nova regra' })).not.toBeInTheDocument();
  });

  it('o padrão da Verax: cada caso de uso com a situação neste cliente, e o detalhe diz o que fazer', async () => {
    const user = userEvent.setup();
    renderAs('admin_cliente');
    const table = await screen.findByRole('table', { name: 'Casos de uso do padrão Verax' });
    // A Alfa da demonstração coleta o GuardDuty e não tem o Inspector (o catálogo é o do repositório, todo em teste):
    // com a fonte coletando, o caso está ativo, e a homologação vai à parte.
    const guardduty = within(table).getByRole('row', { name: /Ameaças detectadas pelo GuardDuty/ });
    expect(within(guardduty).getByText('Ativo')).toBeInTheDocument();
    expect(within(guardduty).getByText('Em teste')).toBeInTheDocument();
    const inspector = within(table).getByRole('row', { name: /Vulnerabilidades apontadas pelo Inspector/ });
    expect(within(inspector).getByText('Precisa de fonte')).toBeInTheDocument();
    // O resumo do topo: os casos com fonte ligada contam como ativos, mesmo em teste.
    const summary = screen.getByLabelText('Resumo dos casos de uso');
    expect(Number(within(summary).getByText('Ativos').nextElementSibling?.textContent)).toBeGreaterThan(0);
    // O detector das regras do cliente vai com as regras exclusivas, não no padrão.
    expect(within(table).queryByText(/regra do cliente/)).not.toBeInTheDocument();
    await user.click(
      within(inspector).getByRole('button', { name: /Vulnerabilidades apontadas pelo Inspector/ }),
    );
    const sheet = await screen.findByRole('dialog', { name: /Vulnerabilidades apontadas pelo Inspector/ });
    expect(within(sheet).getByText('Inspector: Não ligada')).toBeInTheDocument();
    expect(within(sheet).getByText(/Ligue o Inspector na conta AWS/)).toBeInTheDocument();
  });

  it('as sugestões: o cliente pede à Verax, e o pedido aparece', async () => {
    const user = userEvent.setup();
    renderAs('admin_cliente');
    const section = await screen.findByRole('region', { name: 'Sugestões' });
    const item = (await within(section).findByText('Ligar Inspector')).closest('li');
    if (item === null) throw new Error('sugestão sem item');
    // O cliente não vê o trabalho de homologar (é da Verax).
    expect(within(section).queryByText(/Homologar/)).not.toBeInTheDocument();
    await user.click(within(item).getByRole('button', { name: 'Pedir à Verax' }));
    expect(await within(item).findByText(/Pedido à Verax/)).toBeInTheDocument();
    expect(within(item).getByRole('button', { name: 'Pedir de novo' })).toBeInTheDocument();
  });

  it(
    'a Verax cria a regra sugerida para a rota de login, já preenchida',
    async () => {
      const posted: unknown[] = [];
      const user = userEvent.setup();
      renderAs('admin_verax', posted);
      const section = await screen.findByRole('region', { name: 'Sugestões' });
      expect(await within(section).findByText(/Homologar \d+ casos de uso em teste/)).toBeInTheDocument();
      const item = (
        await within(section).findByText('Limite próprio na rota de login /minha-conta/entrar')
      ).closest('li');
      if (item === null) throw new Error('sugestão sem item');
      await user.click(within(item).getByRole('button', { name: 'Criar regra' }));
      const sheet = await screen.findByRole('dialog', { name: 'Nova regra' });
      expect(within(sheet).getByLabelText('Rota', { exact: false })).toHaveValue('/minha-conta/entrar');
      await user.click(within(sheet).getByRole('button', { name: 'Criar regra' }));
      await waitFor(() => expect(posted).toHaveLength(1));
      expect(posted[0]).toMatchObject({
        kind: 'route_rate',
        name: 'Limite no login /minha-conta/entrar',
        mitre: 'T1110',
        spec: { path: '/minha-conta/entrar', methods: ['POST'], statusClasses: ['4xx'] },
      });
    },
    FORM_TIMEOUT,
  );

  it('o nó numa versão sem os casos de uso (404): aviso no padrão, sem sugestões, e os exclusivos seguem', async () => {
    renderAs(
      'admin_cliente',
      [],
      [
        http.get(`${API_URL}/v1/detection-coverage`, () =>
          HttpResponse.json({ statusCode: 404, message: 'Não encontrado' }, { status: 404 }),
        ),
      ],
    );
    expect(await screen.findByText('Ainda não disponível neste ambiente')).toBeInTheDocument();
    expect(screen.queryByText('Não encontrado.')).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Sugestões' })).not.toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Regras de detecção do cliente' });
    expect(within(table).getByText('Consulta pública')).toBeInTheDocument();
  });

  it(
    'a rota vista pelo motor vem mascarada: a regra sugerida leva * no lugar do marcador',
    async () => {
      const user = userEvent.setup();
      renderAs('admin_verax');
      const section = await screen.findByRole('region', { name: 'Sugestões' });
      const item = (
        await within(section).findByText('Limite próprio na rota de login /api/v2/lojas/{num}/entrar')
      ).closest('li');
      if (item === null) throw new Error('sugestão sem item');
      await user.click(within(item).getByRole('button', { name: 'Criar regra' }));
      const sheet = await screen.findByRole('dialog', { name: 'Nova regra' });
      expect(within(sheet).getByLabelText('Rota', { exact: false })).toHaveValue('/api/v2/lojas/*/entrar');
    },
    FORM_TIMEOUT,
  );

  const sharedIntelAs = (status: SharedIntelStatus) => [
    http.get(`${API_URL}/v1/shared-intel`, () => HttpResponse.json(status)),
  ];

  it('a proteção compartilhada da Verax aparece só para ler, com quantos indicadores valem', async () => {
    renderAs(
      'admin_cliente',
      [],
      sharedIntelAs({
        state: 'on',
        indicators: 37,
        updatedAt: new Date(Date.now() - 40 * 60_000).toISOString(),
        contributing: true,
      }),
    );
    const card = await screen.findByRole('region', { name: 'Proteção compartilhada da Verax' });
    expect(within(card).getByText('Ligada')).toBeInTheDocument();
    expect(within(card).getByText('37 indicadores em vigor')).toBeInTheDocument();
    expect(within(card).getByText('Gerenciada pela Verax')).toBeInTheDocument();
    expect(within(card).queryByRole('button')).not.toBeInTheDocument();
  });

  it('desligada pela Verax (o padrão até a linha nova dos Termos), o quadro não aparece', async () => {
    renderAs(
      'admin_cliente',
      [],
      sharedIntelAs({ state: 'off', indicators: 0, updatedAt: null, contributing: false }),
    );
    expect(await screen.findByRole('table', { name: 'Regras de detecção do cliente' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Proteção compartilhada da Verax' })).not.toBeInTheDocument();
  });

  it('num servidor de antes (404), o quadro da proteção compartilhada não aparece', async () => {
    renderAs(
      'admin_cliente',
      [],
      [
        http.get(`${API_URL}/v1/shared-intel`, () =>
          HttpResponse.json({ message: 'Not Found' }, { status: 404 }),
        ),
      ],
    );
    expect(await screen.findByRole('table', { name: 'Regras de detecção do cliente' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Proteção compartilhada da Verax' })).not.toBeInTheDocument();
  });

  it('quem não administra não vê as regras', async () => {
    renderAs('analista_cliente');
    expect(await screen.findByText('Só para administradores')).toBeInTheDocument();
  });

  it(
    'a equipe da Verax cria um limite por rota: observa 24 h por padrão, e o corpo é o do contrato',
    async () => {
      const posted: unknown[] = [];
      const user = userEvent.setup();
      renderAs('admin_verax', posted);
      await user.click(await screen.findByRole('button', { name: 'Nova regra' }));
      await user.type(screen.getByLabelText('Nome'), 'Consulta pesada');
      await user.type(screen.getByLabelText('Rota', { exact: false }), '/api/v2/relatorio');
      await user.click(screen.getByRole('checkbox', { name: 'GET' }));
      const threshold = screen.getByLabelText('Limite (requisições)');
      await user.clear(threshold);
      await user.type(threshold, '120');
      await user.click(screen.getByRole('button', { name: 'Criar regra' }));
      await waitFor(() => expect(posted).toHaveLength(1));
      expect(posted[0]).toEqual({
        kind: 'route_rate',
        name: 'Consulta pesada',
        level: 10,
        mitre: null,
        observeHours: 24,
        spec: {
          specVersion: 1,
          sourceId: null,
          host: null,
          path: '/api/v2/relatorio',
          methods: ['GET'],
          statusClasses: [],
          userAgents: [],
          key: 'client',
          threshold: 120,
          windowMinutes: 1,
          allowListIds: [],
        },
      });
    },
    FORM_TIMEOUT,
  );
});
