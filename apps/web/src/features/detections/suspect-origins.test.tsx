import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { WebSuspectFocus, WebSuspectOrigin, WebSuspectOrigins } from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryRouter } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { ME_QUERY_KEY } from '@/features/session/session';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { demoMe } from '@/mocks/fixtures';
import { SuspectOrigins } from './suspect-origins';
import { wafText } from './suspect-origins-text';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const SCOPE = '018f2c1e-0000-7000-8000-00000000a1fa';
const ALERT = '018f2c1e-0000-7000-8000-000000001001';

const origin = (over: Partial<WebSuspectOrigin> = {}): WebSuspectOrigin => ({
  origin: '203.0.113.12',
  kind: 'ipv4',
  members: 1,
  requests: 800,
  attacks: 800,
  probes: 420,
  tools: 380,
  loginFailures: 0,
  blocked: 800,
  ambiguous: 0,
  firstSeenAt: '2026-11-24T10:02:00.000Z',
  lastSeenAt: '2026-11-24T13:40:00.000Z',
  routes: [
    { path: '/.env', count: 160 },
    { path: '/admin/{num}', count: 52 },
  ],
  toolNames: ['nuclei'],
  alerts: 2,
  latestAlertId: ALERT,
  expected: false,
  ...over,
});

const list = (origins: WebSuspectOrigin[], over: Partial<WebSuspectOrigins> = {}): WebSuspectOrigins => ({
  window: '24h',
  windowHours: 24,
  country: 'BR',
  focus: 'all',
  group: 'address',
  generatedAt: '2026-11-24T14:00:00.000Z',
  origins,
  total: origins.length,
  limit: 50,
  perHour: 20,
  ...over,
});

/** O bloqueio com aprovação ligado ou não no servidor (`nodeEnabled`): as dicas do "Bloquear IP" dependem dele. */
function blocking(nodeEnabled: boolean) {
  server.use(
    http.get(`${API_URL}/v1/waf-blocks/settings`, () =>
      HttpResponse.json({
        nodeEnabled,
        tenantEnabled: false,
        canChange: false,
        maxEntries: 500,
        accounts: [],
      }),
    ),
  );
}

/** As respostas da API, e os pedidos que chegaram. O bloqueio nasce desligado no servidor. */
function answer(reply: (params: URLSearchParams) => Response | WebSuspectOrigins) {
  const asked: string[] = [];
  blocking(false);
  server.use(
    http.get(`${API_URL}/v1/web-logs/traffic/origins`, ({ request }) => {
      const params = new URL(request.url).searchParams;
      asked.push(params.toString());
      const body = reply(params);
      return body instanceof Response ? body : HttpResponse.json(body);
    }),
  );
  return asked;
}

function renderList(
  role: 'admin_cliente' | 'leitura' = 'admin_cliente',
  onClose = () => undefined,
  initialFocus?: WebSuspectFocus,
) {
  const client = createQueryClient();
  client.setQueryData(ME_QUERY_KEY, demoMe(role));
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <SuspectOrigins
          scope={SCOPE}
          window="24h"
          country="BR"
          initialFocus={initialFocus}
          onClose={onClose}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const section = () => screen.getByRole('region', { name: 'Quem mandou as suspeitas: Brasil' });

describe('quem mandou as suspeitas de um país', () => {
  it('cada origem com o motivo, o que o WAF barrou e, aberta, as rotas, as datas e as ações', async () => {
    answer(() =>
      list([
        origin(),
        origin({
          origin: '192.0.2.200',
          requests: 268,
          attacks: 0,
          probes: 0,
          tools: 0,
          toolNames: [],
          loginFailures: 268,
          blocked: 0,
          routes: [{ path: '/api/login', count: 268 }],
          alerts: 0,
          latestAlertId: null,
          expected: true,
        }),
      ]),
    );
    blocking(true);
    renderList();
    expect(await screen.findByText('203.0.113.12')).toBeVisible();
    expect(screen.getByRole('heading', { name: 'Quem mandou as suspeitas: Brasil' })).toHaveFocus();
    expect(section()).toBeVisible();
    const first = within(screen.getByText('203.0.113.12').closest('[data-origin-row]') as HTMLElement);
    expect(first.getByText('Sondagem 420')).toBeVisible();
    expect(first.getByText('Ferramenta 380 (nuclei)')).toBeVisible();
    expect(first.getByText('800 registros, todas barradas pelo WAF')).toBeVisible();
    const second = within(screen.getByText('192.0.2.200').closest('[data-origin-row]') as HTMLElement);
    expect(second.getByText('Falha de login 268')).toBeVisible();
    expect(second.getByText('esperado')).toBeVisible();
    expect(second.getByText('268 registros, nenhuma barrada pelo WAF')).toBeVisible();

    server.use(
      http.get(`${API_URL}/v1/findings/:id/waf-block`, () => HttpResponse.json({}, { status: 404 })),
    );
    await userEvent.click(first.getByRole('button', { name: 'Detalhes e ações de 203.0.113.12' }));
    expect(first.getByText('/.env')).toBeVisible();
    expect(first.getByText('/admin/{num}')).toBeVisible();
    expect(first.getByRole('link', { name: 'Ver 2 alertas deste endereço' })).toHaveAttribute(
      'href',
      '/?visao=alertas&busca=203.0.113.12',
    );
    expect(first.getByRole('button', { name: 'Marcar como esperado' })).toBeVisible();

    await userEvent.click(second.getByRole('button', { name: 'Detalhes e ações de 192.0.2.200' }));
    expect(await second.findByText(/Nenhum alerta deste endereço no período/)).toBeVisible();
    expect(second.getByText(/Já é uma fonte confiável em vigor/)).toBeVisible();
    expect(second.queryByRole('button', { name: 'Marcar como esperado' })).toBeNull();
  });

  it('o motivo e o agrupamento vão para a API; a rede /24 não bloqueia, e quem só lê não marca', async () => {
    const asked = answer((params) =>
      params.get('group') === 'network'
        ? list(
            [
              origin({
                origin: '203.0.113.0/24',
                kind: 'ipv4_24',
                members: 3,
                alerts: 0,
                latestAlertId: null,
              }),
            ],
            {
              group: 'network',
            },
          )
        : list([origin()]),
    );
    blocking(true);
    renderList('leitura');
    await screen.findByText('203.0.113.12');
    await userEvent.click(screen.getByRole('button', { name: 'Ataque' }));
    await userEvent.click(screen.getByRole('button', { name: 'Por rede (/24)' }));
    const row = within(
      (await screen.findByText('203.0.113.0/24')).closest('[data-origin-row]') as HTMLElement,
    );
    expect(row.getByText(/rede \/24, 3 endereços/)).toBeVisible();
    await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
    expect(await row.findByText(/O bloqueio no WAF é por endereço/)).toBeVisible();
    expect(row.getByRole('link', { name: 'Procurar alertas desta rede' })).toHaveAttribute(
      'href',
      '/?visao=alertas&busca=203.0.113.',
    );
    expect(row.queryByRole('button', { name: 'Marcar como esperado' })).toBeNull();
    expect(asked).toEqual([
      'window=24h&country=BR&focus=all&group=address',
      'window=24h&country=BR&focus=attack&group=address',
      'window=24h&country=BR&focus=attack&group=network',
    ]);
  });

  it('marcar como esperado cria a fonte confiável com a faixa do endereço, o motivo e a validade', async () => {
    answer(() => list([origin({ latestAlertId: null, alerts: 0 })]));
    const created: unknown[] = [];
    server.use(
      http.get(`${API_URL}/v1/csrf-token`, () => HttpResponse.json({ token: 't' })),
      http.post(`${API_URL}/v1/web-logs/trusted-sources`, async ({ request }) => {
        const body = (await request.json()) as Record<string, unknown>;
        created.push(body);
        return HttpResponse.json(
          {
            id: '018f2c1e-0000-7000-8000-00000000f001',
            sourceId: null,
            cidr: body['cidr'],
            kind: body['kind'],
            reason: body['reason'],
            expiresAt: body['expiresAt'],
            active: true,
            createdAt: '2026-11-24T14:00:00.000Z',
            createdBy: 'demo-admin_cliente',
            updatedAt: '2026-11-24T14:00:00.000Z',
            updatedBy: 'demo-admin_cliente',
          },
          { status: 201 },
        );
      }),
    );
    renderList();
    const row = within((await screen.findByText('203.0.113.12')).closest('[data-origin-row]') as HTMLElement);
    await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
    await userEvent.click(row.getByRole('button', { name: 'Marcar como esperado' }));
    // Sem motivo, não envia.
    await userEvent.click(row.getByRole('button', { name: 'Marcar como esperado' }));
    expect(row.getByText('Diga por que esta origem é esperada.')).toBeVisible();
    await userEvent.type(row.getByLabelText(/^Motivo/), 'Teste de invasão contratado');
    await userEvent.selectOptions(row.getByLabelText('Por quanto tempo'), '7');
    await userEvent.click(row.getByRole('button', { name: 'Marcar como esperado' }));
    expect(await row.findByText(/^Marcado como esperado até/)).toBeVisible();
    expect(created).toEqual([
      expect.objectContaining({
        sourceId: null,
        cidr: '203.0.113.12/32',
        kind: 'pentest',
        reason: 'Teste de invasão contratado',
      }),
    ]);
    const expiresAt = Date.parse(String((created[0] as Record<string, unknown>)['expiresAt']));
    expect(expiresAt - Date.now()).toBeGreaterThan(6.9 * 24 * 60 * 60_000);
    expect(expiresAt - Date.now()).toBeLessThanOrEqual(7 * 24 * 60 * 60_000);
  });

  it('o servidor de antes (404) diz que a lista ainda não existe; a lista vazia diz por quê; Fechar avisa', async () => {
    answer(() => HttpResponse.json({ statusCode: 404, message: 'x' }, { status: 404 }));
    let closed = 0;
    renderList('admin_cliente', () => {
      closed += 1;
    });
    expect(await screen.findByText('A lista por origem ainda não existe neste servidor')).toBeVisible();
    await userEvent.click(screen.getByRole('button', { name: 'Fechar a lista de Brasil' }));
    expect(closed).toBe(1);
  });

  it('o que o WAF fez, sem afirmar o que não se sabe (o registro ambíguo)', async () => {
    expect(wafText({ requests: 10, blocked: 0, ambiguous: 0 })).toBe('nenhuma barrada pelo WAF');
    expect(wafText({ requests: 10, blocked: 10, ambiguous: 0 })).toBe('todas barradas pelo WAF');
    expect(wafText({ requests: 10, blocked: 3, ambiguous: 5 })).toBe(
      '3 barradas pelo WAF (30%), 5 sem como saber',
    );
    expect(wafText({ requests: 10, blocked: 0, ambiguous: 4 })).toBe(
      'nenhuma barrada pelo WAF, 4 sem como saber',
    );
    expect(wafText({ requests: 4, blocked: 0, ambiguous: 4 })).toBe('sem como saber se o WAF barrou');

    answer(() => list([origin({ requests: 10, attacks: 10, blocked: 3, ambiguous: 5 })]));
    renderList();
    const row = within((await screen.findByText('203.0.113.12')).closest('[data-origin-row]') as HTMLElement);
    expect(row.getByText('10 registros, 3 barradas pelo WAF (30%), 5 sem como saber')).toBeVisible();
    await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
    expect(row.getByText(/^Em 5 registros não dá para saber se o WAF barrou/)).toBeVisible();
  });

  it('aberta pelo número de suspeitas, começa no ataque; marcar a rede diz que vale para ela inteira e o que cala', async () => {
    const asked = answer((params) =>
      list(
        [
          origin({
            origin: '203.0.113.0/24',
            kind: 'ipv4_24',
            members: 3,
            alerts: 0,
            latestAlertId: null,
          }),
        ],
        { focus: params.get('focus') as WebSuspectFocus },
      ),
    );
    renderList('admin_cliente', () => undefined, 'attack');
    const row = within(
      (await screen.findByText('203.0.113.0/24')).closest('[data-origin-row]') as HTMLElement,
    );
    expect(screen.getByRole('button', { name: 'Ataque' })).toHaveAttribute('aria-pressed', 'true');
    expect(asked).toEqual(['window=24h&country=BR&focus=attack&group=address']);
    await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
    await userEvent.click(row.getByRole('button', { name: 'Marcar como esperado' }));
    expect(row.getByText(/para a rede \/24 inteira \(256 endereços/)).toBeVisible();
    expect(
      row.getByText(/ferramenta de ataque, sondagem de caminhos, enumeração de rotas e força bruta/),
    ).toBeVisible();
    expect(row.getByText(/Continuam aparecendo o caminho sensível respondido com conteúdo/)).toBeVisible();
  });

  it('o alerta só de outra fonte (CloudTrail) conta, mas não dá o Bloquear IP', async () => {
    answer(() => list([origin({ alerts: 1, latestAlertId: null })]));
    blocking(true);
    renderList();
    const row = within((await screen.findByText('203.0.113.12')).closest('[data-origin-row]') as HTMLElement);
    await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
    expect(row.getByRole('link', { name: 'Ver 1 alerta deste endereço' })).toBeVisible();
    expect(
      await row.findByText(/Nenhum dos alertas deste endereço no período é dos logs do balanceador/),
    ).toBeVisible();
  });

  it('com o bloqueio desligado no servidor (o padrão), nenhuma dica do Bloquear IP', async () => {
    answer(() =>
      list([
        origin({ alerts: 0, latestAlertId: null }),
        origin({ origin: '198.51.100.0/24', kind: 'ipv4_24', members: 2, alerts: 0, latestAlertId: null }),
      ]),
    );
    renderList();
    for (const address of ['203.0.113.12', '198.51.100.0/24']) {
      const row = within((await screen.findByText(address)).closest('[data-origin-row]') as HTMLElement);
      await userEvent.click(row.getByRole('button', { name: /^Detalhes e ações/ }));
      expect(row.getByRole('link', { name: /^Procurar alertas/ })).toBeVisible();
      expect(row.queryByText(/O bloqueio no WAF/)).toBeNull();
      expect(row.queryByText(/Nenhum alerta deste endereço no período/)).toBeNull();
    }
  });

  it('nenhuma origem guardada na janela', async () => {
    answer(() => list([]));
    renderList();
    await waitFor(() =>
      expect(screen.getByText(/^Nenhuma origem guardada nas últimas 24 horas/)).toBeVisible(),
    );
  });
});
