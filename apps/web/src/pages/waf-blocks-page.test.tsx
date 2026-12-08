import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse, type RequestHandler } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { demoMe } from '@/mocks/fixtures';
import { createHandlers } from '@/mocks/handlers';
import { routes } from '@/routes/router';

const server = setupServer();
/** Os pedidos à lista de valores, na ordem: a query string. */
let asked: string[] = [];
beforeAll(() => {
  server.listen({ onUnhandledFrame: 'error' });
  server.events.on('request:start', ({ request }) => {
    const url = new URL(request.url);
    if (url.pathname.endsWith('/v1/waf-blocks')) asked.push(url.search);
  });
});
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  asked = [];
});
afterAll(() => server.close());

/** A lista do JA4 da automação na demonstração (Alfa). */
const JA4_LIST = '018f2c1e-0000-7000-8000-00000000f004';

/** A tela sobre a demonstração; `overrides` vêm antes das respostas dela. */
function renderAt(path: string, overrides: RequestHandler[] = []) {
  server.use(...createHandlers({ me: demoMe('analista_cliente') }));
  server.use(...overrides);
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const table = () => screen.findByRole('table', { name: 'Valores das listas do WAF' });

describe('Bloqueios', () => {
  it('só a leitura das listas de bloqueio do WAF, sem o bloqueio com aprovação da Verax', async () => {
    renderAt('/bloqueios');
    expect(await screen.findByRole('heading', { level: 1, name: 'Bloqueios' })).toBeInTheDocument();
    await waitFor(async () => expect(await table()).toHaveTextContent('198.51.100.23/32'));
    const rows = within(await table()).getAllByRole('row');
    expect(rows).toHaveLength(6);
    expect(await table()).not.toHaveTextContent('Escritorio-Liberado');
    expect(screen.queryByText('Bloqueios aprovados na Verax')).toBeNull();
    expect(screen.queryByText('Como ligar o bloqueio com aprovação')).toBeNull();
    expect(screen.queryByText(/verax-control-blocker/)).toBeNull();
    expect(screen.queryByRole('columnheader', { name: 'Requisições barradas' })).toBeNull();
    for (const removed of ['Uso', 'Tipo', 'Origem', 'Situação'])
      expect(screen.queryByLabelText(removed, { exact: true })).toBeNull();
    expect(asked[0]).toBe('?usage=block&state=active&page=1&pageSize=25');
  });

  it('o filtro por lista e a busca vão para a API, pela URL', async () => {
    const router = renderAt('/bloqueios');
    await waitFor(async () => expect(await table()).toHaveTextContent('198.51.100.23/32'));
    const select = screen.getByLabelText('Lista', { exact: true });
    expect(
      within(select)
        .getAllByRole('option')
        .map((option) => option.textContent),
    ).toEqual(['Todas', 'Bloqueio-Manual (2)', 'Bloqueio-Auto (2)', 'Bloquear-JA4-Auto (1)']);
    await userEvent.selectOptions(select, JA4_LIST);
    await waitFor(() => expect(router.state.location.search).toBe(`?lista=${JA4_LIST}`));
    await waitFor(async () => expect(within(await table()).getAllByRole('row')).toHaveLength(2));
    expect(asked).toContain(`?usage=block&state=active&listId=${JA4_LIST}&page=1&pageSize=25`);

    await userEvent.click(screen.getByRole('button', { name: 'Limpar filtros' }));
    await userEvent.type(screen.getByLabelText('IP ou impressão digital'), '203.0.113');
    await userEvent.click(screen.getByRole('button', { name: 'Buscar' }));
    await waitFor(() => expect(router.state.location.search).toBe('?q=203.0.113'));
    await waitFor(async () => expect(await table()).toHaveTextContent('203.0.113.99/32'));
    expect(await table()).not.toHaveTextContent('198.51.100.23/32');
  });

  it('num nó de antes, o filtro por lista é recusado (400): a tela diz, sem erro', async () => {
    renderAt(`/bloqueios?lista=${JA4_LIST}`, [
      http.get(`${API_URL}/v1/waf-blocks`, ({ request }) =>
        new URL(request.url).searchParams.has('listId')
          ? HttpResponse.json({ statusCode: 400, message: 'Parâmetro inválido' }, { status: 400 })
          : undefined,
      ),
    ]);
    expect(
      await screen.findByText('O filtro por lista chega com a próxima versão do servidor'),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Limpar filtros' }));
    await waitFor(async () => expect(await table()).toHaveTextContent('198.51.100.23/32'));
  });
});
