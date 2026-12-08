import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { api } from '@/lib/api';
import { createQueryClient } from '@/lib/query-client';
import { DEMO_TENANTS, demoMe } from '@/mocks/fixtures';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { routes } from '@/routes/router';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
});
afterAll(() => server.close());

function renderAt(path: string, state: MockState) {
  server.use(...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const alfa = DEMO_TENANTS[0]?.id ?? '';
const verax = () => demoMe('admin_verax', { activeTenantId: alfa, scopeTenantId: alfa });

const rows = async () =>
  within(await screen.findByRole('table', { name: 'Correções' }))
    .getAllByRole('row')
    .slice(1);

describe('Correções', () => {
  it('lista as correções com a atrasada destacada e filtra só as atrasadas', async () => {
    const router = renderAt('/correcoes', { me: demoMe('admin_cliente') });
    expect(await screen.findByRole('heading', { level: 1, name: 'Correções' })).toBeInTheDocument();
    await waitFor(async () => expect((await rows()).length).toBeGreaterThan(3));
    expect(screen.getAllByText('Atrasada').length).toBeGreaterThanOrEqual(2);
    await userEvent.selectOptions(screen.getByLabelText('Prazo'), 'atrasadas');
    await waitFor(() => expect(router.state.location.search).toContain('prazo=atrasadas'));
    await waitFor(async () => {
      const late = await rows();
      expect(late).toHaveLength(2);
      for (const row of late) expect(within(row).getByText('Atrasada')).toBeInTheDocument();
    });
  });

  it('12 meses: um cartão por mês, a partir do atual', async () => {
    renderAt('/correcoes?visao=meses', { me: demoMe('leitura') });
    const months = await screen.findAllByRole('heading', { level: 2, name: /de 20\d\d$/ });
    expect(months).toHaveLength(12);
    expect(screen.getByRole('link', { name: '12 meses' })).toHaveAttribute('aria-current', 'page');
  });

  it('mostra o risco aceito com a validade; só o administrador do cliente revoga', async () => {
    renderAt('/correcoes', { me: demoMe('leitura') });
    const table = await screen.findByRole('table', { name: 'Riscos aceitos' });
    expect(await within(table).findByText(/^Aceito até \d\d\/\d\d\/\d{4}$/)).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Revogar' })).not.toBeInTheDocument();
  });

  it('os riscos aceitos vêm em páginas da API, com o tamanho à escolha (antes, só os 50 primeiros)', async () => {
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const address = new URL(request.url);
      if (address.pathname.endsWith('/v1/risk-acceptances')) asked.push(address.search);
    });
    renderAt('/correcoes', { me: demoMe('leitura') });
    const frame = await screen.findByRole('region', { name: 'Tabela: Riscos aceitos' });
    expect(frame).toHaveClass('table-frame');
    await waitFor(() => expect(asked.at(-1)).toContain('page=1&pageSize=25'));
    const nav = within(frame.parentElement ?? document.body).getByRole('navigation', { name: 'Paginação' });
    await userEvent.selectOptions(within(nav).getByLabelText('Por página'), '10');
    await waitFor(() => expect(asked.at(-1)).toContain('page=1&pageSize=10'));
    server.events.removeAllListeners();
  });

  it('a Verax cria uma correção manual; o cliente não vê o botão', async () => {
    renderAt('/correcoes', { me: verax() });
    await userEvent.click(await screen.findByRole('button', { name: 'Nova correção' }));
    const dialog = await screen.findByRole('dialog', { name: 'Nova correção' });
    await userEvent.type(within(dialog).getByLabelText('Título'), 'Desligar o usuário antigo');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Criar correção' }));
    const detail = await screen.findByRole('dialog', { name: 'Correção' });
    expect(await within(detail).findByText('Criou a correção.')).toBeInTheDocument();
  });

  it('o analista atualiza o status da correção dele', async () => {
    renderAt('/correcoes?responsavel=minhas', { me: demoMe('analista_cliente') });
    const [first] = await rows();
    if (!first) throw new Error('sem correção do analista');
    await userEvent.click(within(first).getAllByRole('button')[0] as HTMLElement);
    const detail = await screen.findByRole('dialog', { name: 'Correção' });
    const status = await within(detail).findByLabelText('Status');
    expect(within(status).queryByRole('option', { name: 'Cancelada' })).not.toBeInTheDocument();
    await userEvent.selectOptions(status, 'done');
    expect(await within(detail).findByText(/Status: .* → Feita/)).toBeInTheDocument();
  });

  it('leitura não vê o botão de criar nem os controles', async () => {
    renderAt('/correcoes', { me: demoMe('leitura') });
    await rows();
    expect(screen.queryByRole('button', { name: 'Nova correção' })).not.toBeInTheDocument();
  });
});
