import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { DEMO_TENANTS, demoMe } from '@/mocks/fixtures';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { routes } from '@/routes/router';

// Cada decisão abre uma janela e espera a resposta: com a suíte inteira em paralelo, passa do tempo padrão. A digitação
// vai sem espera entre as teclas.
const TIMEOUT = 60_000;
const user = userEvent.setup({ delay: null });
const ALFA = DEMO_TENANTS[0]?.id ?? '';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  window.history.replaceState(null, '', '/');
});
afterAll(() => server.close());

function renderAt(
  state: MockState = { me: demoMe('admin_cliente') },
  overrides: Parameters<typeof server.use> = [],
) {
  server.use(...overrides, ...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: ['/acessos'] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const verax = () => demoMe('admin_verax', { activeTenantId: ALFA, scopeTenantId: ALFA });

async function decide(label: string, action: 'Manter' | 'Remover', justification?: string) {
  await user.click(screen.getByRole('button', { name: `${action} ${label}` }));
  const dialog = await screen.findByRole('dialog', {
    name: action === 'Manter' ? 'Manter o acesso' : 'Remover o acesso',
  });
  if (justification !== undefined) {
    await user.type(within(dialog).getByLabelText(/Justificativa|Nota/), justification);
  }
  await user.click(
    within(dialog).getByRole('button', { name: action === 'Manter' ? 'Manter' : 'Marcar para remover' }),
  );
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
}

describe('revisão de acessos', { timeout: TIMEOUT }, () => {
  it('o administrador do cliente decide manter (com justificativa) e remover, e conclui', async () => {
    renderAt();
    expect(await screen.findByRole('heading', { level: 1, name: 'Revisão de acessos' })).toBeInTheDocument();
    // A concluída há 100 dias venceu: o lembrete e a revisão em andamento.
    expect(await screen.findByText('Revisão vencida')).toBeInTheDocument();
    const progress = await screen.findByText('3 de 9 decididas');
    expect(screen.getByRole('button', { name: 'Concluir revisão' })).toBeDisabled();
    expect(screen.getByText('Falta decidir 6 identidades.')).toBeInTheDocument();

    // "Manter" exige a justificativa: sem ela, o botão fica desligado.
    await user.click(screen.getByRole('button', { name: 'Manter Root da conta 111111111111' }));
    const keep = await screen.findByRole('dialog', { name: 'Manter o acesso' });
    expect(within(keep).getByRole('button', { name: 'Manter' })).toBeDisabled();
    await user.type(within(keep).getByLabelText('Justificativa'), 'Só com MFA físico.');
    await user.click(within(keep).getByRole('button', { name: 'Manter' }));
    await waitFor(() => expect(progress).toHaveTextContent('4 de 9 decididas'));

    for (const label of ['ana.souza', 'Operacao', 'Membro 3f2c9a7e', 'Carla Mendes']) {
      await decide(label, 'Remover');
    }
    await decide('Rafael Lima', 'Manter', 'Plantão de infraestrutura.');
    expect(await screen.findByText('9 de 9 decididas')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Concluir revisão' }));
    const confirm = await screen.findByRole('dialog', { name: 'Concluir a revisão' });
    expect(within(confirm).getByText(/4 identidades mantidas e 5 marcadas para remover/)).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Concluir revisão' }));
    expect(await screen.findByText('Revisão concluída.')).toHaveAttribute('role', 'status');
    expect(await screen.findByText('Em dia')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Revisão em andamento' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar revisão' })).toBeInTheDocument();
    // O histórico com as duas concluídas.
    const history = screen.getByRole('table', { name: 'Revisões concluídas' });
    expect(within(history).getAllByRole('row')).toHaveLength(3);
  });

  it('abre uma revisão concluída do histórico, só leitura', async () => {
    renderAt();
    const history = await screen.findByRole('table', { name: 'Revisões concluídas' });
    await user.click(within(history).getByRole('button', { name: /^Revisão de / }));
    const sheet = await screen.findByRole('dialog', { name: /^Revisão de / });
    expect(await within(sheet).findByText('estagiario-2025')).toBeInTheDocument();
    expect(within(sheet).getByText('Contrato encerrado.')).toBeInTheDocument();
    expect(within(sheet).queryByRole('button', { name: /^Manter / })).not.toBeInTheDocument();
  });

  it('a equipe da Verax acompanha só leitura: sem iniciar, decidir nem concluir', async () => {
    renderAt({ me: verax() });
    expect(await screen.findByText('3 de 9 decididas')).toBeInTheDocument();
    expect(
      screen.getByText('A Verax acompanha; quem decide é o administrador do cliente.'),
    ).toBeInTheDocument();
    expect(screen.getByText('AdminLegado')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Manter / })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Remover / })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Concluir revisão' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Iniciar revisão' })).not.toBeInTheDocument();
  });

  it('o administrador do cliente inicia a revisão quando nenhuma está em andamento', async () => {
    const beta = DEMO_TENANTS[1]?.id ?? '';
    renderAt({ me: demoMe('admin_cliente', { tenantId: beta, scopeTenantId: beta }) });
    expect(await screen.findByText('Nenhuma revisão concluída')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Iniciar revisão' }));
    expect(await screen.findByRole('heading', { name: 'Revisão em andamento' })).toBeInTheDocument();
    expect(await screen.findByText('Nenhuma identidade privilegiada')).toBeInTheDocument();
  });

  it('o nó de antes da revisão (404): a tela diz que ela chega com a versão nova', async () => {
    const missing = () => HttpResponse.json({ statusCode: 404, message: 'Não encontrado' }, { status: 404 });
    renderAt({ me: demoMe('admin_cliente') }, [
      http.get(`${API_URL}/v1/access-reviews/status`, missing),
      http.get(`${API_URL}/v1/access-reviews`, missing),
    ]);
    expect(await screen.findByText('Esta tela chega com a próxima versão do servidor')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Iniciar revisão' })).not.toBeInTheDocument();
  });
});
