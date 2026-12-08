import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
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

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
});
afterAll(() => server.close());

const alfa = DEMO_TENANTS[0]?.id ?? null;
const verax = () => demoMe('admin_verax', { activeTenantId: alfa, scopeTenantId: alfa });

function renderAt(path: string, state: MockState, extra: Parameters<typeof server.use> = []) {
  server.use(...extra, ...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const matrix = () => screen.findByRole('table', { name: /Matriz de riscos/ });

describe('Riscos', () => {
  it('o cliente vê a matriz com número e rótulo em cada célula, sem os botões da Verax', async () => {
    renderAt('/riscos', { me: demoMe('analista_cliente') });
    const table = await matrix();
    const cells = within(table).getAllByRole('button');
    expect(cells).toHaveLength(25);
    for (const cell of cells)
      expect(cell.textContent).toMatch(/^\d+ riscos?, nível (Baixo|Médio|Alto|Crítico)$/);
    // A conta root sem MFA: probabilidade 4, impacto 5.
    expect(table.querySelector('[data-cell="4-5"]')?.textContent).toBe('1 risco, nível Crítico');
    expect(screen.queryByRole('button', { name: 'Novo risco' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Sugestões da postura' })).toBeNull();
    expect(await screen.findByText(/Próxima revisão até/)).toBeInTheDocument();
  });

  it('a célula filtra a lista; clicar de novo tira o filtro', async () => {
    renderAt('/riscos', { me: demoMe('leitura') });
    const table = await matrix();
    const list = await screen.findByRole('table', { name: 'Riscos do cliente' });
    expect(list).toHaveTextContent('Phishing contra o time comercial');
    const cell = table.querySelector<HTMLButtonElement>('[data-cell="4-5"]');
    if (!cell) throw new Error('sem a célula');
    await userEvent.click(cell);
    expect(cell).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('table', { name: 'Riscos do cliente' })).not.toHaveTextContent('Phishing');
    await userEvent.click(cell);
    expect(screen.getByRole('table', { name: 'Riscos do cliente' })).toHaveTextContent('Phishing');
  });

  it('a Verax vê as sugestões da postura e os botões de registrar', async () => {
    renderAt('/riscos', { me: verax() });
    expect(await screen.findByRole('button', { name: 'Novo risco' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Registrar revisão' })).toBeInTheDocument();
    expect(
      await screen.findByRole('button', { name: 'Confirmar: Trilha do CloudTrail desligada em uma região' }),
    ).toBeInTheDocument();
  });

  it('a revisão vencida aparece como aviso', async () => {
    const overdue = http.get(`${API_URL}/v1/risk-reviews`, () =>
      HttpResponse.json({
        items: [],
        status: { lastReviewedAt: null, dueAt: '2026-01-01T00:00:00.000Z', overdue: true },
      }),
    );
    renderAt('/riscos', { me: demoMe('leitura') }, [overdue]);
    expect(await screen.findByText('Revisão vencida')).toBeInTheDocument();
    expect(screen.getByText(/O mapa ainda não teve revisão/)).toBeInTheDocument();
  });

  it('a maturidade mostra a nota das seis funções e compara com a anterior', async () => {
    renderAt('/riscos?aba=maturidade', { me: demoMe('leitura') });
    const meters = await screen.findAllByRole('meter');
    expect(meters.map((meter) => meter.getAttribute('aria-label'))).toEqual([
      'Governar',
      'Identificar',
      'Proteger',
      'Detectar',
      'Responder',
      'Recuperar',
    ]);
    expect(meters[0]).toHaveAttribute('aria-valuetext', expect.stringMatching(/de 5, .*; antes /));
    expect(screen.getAllByText(/desde a anterior/)).toHaveLength(6);
    expect(screen.queryByRole('button', { name: 'Nova reavaliação' })).toBeNull();
  });

  it('nó de antes, sem as rotas: "Ainda não disponível", sem erro', async () => {
    const old = [
      http.get(`${API_URL}/v1/risks`, () =>
        HttpResponse.json({ statusCode: 404, message: 'x' }, { status: 404 }),
      ),
      http.get(`${API_URL}/v1/risk-reviews`, () =>
        HttpResponse.json({ statusCode: 404, message: 'x' }, { status: 404 }),
      ),
    ];
    renderAt('/riscos', { me: demoMe('leitura') }, old);
    expect(await screen.findByText('Ainda não disponível')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
