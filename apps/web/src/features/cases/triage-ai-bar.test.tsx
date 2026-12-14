import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Role } from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { AI_ERROR_TEXT } from '@/features/detection-ai/chat-text';
import { TRIAGE_QUESTION } from '@/features/detection-ai/triage-ai-api';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import type { MockDetectionAi } from '@/mocks/detection-ai-handlers';
import { DEMO_TENANTS, demoMe } from '@/mocks/fixtures';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { routes } from '@/routes/router';

/** A triagem com IA na tela Casos: quando aparece, o que manda, os links do texto e o "Aplicar" pela confirmação. */

const TRIAGE = `${API_URL}/v1/detection-ai/triage`;
const SLOW = { timeout: 15_000 };
const LONG = { timeout: 60_000 };
const [alfa] = DEMO_TENANTS.map((tenant) => tenant.id);

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  window.sessionStorage.clear();
});
afterAll(() => server.close());

function stateOf(role: Role, overrides: Partial<MockState> = {}): MockState {
  return {
    me: demoMe(
      role,
      role === 'admin_verax' ? { activeTenantId: alfa ?? null, scopeTenantId: alfa ?? null } : {},
    ),
    cases: 'on',
    detectionAi: 'on',
    ...overrides,
  };
}

function renderAt(state: MockState, first: Parameters<typeof server.use> = []) {
  server.use(...first, ...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: ['/?visao=casos'] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const ndjson = (events: readonly unknown[]) =>
  new HttpResponse(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    headers: { 'Content-Type': 'application/x-ndjson' },
  });

const findBar = () => screen.findByRole('region', { name: 'Triagem com IA' }, SLOW);

/** "Analisar casos ativos" e a resposta inteira (o fim volta o "Analisar de novo"). */
async function analyze(user: ReturnType<typeof userEvent.setup>) {
  const bar = await findBar();
  await user.click(within(bar).getByRole('button', { name: 'Analisar casos ativos' }));
  await within(bar).findByRole('button', { name: 'Analisar de novo' }, SLOW);
  return bar;
}

const card = (bar: HTMLElement, title: string | RegExp) => {
  const item = within(bar).getByText(title).closest('li');
  if (item === null) throw new Error('cartão sem item');
  return item;
};

describe('a triagem com IA na tela Casos', () => {
  it.each<[string, MockDetectionAi]>([
    ['o nó de antes (404)', 'old'],
    ['a IA desligada para o cliente', 'off'],
  ])('%s: a lista sem a barra', async (_, detectionAi) => {
    renderAt(stateOf('admin_cliente', { detectionAi }));
    expect(await screen.findByRole('table', { name: 'Casos do cliente' }, SLOW)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Triagem com IA' })).toBeNull();
  });

  it('com o limite do mês usado, só o aviso', async () => {
    renderAt(stateOf('admin_cliente', { detectionAi: 'limit' }));
    const bar = await findBar();
    expect(within(bar).getByText(/O limite de uso da IA deste mês acabou/)).toBeInTheDocument();
    expect(within(bar).queryByRole('button', { name: 'Analisar casos ativos' })).toBeNull();
  });

  it(
    '"Analisar" manda a pergunta padrão; o texto cita os casos com link, e os cartões dizem o que fazer',
    LONG,
    async () => {
      const sent: unknown[] = [];
      const user = userEvent.setup();
      const router = renderAt(stateOf('admin_cliente'), [
        http.post(TRIAGE, async ({ request }) => {
          sent.push(await request.clone().json());
        }),
      ]);
      const bar = await analyze(user);
      expect(sent).toEqual([{ messages: [{ role: 'user', text: TRIAGE_QUESTION }] }]);

      const answer = within(bar)
        .getByText(/Resposta de demonstração\./)
        .closest('p') as HTMLElement;
      const links = within(answer).getAllByRole('button');
      expect(links.length).toBeGreaterThanOrEqual(3);
      // Cada caso citado é um link com o título e a referência; nada de colchete sobra no texto.
      expect(answer).not.toHaveTextContent(/\[c[0-9a-f]{6,12}\]/);
      expect(links[0]).toHaveAccessibleName(/#[0-9a-f]{6,12}$/);

      const suggestions = within(bar).getByRole('list', { name: 'Sugestões da IA' });
      expect(within(suggestions).getByText('Abrir um incidente com 1 caso')).toBeInTheDocument();
      const close = card(bar, 'Encerrar 2 casos como resolvidos — contido');
      expect(within(close).getAllByRole('listitem')).toHaveLength(2);
      expect(within(close).getByText(/alertas? pendentes$/)).toBeInTheDocument();
      expect(within(close).getByText(/A mesma origem nos dois casos/)).toBeInTheDocument();
      expect(within(suggestions).getAllByRole('button', { name: 'Aplicar' }).length).toBeGreaterThanOrEqual(
        2,
      );

      // O link abre o caso no lugar, pelo mesmo caminho da lista.
      await user.click(links[0] as HTMLElement);
      await waitFor(() =>
        expect(new URLSearchParams(router.state.location.search).get('caso')).not.toBeNull(),
      );
    },
  );

  it('"Aplicar" abre a confirmação já preenchida; aceita, o cartão diz "Aplicada"', LONG, async () => {
    const bodies: Record<string, unknown>[] = [];
    const user = userEvent.setup();
    renderAt(stateOf('admin_cliente'), [
      http.post(`${API_URL}/v1/triage-operations`, async ({ request }) => {
        bodies.push((await request.clone().json()) as Record<string, unknown>);
      }),
    ]);
    const bar = await analyze(user);
    const close = card(bar, 'Encerrar 2 casos como resolvidos — contido');
    await user.click(within(close).getByRole('button', { name: 'Aplicar' }));

    const dialog = await screen.findByRole('dialog', { name: /^Tratar:/ });
    expect(within(dialog).getByRole('radio', { name: /^Resolvido/ })).toBeChecked();
    expect(within(dialog).getByRole('radio', { name: /^Contido/ })).toBeChecked();
    const reason = within(dialog).getByLabelText(/^Motivo/);
    expect(reason).toHaveValue(
      'Sugestão da IA: A mesma origem nos dois casos, e as requisições foram recusadas.',
    );

    await user.click(within(dialog).getByRole('button', { name: /^Marcar .* como resolvidos?$/ }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({
      action: 'status',
      status: 'resolved',
      closeReason: 'contained',
      reason: 'Sugestão da IA: A mesma origem nos dois casos, e as requisições foram recusadas.',
      target: { caseIds: [expect.any(String), expect.any(String)] },
    });
    const done = await screen.findByRole('dialog', { name: /^Resolvido:/ });
    await user.click(within(done).getAllByRole('button', { name: 'Fechar' }).at(-1) as HTMLElement);
    expect(within(close).getByRole('status')).toHaveTextContent('Aplicada');
    expect(within(close).queryByRole('button', { name: 'Aplicar' })).toBeNull();
  });

  it('o anexo chega à confirmação com o incidente sugerido escolhido', LONG, async () => {
    const user = userEvent.setup();
    renderAt(stateOf('admin_verax'));
    const bar = await analyze(user);
    const attach = card(bar, 'Anexar 1 caso a um incidente aberto');
    const incident = within(attach).getByRole('button', { name: /^incidente #/ });
    await user.click(within(attach).getByRole('button', { name: 'Aplicar' }));
    const dialog = await screen.findByRole('dialog', { name: /^Tratar:/ });
    expect(within(dialog).getByRole('radio', { name: /^Anexar a incidente/ })).toBeChecked();
    const select = await within(dialog).findByRole('combobox', { name: 'Incidente' }, SLOW);
    // O incidente sugerido é o escolhido (a referência é o fim do id dele).
    const suggested = incident.textContent?.replace(/^incidente #/, '') ?? '';
    expect((select as HTMLSelectElement).value.replaceAll('-', '').endsWith(suggested)).toBe(true);
  });

  it('na medição, quem vê os casos lê as sugestões, sem "Aplicar"', LONG, async () => {
    const user = userEvent.setup();
    renderAt(stateOf('admin_verax', { cases: 'shadow' }));
    const bar = await analyze(user);
    expect(within(bar).getByRole('list', { name: 'Sugestões da IA' })).toBeInTheDocument();
    expect(within(bar).queryByRole('button', { name: 'Aplicar' })).toBeNull();
  });

  it('a sugestão fora do contrato é descartada, e o erro do fluxo diz o que houve', LONG, async () => {
    const user = userEvent.setup();
    renderAt(stateOf('admin_cliente'), [
      http.post(TRIAGE, () =>
        ndjson([
          { type: 'text', text: 'Uma sugestão.' },
          { type: 'proposal', id: 'p0', proposal: { action: 'delete_everything', cases: [] } },
          { type: 'error', code: 'rate_limited' },
        ]),
      ),
    ]);
    const bar = await findBar();
    await user.click(within(bar).getByRole('button', { name: 'Analisar casos ativos' }));
    expect(
      await within(bar).findByText('Uma sugestão foi descartada na conferência.', {}, SLOW),
    ).toBeInTheDocument();
    // O erro chega depois no mesmo fluxo: espera por ele em vez de ler na hora.
    expect(await within(bar).findByRole('alert', {}, SLOW)).toHaveTextContent(AI_ERROR_TEXT.rate_limited);
    expect(within(bar).queryByRole('list', { name: 'Sugestões da IA' })).toBeNull();
  });

  it('a conversa continua com o resumo do que a IA já sugeriu, e "Limpar" recomeça', LONG, async () => {
    const sent: { messages: { role: string; text: string }[] }[] = [];
    const user = userEvent.setup();
    renderAt(stateOf('admin_cliente'), [
      http.post(TRIAGE, async ({ request }) => {
        sent.push((await request.clone().json()) as (typeof sent)[number]);
      }),
    ]);
    const bar = await analyze(user);
    await user.type(within(bar).getByLabelText('Continuar a conversa'), 'Por quê?');
    await user.click(within(bar).getByRole('button', { name: 'Enviar' }));
    await waitFor(() => expect(sent).toHaveLength(2));
    const history = sent[1]?.messages ?? [];
    expect(history.map((message) => message.role)).toEqual(['user', 'assistant', 'user']);
    expect(history[1]?.text).toMatch(/\[Proposta: promote em \[c[0-9a-f]{6,12}\]\]/);
    expect(history[1]?.text).toMatch(
      /\[Proposta: resolved \(contained\) em \[c[0-9a-f]{6,12}\], \[c[0-9a-f]{6,12}\]\]/,
    );
    expect(history[2]).toEqual({ role: 'user', text: 'Por quê?' });

    await within(bar).findByRole('button', { name: 'Limpar' }, SLOW);
    await user.click(within(bar).getByRole('button', { name: 'Limpar' }));
    expect(within(bar).getByRole('button', { name: 'Analisar casos ativos' })).toBeInTheDocument();
  });
});
