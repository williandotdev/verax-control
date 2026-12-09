import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  DETECTION_AI_MAX_BODY_BYTES,
  DETECTION_AI_MAX_MESSAGES,
  type DetectionAiEvent,
  type Role,
} from '@verax/shared';
import { http, HttpResponse, type RequestHandler } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { DEMO_AI_REPLY, type MockDetectionAi } from '@/mocks/detection-ai-handlers';
import { demoMe } from '@/mocks/fixtures';
import { createHandlers } from '@/mocks/handlers';
import { routes } from '@/routes/router';
import { type ChatTurn, eventOf, messagesForRequest, proposalSummary } from './detection-ai-api';

const TIMEOUT = 20_000;
const TENANT = '018f2c1e-0000-7000-8000-00000000a1fa';
const CHAT = `${API_URL}/v1/detection-ai/chat`;

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  window.sessionStorage.clear();
});
afterAll(() => server.close());

const ndjson = (events: readonly unknown[]) =>
  new HttpResponse(events.map((event) => `${JSON.stringify(event)}\n`).join(''), {
    headers: { 'Content-Type': 'application/x-ndjson' },
  });

function renderPage(
  role: Extract<Role, 'admin_verax' | 'admin_cliente'>,
  options: { detectionAi?: MockDetectionAi; first?: RequestHandler[] } = {},
) {
  const me = demoMe(role, role === 'admin_verax' ? { scopeTenantId: TENANT } : {});
  server.use(
    ...(options.first ?? []),
    ...createHandlers({ me, ...(options.detectionAi !== undefined && { detectionAi: options.detectionAi }) }),
  );
  const router = createMemoryRouter(routes, { initialEntries: ['/cadastros/regras'] });
  return render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

/** Pergunta e espera a resposta inteira (o fim tira o "Parar"). */
async function ask(user: ReturnType<typeof userEvent.setup>, question: string) {
  const bar = await screen.findByRole('region', { name: 'Conversar com a IA' });
  await user.type(within(bar).getByLabelText('Sua pergunta'), question);
  await user.click(within(bar).getByRole('button', { name: 'Enviar' }));
  await waitFor(() => expect(within(bar).queryByRole('button', { name: 'Parar' })).not.toBeInTheDocument());
  return bar;
}

const card = (bar: HTMLElement, title: string | RegExp) => {
  const item = within(bar).getByText(title).closest('li');
  if (item === null) throw new Error('cartão sem item');
  return item;
};

describe('a conversa com a IA nos casos de uso', () => {
  it('o servidor de antes (404) não mostra a barra', async () => {
    renderPage('admin_cliente', { detectionAi: 'old' });
    expect(await screen.findByRole('table', { name: 'Regras de detecção do cliente' })).toBeInTheDocument();
    expect(await screen.findByRole('region', { name: 'Sugestões' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Conversar com a IA' })).not.toBeInTheDocument();
  });

  it('com a IA desligada para o cliente, a barra não aparece', async () => {
    renderPage('admin_cliente', { detectionAi: 'off' });
    expect(await screen.findByRole('region', { name: 'Sugestões' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Conversar com a IA' })).not.toBeInTheDocument();
  });

  it('com o limite do mês usado, a barra avisa e não aceita pergunta', async () => {
    renderPage('admin_cliente', { detectionAi: 'limit' });
    const bar = await screen.findByRole('region', { name: 'Conversar com a IA' });
    expect(within(bar).getByText(/O limite de uso da IA deste mês acabou/)).toBeInTheDocument();
    expect(within(bar).queryByLabelText('Sua pergunta')).not.toBeInTheDocument();
  });

  it(
    'a resposta vira texto e cartões; só a conversa vai ao servidor, e a proposta fora do contrato é descartada',
    async () => {
      const sent: unknown[] = [];
      const user = userEvent.setup();
      const [, , tuning, rule] = DEMO_AI_REPLY;
      renderPage('admin_cliente', {
        first: [
          http.post(CHAT, async ({ request }) => {
            sent.push(await request.json());
            return ndjson([
              { type: 'text', text: 'Duas propostas.' },
              tuning,
              // Fora do contrato (o tipo não existe): não vira cartão, só o aviso.
              { type: 'proposal', id: 'p1', proposal: { kind: 'shell', command: 'rm -rf /' } },
              { ...rule, id: 'p2' },
              { type: 'done', stopReason: 'end_turn', limitReached: false },
            ]);
          }),
        ],
      });
      const bar = await ask(user, 'O que ajustar?');
      expect(sent).toEqual([{ messages: [{ role: 'user', text: 'O que ajustar?' }] }]);
      expect(within(bar).getByText('Duas propostas.')).toBeInTheDocument();
      const cards = within(bar).getByRole('list', { name: 'Propostas da IA' });
      expect(within(cards).getAllByRole('button', { name: 'Implementar' })).toHaveLength(2);
      expect(within(bar).getByText('Ajustar “Força bruta e adivinhação de senha”')).toBeInTheDocument();
      expect(
        within(bar).getByText('Falhas de login seguidas de sucesso: Falhas antes do sucesso = 15'),
      ).toBeInTheDocument();
      expect(within(bar).getByText('Nova regra: Muitos logins recusados por endereço')).toBeInTheDocument();
      expect(within(bar).getByText('Uma proposta foi descartada na conferência.')).toBeInTheDocument();
      expect(within(bar).queryByText(/rm -rf/)).not.toBeInTheDocument();
      // A segunda pergunta leva a conversa: a fala da IA com o resumo das propostas, sem o JSON.
      await ask(user, 'E a regra?');
      expect(sent[1]).toEqual({
        messages: [
          { role: 'user', text: 'O que ajustar?' },
          {
            role: 'assistant',
            text: 'Duas propostas.\n[Proposta: parâmetros de SC-0002: failuresThenSuccess.failures=15]\n[Proposta: regra "Muitos logins recusados por endereço" (route_rate)]',
          },
          { role: 'user', text: 'E a regra?' },
        ],
      });
    },
    TIMEOUT,
  );

  it(
    '"Implementar" nos parâmetros abre o formulário de sempre já preenchido, e grava pelo PUT de sempre',
    async () => {
      const put: unknown[] = [];
      const user = userEvent.setup();
      renderPage('admin_cliente', {
        first: [
          http.put(`${API_URL}/v1/detection-tunings/:scenarioId`, async ({ request, params }) => {
            put.push({ scenarioId: params['scenarioId'], body: await request.clone().json() });
            return undefined;
          }),
        ],
      });
      const bar = await ask(user, 'Muitos falsos positivos no login');
      await user.click(
        within(card(bar, 'Ajustar “Força bruta e adivinhação de senha”')).getByRole('button', {
          name: 'Implementar',
        }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Força bruta e adivinhação de senha' });
      const success = within(sheet).getByRole('group', { name: 'Falhas de login seguidas de sucesso' });
      expect(within(success).getByLabelText('Falhas antes do sucesso', { exact: false })).toHaveValue(15);
      // Nada foi gravado até a pessoa confirmar.
      expect(put).toHaveLength(0);
      await user.click(within(sheet).getByRole('button', { name: 'Implementar' }));
      await waitFor(() => expect(put).toHaveLength(1));
      expect(put[0]).toMatchObject({
        scenarioId: 'SC-0002',
        body: { values: { failuresThenSuccess: { failures: 15, windowMinutes: 60 } }, enabled: true },
      });
    },
    TIMEOUT,
  );

  it(
    '"Implementar" na regra e na lista abre os formulários de sempre preenchidos e grava pelas rotas de sempre',
    async () => {
      const rules: unknown[] = [];
      const lists: unknown[] = [];
      const user = userEvent.setup();
      renderPage('admin_cliente', {
        first: [
          http.post(`${API_URL}/v1/detection-rules`, async ({ request }) => {
            rules.push(await request.clone().json());
            return undefined;
          }),
          http.post(`${API_URL}/v1/detection-lists`, async ({ request }) => {
            lists.push(await request.clone().json());
            return undefined;
          }),
        ],
      });
      const bar = await ask(user, 'Sugira uma regra');
      await user.click(
        within(card(bar, 'Nova regra: Muitos logins recusados por endereço')).getByRole('button', {
          name: 'Implementar',
        }),
      );
      const ruleSheet = await screen.findByRole('dialog', { name: 'Nova regra' });
      expect(within(ruleSheet).getByLabelText('Nome')).toHaveValue('Muitos logins recusados por endereço');
      await user.click(within(ruleSheet).getByRole('button', { name: 'Implementar' }));
      await waitFor(() => expect(rules).toHaveLength(1));
      expect(rules[0]).toMatchObject({
        kind: 'route_rate',
        name: 'Muitos logins recusados por endereço',
        spec: { path: '/api/login', threshold: 30, windowMinutes: 5, key: 'client' },
      });
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

      await user.click(
        within(card(bar, 'Nova lista: Endereços do teste de intrusão')).getByRole('button', {
          name: 'Implementar',
        }),
      );
      const listSheet = await screen.findByRole('dialog', { name: 'Nova lista' });
      expect(within(listSheet).getByLabelText('Nome')).toHaveValue('Endereços do teste de intrusão');
      await user.click(within(listSheet).getByRole('button', { name: 'Criar lista' }));
      await waitFor(() => expect(lists).toHaveLength(1));
      expect(lists[0]).toEqual({
        name: 'Endereços do teste de intrusão',
        kind: 'ip_cidr',
        purpose: 'allow',
        description: null,
      });
      // Criada, abre com os valores propostos no campo; incluir é mais um clique da pessoa.
      const detail = await screen.findByRole('dialog', { name: 'Endereços do teste de intrusão' });
      expect(within(detail).getByLabelText(/Incluir valores/)).toHaveValue('198.51.100.7\n203.0.113.0/24');
    },
    TIMEOUT * 2,
  );

  it(
    'o caso novo vira pedido à Verax, do administrador do cliente, pela rota da cobertura',
    async () => {
      const requests: unknown[] = [];
      const user = userEvent.setup();
      renderPage('admin_cliente', {
        first: [
          http.post(`${API_URL}/v1/detection-coverage/requests`, async ({ request }) => {
            requests.push(await request.clone().json());
            return undefined;
          }),
        ],
      });
      const bar = await ask(user, 'Quero detectar login de outro país');
      await user.click(
        within(card(bar, /Caso novo para a Verax/)).getByRole('button', { name: 'Implementar' }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Pedir caso de uso novo à Verax' });
      expect(within(sheet).getByLabelText('Título')).toHaveValue('Login de um país onde o cliente não opera');
      await user.click(within(sheet).getByRole('button', { name: 'Pedir à Verax' }));
      await waitFor(() => expect(requests).toHaveLength(1));
      expect(requests[0]).toEqual({
        newCase: {
          title: 'Login de um país onde o cliente não opera',
          description: 'Alertar quando um login certo vem de um país fora da lista de países do cliente.',
        },
      });
      expect(await within(sheet).findByText(/Pedido enviado/)).toBeInTheDocument();
    },
    TIMEOUT,
  );

  it(
    'a equipe da Verax conversa e implementa, mas o caso novo (o pedido à própria Verax) fica sem botão',
    async () => {
      const user = userEvent.setup();
      renderPage('admin_verax');
      const bar = await ask(user, 'O que falta?');
      expect(within(card(bar, /Caso novo para a Verax/)).queryByRole('button')).not.toBeInTheDocument();
      expect(
        within(card(bar, 'Nova regra: Muitos logins recusados por endereço')).getByRole('button', {
          name: 'Implementar',
        }),
      ).toBeInTheDocument();
    },
    TIMEOUT,
  );

  it(
    'as recusas viram aviso; o limite atingido no meio fecha a pergunta; a conversa volta ao recarregar',
    async () => {
      const user = userEvent.setup();
      let reply: DetectionAiEvent[] = [{ type: 'error', code: 'rate_limited' }];
      const view = renderPage('admin_cliente', { first: [http.post(CHAT, () => ndjson(reply))] });
      let bar = await ask(user, 'Primeira');
      expect(within(bar).getByRole('alert')).toHaveTextContent('Muitas conversas agora');
      reply = [
        { type: 'text', text: 'Última resposta do mês.' },
        { type: 'done', stopReason: 'refusal', limitReached: true },
      ];
      bar = await ask(user, 'Segunda');
      expect(within(bar).getByText('A IA recusou o pedido.')).toBeInTheDocument();
      expect(await within(bar).findByText(/O limite de uso da IA deste mês acabou/)).toBeInTheDocument();
      expect(within(bar).queryByLabelText('Sua pergunta')).not.toBeInTheDocument();
      // A conversa fica na aba, por cliente: volta ao abrir a tela de novo.
      view.unmount();
      renderPage('admin_cliente', { first: [http.post(CHAT, () => ndjson(reply))] });
      const again = await screen.findByRole('region', { name: 'Conversar com a IA' });
      expect(within(again).getByText('Última resposta do mês.')).toBeInTheDocument();
    },
    TIMEOUT,
  );

  it('a conversa de outro cliente não aparece (a aba guarda uma por cliente)', async () => {
    const other: ChatTurn = {
      role: 'user',
      text: 'Pergunta do Cliente Demo B',
      proposals: [],
      rejected: 0,
      error: null,
      stop: null,
    };
    window.sessionStorage.setItem(
      'verax.ia.casos-de-uso.018f2c1e-0000-7000-8000-00000000b2fb',
      JSON.stringify([other]),
    );
    renderPage('admin_verax');
    const bar = await screen.findByRole('region', { name: 'Conversar com a IA' });
    expect(within(bar).queryByText('Pergunta do Cliente Demo B')).not.toBeInTheDocument();
  });

  it('a conversa guardada fora do formato é ignorada', async () => {
    window.sessionStorage.setItem(
      `verax.ia.casos-de-uso.${demoMe('admin_cliente').scopeTenantId ?? ''}`,
      JSON.stringify([
        { role: 'assistant', text: 'x', proposals: [{ id: 'p0', proposal: { kind: 'shell' } }] },
      ]),
    );
    renderPage('admin_cliente');
    const bar = await screen.findByRole('region', { name: 'Conversar com a IA' });
    expect(within(bar).queryByRole('list', { name: 'Conversa com a IA' })).not.toBeInTheDocument();
  });

  it('a resposta que acaba sem o fim, ou com uma linha fora do protocolo, vira "não respondeu"', async () => {
    const user = userEvent.setup();
    let body = `${JSON.stringify({ type: 'text', text: 'Começo' })}\n`;
    renderPage('admin_cliente', {
      first: [
        http.post(
          CHAT,
          () => new HttpResponse(body, { headers: { 'Content-Type': 'application/x-ndjson' } }),
        ),
      ],
    });
    let bar = await ask(user, 'Uma');
    expect(within(bar).getByRole('alert')).toHaveTextContent('A IA não respondeu');
    body = 'isto não é json\n';
    bar = await ask(user, 'Outra');
    expect(within(bar).getAllByRole('alert')).toHaveLength(2);
  });
});

describe('a conversa como vai ao servidor', () => {
  const turn = (role: ChatTurn['role'], text: string): ChatTurn => ({
    role,
    text,
    proposals: [],
    rejected: 0,
    error: null,
    stop: null,
  });

  it('as falas alternam, começam na pessoa, no máximo 20 e cabem no teto do corpo', () => {
    const turns = Array.from({ length: 30 }, (_, index) =>
      turn(index % 2 === 0 ? 'user' : 'assistant', `f${index}`),
    );
    turns.push(turn('user', 'última'));
    const messages = messagesForRequest(turns);
    expect(messages.length).toBeLessThanOrEqual(DETECTION_AI_MAX_MESSAGES);
    expect(messages[0]?.role).toBe('user');
    expect(messages.at(-1)).toEqual({ role: 'user', text: 'última' });
    const big = Array.from({ length: 19 }, (_, index) =>
      turn(index % 2 === 0 ? 'user' : 'assistant', 'ç'.repeat(3999)),
    );
    const fitted = messagesForRequest(big);
    expect(new TextEncoder().encode(JSON.stringify({ messages: fitted })).byteLength).toBeLessThanOrEqual(
      DETECTION_AI_MAX_BODY_BYTES,
    );
    expect(fitted[0]?.role).toBe('user');
    // A resposta vazia da IA vai como marcador (a conversa segue alternada).
    expect(messagesForRequest([turn('user', 'a'), turn('assistant', ''), turn('user', 'b')])[1]).toEqual({
      role: 'assistant',
      text: '(sem resposta)',
    });
  });

  it('cada linha é conferida: a proposta fora do contrato vira descartada; o resto fora do protocolo, null', () => {
    const [, , tuning] = DEMO_AI_REPLY;
    expect(eventOf(JSON.stringify(tuning))).toEqual(tuning);
    expect(eventOf(JSON.stringify({ type: 'proposal', id: 'p0', proposal: { kind: 'tuning' } }))).toEqual({
      type: 'proposal_rejected',
    });
    expect(eventOf(JSON.stringify({ type: 'text', text: 'oi', extra: 1 }))).toBeNull();
    expect(eventOf('{')).toBeNull();
    if (tuning?.type !== 'proposal') throw new Error('sem proposta');
    expect(proposalSummary(tuning.proposal)).toBe(
      '[Proposta: parâmetros de SC-0002: failuresThenSuccess.failures=15]',
    );
  });
});
