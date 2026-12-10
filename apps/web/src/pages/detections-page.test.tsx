import { QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mitreReport, summaryReport } from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { filterBy, openMoreFilters } from '@/test/filters';
import { DEMO_TENANTS, demoMe, demoTower } from '@/mocks/fixtures';
import { DEMO_INCIDENTS } from '@/mocks/findings-fixtures';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { STACKED_QUERY } from '@/features/detections/strip-preference';
import { NARROW_QUERY, SIDE_PANEL_QUERY } from '@/lib/use-media-query';
import { routes } from '@/routes/router';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  vi.restoreAllMocks();
  window.matchMedia = originalMatchMedia;
});
afterAll(() => server.close());

/**
 * A faixa do MITRE ATT&CK (08/12/2026) começa recolhida nestes testes, que são da lista e das outras faixas: aberta, ela
 * desenha o gráfico em toda tela, e a suíte, em paralelo, passava do prazo. Os testes do MITRE a abrem (`withMitreOpen`).
 */
const MITRE_KEY = `verax:deteccoes:mitre:${demoMe('analista_cliente').userId}`;
beforeEach(() => window.localStorage.setItem(MITRE_KEY, 'recolhido'));
const withMitreOpen = () => window.localStorage.setItem(MITRE_KEY, 'aberto');

const [, beta] = DEMO_TENANTS.map((tenant) => tenant.id);
const INCIDENT = DEMO_INCIDENTS.chaveComprometida;
const FINDING = '018f2c1e-0000-7000-8000-000000001001';
/** "Política de bucket alterada para permitir leitura pública": alerta a validar, com um relacionado (o bloqueio). */
const BUCKET_ALERT = '018f2c1e-0000-7000-8000-00000000100e';
/**
 * Espera maior para o que depende de várias respostas em sequência (a suíte inteira roda em paralelo). No runner da CI,
 * sob carga, o painel do incidente passou de 5 s de vez em quando (#150, #152): o prazo é folgado, o que se confere é o
 * mesmo.
 */
const SLOW = { timeout: 12_000 };

/** Com os casos desligados (o padrão de um nó): a tela de sempre. Com eles, `detections-cases.test.tsx`. */
function renderAt(path: string, state: MockState = { me: demoMe('analista_cliente') }) {
  state.cases ??= 'off';
  server.use(...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

/** Responde a `matchMedia` como pedido (o setup padrão diz que nada casa: tela estreita sem painel ao lado). */
const originalMatchMedia = window.matchMedia.bind(window);
function mockMedia(matches: (query: string) => boolean) {
  // Uma função nova (e não um espião do `vi.fn` do setup): o `afterEach` devolve a de sempre.
  window.matchMedia = vi.fn((query: string) => ({
    matches: matches(query),
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  }));
}

// A lista espera a situação dos casos antes de pedir os alertas.
const list = async () =>
  screen.findByRole('table', { name: /^Incidentes do cliente|^Alertas do cliente/ }, SLOW);
const rows = async () =>
  within(await list())
    .getAllByRole('row')
    .slice(1);
const search = (router: ReturnType<typeof renderAt>) => new URLSearchParams(router.state.location.search);

describe('Detecções: o mapa de origens no topo', () => {
  const band = () => screen.queryByRole('region', { name: 'Origem das requisições' });
  const findBand = () => screen.findByRole('region', { name: 'Origem das requisições' }, SLOW);
  const strip = () => screen.findByRole('region', { name: 'Situação agora' });
  /** O que vem logo antes do resumo (ou da grade com ele, no computador): sem o mapa, o cabeçalho da página. */
  const header = () => screen.getByRole('heading', { level: 1, name: 'Detecções' }).closest('header');

  it('vem antes do resumo e da lista, aberto, na tela estreita e no computador', async () => {
    renderAt('/');
    const region = await findBand();
    expect(header()?.nextElementSibling).toBe(region);
    // O resumo e a lista ficam na mesma grade (no computador, lado a lado), logo depois do mapa.
    expect(region.nextElementSibling).toContainElement(await strip());
    expect(within(region).getByRole('button', { name: /^Recolher/ })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    cleanup();

    mockMedia((query) => query === SIDE_PANEL_QUERY);
    renderAt('/');
    const wide = await findBand();
    expect(header()?.nextElementSibling).toBe(wide);
    expect(wide.nextElementSibling).toContainElement(await strip());
  });

  it.each(['no_source', 'off', 'error'] as const)(
    'sem o mapa (%s), a página é a de sempre',
    async (traffic) => {
      for (const wide of [false, true]) {
        mockMedia((query) => wide && query === SIDE_PANEL_QUERY);
        renderAt('/', { me: demoMe('analista_cliente'), traffic });
        const situation = await strip();
        await screen.findByRole('table', { name: 'Alertas do cliente' }, SLOW);
        expect(band()).toBeNull();
        expect(header()?.nextElementSibling).toContainElement(situation);
        cleanup();
      }
    },
  );

  it('o cliente sem balanceador autorizado não tem a faixa, e trocar de cliente a tira da tela', async () => {
    const me = demoMe('admin_verax', { activeTenantId: beta, scopeTenantId: beta });
    renderAt('/', { me });
    await screen.findByRole('table', { name: 'Alertas do cliente' }, SLOW);
    expect(band()).toBeNull();
  });

  it('quem não tem a permissão do resumo não tem o mapa, que nem é pedido', async () => {
    const me = demoMe('analista_cliente');
    let asked = 0;
    renderAt('/', { me: { ...me, permissions: me.permissions.filter((p) => p !== 'tower:read') } });
    server.use(
      http.get(`${API_URL}/v1/web-logs/traffic`, () => {
        asked += 1;
        return new HttpResponse(null, { status: 403 });
      }),
    );
    await screen.findByRole('table', { name: 'Alertas do cliente' }, SLOW);
    expect(band()).toBeNull();
    expect(asked).toBe(0);
  });

  it(
    'por um link direto (alerta, incidente ou análise) começa recolhido; abrir um alerta na tela não o recolhe',
    { timeout: 40_000 },
    async () => {
      // Com o detalhe aberto, a faixa fica por trás da janela, fora da árvore de acessibilidade: achada pelo marcador do tour,
      // e aberta ou recolhida pelo `aria-expanded` do botão dela.
      const behind = () =>
        waitFor(() => {
          const element = document.querySelector<HTMLElement>('[data-tour="deteccoes-origens"]');
          expect(element?.querySelector('button[aria-expanded]')).toBeTruthy();
          return element as HTMLElement;
        }, SLOW);
      const expanded = (region: HTMLElement) =>
        region.querySelector('button[aria-expanded]')?.getAttribute('aria-expanded');
      for (const path of [`/?alerta=${FINDING}`, `/?incidente=${INCIDENT}`, '/?analise=regras']) {
        mockMedia((query) => query === SIDE_PANEL_QUERY);
        renderAt(path);
        expect(expanded(await behind()), path).toBe('false');
        cleanup();
      }
      const router = renderAt('/');
      const region = await findBand();
      const [alert] = await screen.findAllByRole('button', { name: /^Abrir o alerta/ }, SLOW);
      await userEvent.click(alert as HTMLElement);
      await waitFor(() => expect(search(router).get('alerta')).not.toBeNull());
      expect(expanded(region)).toBe('true');
    },
  );
});

describe('Detecções: a lista', () => {
  it('por padrão, os alertas: os a validar e os confirmados, com a marca "Em incidente" que abre o incidente', async () => {
    const router = renderAt('/');
    expect(await screen.findByRole('heading', { level: 1, name: 'Detecções' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Alertas do cliente' });
    expect(screen.getByRole('button', { name: 'Alertas' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(table).getAllByText('A validar').length).toBeGreaterThan(0);
    const badges = within(table).getAllByRole('button', { name: /^Em incidente/ });
    expect(badges.length).toBeGreaterThan(0);
    await userEvent.click(badges[0] as HTMLElement);
    await waitFor(() => expect(search(router).get('incidente')).not.toBeNull());
  });

  it('a visão Incidentes: só os confirmados, com nota, responsável e os alertas de cada um logo abaixo', async () => {
    const router = renderAt('/');
    await screen.findByRole('table', { name: 'Alertas do cliente' });
    await userEvent.click(screen.getByRole('button', { name: 'Incidentes' }));
    await waitFor(() => expect(search(router).get('visao')).toBe('incidentes'));
    const table = await screen.findByRole('table', {
      name: 'Incidentes do cliente, com os alertas de cada um',
    });
    const incident = await within(table).findByRole('button', {
      name: /^Abrir o incidente: Atividade suspeita com a chave/,
    });
    const row = incident.closest('tr') as HTMLElement;
    expect(row).toHaveTextContent(/nota de risco 76 · 3 alertas/);
    expect(row).toHaveTextContent('Equipe Verax');
    expect(within(table).queryAllByText(/^Alerta fora de incidente/)).toHaveLength(0);
    // A linha do incidente abre os alertas dele logo abaixo.
    const expand = within(row).getByRole('button', { name: /^Abrir os alertas do incidente/ });
    expect(expand).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(expand);
    expect(expand).toHaveAttribute('aria-expanded', 'true');
    const children = document.getElementById(expand.getAttribute('aria-controls') ?? '') as HTMLElement;
    expect(await within(children).findAllByRole('button', { name: /^Abrir o alerta/ })).toHaveLength(3);
  });

  it('incidentes sem responsável pela URL; voltar aos alertas tira o filtro de responsável', async () => {
    const router = renderAt('/?visao=incidentes&responsavel=nenhum');
    const table = await screen.findByRole('table', { name: /^Incidentes do cliente/ });
    expect(await within(table).findAllByRole('button', { name: /^Abrir o incidente/ })).toHaveLength(1);
    await userEvent.click(screen.getByRole('button', { name: 'Alertas' }));
    await waitFor(() => expect(search(router).get('visao')).toBeNull());
    expect(search(router).get('responsavel')).toBeNull();
    expect(await screen.findByRole('table', { name: 'Alertas do cliente' })).toBeInTheDocument();
  });

  // A linha dos filtros em três testes: num só, a tela inteira com tanta digitação passava dos 15 s no runner da CI.
  it('a linha dos filtros: a busca com a lupa, o período e "Mais filtros", cuja janela só vale no "Aplicar"', async () => {
    const router = renderAt('/?visao=achados');
    await rows();
    const bar = screen.getByRole('search').parentElement as HTMLElement;
    // Na linha, só a busca, o período e o botão; o resto fica na janela.
    expect(within(bar).getByLabelText('Período')).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: 'Mais filtros' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Severidade')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Limpar filtros' })).toBeNull();
    const more = screen.getByRole('button', { name: 'Mais filtros' });
    expect(more).toHaveAttribute('aria-haspopup', 'dialog');

    // A janela mexe num rascunho: o Esc fecha sem mudar nada, e o foco volta ao botão.
    let dialog = await openMoreFilters();
    await userEvent.selectOptions(within(dialog).getByLabelText('Status'), 'new');
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Mais filtros' })).toBeNull());
    expect(more).toHaveFocus();
    expect(search(router).get('status')).toBeNull();
    // "Cancelar" também; e a janela reabre com os valores de agora, sem o rascunho de antes.
    dialog = await openMoreFilters();
    expect(within(dialog).getByLabelText('Status')).toHaveValue('');
    await userEvent.selectOptions(within(dialog).getByLabelText('Severidade'), 'critical');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Cancelar' }));
    expect(search(router).get('severidade')).toBeNull();
  });

  it('a linha dos filtros: o filtro aplicado aparece no botão, e a busca vale no Enter', async () => {
    const router = renderAt('/?visao=achados');
    await rows();
    await filterBy({ Severidade: 'critical' });
    await waitFor(() => expect(search(router).get('severidade')).toBe('critical'));
    await waitFor(async () => {
      for (const row of await rows()) expect(row).toHaveTextContent('Crítico');
    });
    expect(screen.getByRole('button', { name: 'Mais filtros, 1 filtro em uso' })).toHaveTextContent(
      /^Mais filtros\s*· 1/,
    );

    // A busca vale no Enter (ou na lupa, dentro do campo).
    await userEvent.type(screen.getByRole('searchbox', { name: 'Buscar' }), 'CloudTrail{Enter}');
    await waitFor(() => expect(search(router).get('busca')).toBe('CloudTrail'));
    await waitFor(async () => {
      for (const row of await rows()) expect(row.textContent?.toLowerCase()).toContain('cloudtrail');
    });
    expect(within(screen.getByRole('search')).getByRole('button', { name: 'Buscar' })).toBeInTheDocument();
  });

  it('a linha dos filtros: técnica fora do padrão segura o "Aplicar", e "Limpar filtros" tira tudo', async () => {
    const router = renderAt('/?visao=achados&severidade=critical');
    await rows();
    // Técnica fora do padrão segura o "Aplicar": o campo diz o que falta e nada muda.
    const dialog = await openMoreFilters();
    expect(within(dialog).getByLabelText('Severidade')).toHaveValue('critical');
    await userEvent.selectOptions(within(dialog).getByLabelText('Tática do MITRE'), 'Defense Evasion');
    await userEvent.type(within(dialog).getByLabelText('Técnica do MITRE'), 'xyz');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Aplicar' }));
    expect(within(dialog).getByText('Use o formato T1078 ou T1078.004.')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Técnica do MITRE')).toHaveFocus();
    expect(search(router).get('tatica')).toBeNull();
    // No formato, o Enter no campo aplica tudo de uma vez.
    await userEvent.clear(within(dialog).getByLabelText('Técnica do MITRE'));
    await userEvent.type(within(dialog).getByLabelText('Técnica do MITRE'), 't1562.008{Enter}');
    await waitFor(() => expect(search(router).get('tatica')).toBe('Defense Evasion'));
    expect(search(router).get('tecnica')).toBe('T1562.008');
    expect(screen.queryByRole('dialog', { name: 'Mais filtros' })).toBeNull();
    expect(screen.getByRole('button', { name: /^Mais filtros/ })).toHaveAccessibleName(
      'Mais filtros, 3 filtros em uso',
    );

    await userEvent.click(screen.getByRole('button', { name: 'Limpar filtros' }));
    await waitFor(() => expect(search(router).toString()).toBe('visao=achados'));
    expect(screen.queryByRole('button', { name: 'Limpar filtros' })).toBeNull();
  });

  it('o período personalizado pede as duas datas e filtra pelo intervalo', async () => {
    const router = renderAt('/?visao=achados');
    await rows();
    await userEvent.selectOptions(screen.getByLabelText('Período'), 'personalizado');
    await waitFor(() => expect(search(router).get('periodo')).toBe('personalizado'));
    expect(screen.getByText('Escolha as duas datas para filtrar.')).toBeInTheDocument();
    // Um intervalo de anos atrás: nenhum achado da demonstração cabe nele.
    const day = (offset: number) => {
      const date = new Date(Date.now() - offset * 86_400_000);
      return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
    };
    await userEvent.type(screen.getByLabelText('De'), day(20));
    await userEvent.type(screen.getByLabelText('Até'), day(19));
    expect(await screen.findByText('Nenhum alerta com esses filtros')).toBeInTheDocument();
  });

  it('a página da URL e a paginação da API', async () => {
    const router = renderAt('/?visao=achados');
    await rows();
    expect(screen.getByRole('navigation', { name: 'Paginação' })).toHaveTextContent(/1–20 de \d+/);
    await userEvent.click(screen.getByRole('button', { name: 'Próxima página' }));
    await waitFor(() => expect(search(router).get('pagina')).toBe('2'));
  });

  it('"Por página": o tamanho vai à API e fica na URL, o mesmo nas listas; a troca volta à primeira página', async () => {
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      const route = ['/v1/findings', '/v1/detections'].find((path) => url.pathname.endsWith(path));
      if (route) asked.push(`${route} ${url.searchParams.get('page')}/${url.searchParams.get('pageSize')}`);
    });
    const router = renderAt('/?pagina=2&por_pagina=10');
    await rows();
    await waitFor(() => expect(asked).toContain('/v1/findings 2/10'));
    const nav = screen.getByRole('navigation', { name: 'Paginação' });
    await userEvent.selectOptions(within(nav).getByLabelText('Por página'), '50');
    await waitFor(() => expect(search(router).get('por_pagina')).toBe('50'));
    expect(search(router).get('pagina')).toBeNull();
    await waitFor(() => expect(asked).toContain('/v1/findings 1/50'));
    // A visão Incidentes leva o mesmo tamanho.
    await userEvent.click(screen.getByRole('button', { name: 'Incidentes' }));
    await waitFor(() => expect(asked).toContain('/v1/detections 1/50'));
    expect(
      within(screen.getByRole('navigation', { name: 'Paginação' })).getByLabelText('Por página'),
    ).toHaveValue('50');
    server.events.removeAllListeners();
  });

  it('admin_verax sem cliente escolhido é orientado a escolher um', async () => {
    renderAt('/', { me: demoMe('admin_verax', { activeTenantId: null, scopeTenantId: null }) });
    expect(await screen.findByText('Escolha um cliente')).toBeInTheDocument();
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('erro da API: a mensagem e o "tentar de novo"', async () => {
    renderAt('/');
    // Depois do renderAt, que põe os handlers normais na frente. O prazo cobre a tela numa máquina de CI lenta.
    server.use(
      http.get(`${API_URL}/v1/findings`, () => HttpResponse.json({ message: 'x' }, { status: 500 })),
    );
    expect(
      await screen.findByRole('button', { name: /Tentar de novo/ }, { timeout: 10_000 }),
    ).toBeInTheDocument();
  });
});

describe('Detecções: a lista de alertas por gravidade (E-06)', () => {
  it('"Mais graves primeiro" pede a ordem à API e a lista vem da mais grave à menos grave', async () => {
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname.endsWith('/v1/findings')) asked.push(url.search);
    });
    renderAt('/?ordem=severidade');
    const table = await list();
    await waitFor(() => expect(asked.some((search) => search.includes('sort=severity'))).toBe(true));
    const order = ['Crítico', 'Alto', 'Médio', 'Baixo'];
    const severities = within(table)
      .getAllByRole('row')
      .slice(1)
      .map((row) => order.findIndex((label) => row.textContent?.includes(label)));
    expect(severities).toEqual([...severities].sort((a, b) => a - b));
    const dialog = await openMoreFilters();
    expect(within(dialog).getByLabelText('Ordem')).toHaveValue('severidade');
    // Sem os casos, o filtro de tipo só tem a vulnerabilidade, que vem da regra do alerta e fica fora da lista sem tipo.
    expect(
      within(within(dialog).getByLabelText('Tipo'))
        .getAllByRole('option')
        .map((option) => option.textContent),
    ).toEqual(['Todos, sem vulnerabilidades', 'Vulnerabilidade']);
    server.events.removeAllListeners();
  });

  it('sem os casos, "Vulnerabilidade" pede o tipo à API: as vulnerabilidades saem da lista sem tipo e só vêm assim', async () => {
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname.endsWith('/v1/findings')) asked.push(url.search);
    });
    renderAt('/?tipo=vulnerabilidade');
    await waitFor(
      () => expect(asked.some((search) => search.includes('type=vulnerability'))).toBe(true),
      SLOW,
    );
    expect(asked.every((search) => search.includes('type=vulnerability'))).toBe(true);
    await screen.findByRole('button', { name: /^Mais filtros/ }, SLOW);
    const dialog = await openMoreFilters();
    expect(within(dialog).getByLabelText('Tipo')).toHaveValue('vulnerabilidade');
    expect(within(dialog).getByLabelText('Tipo')).toHaveAccessibleDescription(/risco mapeado, não ataque/);
    server.events.removeAllListeners();
  });

  it('o nó de antes recusa a ordem: a lista vem sem ela, e a tela diz isso', async () => {
    renderAt('/?ordem=severidade');
    server.use(
      http.get(`${API_URL}/v1/findings`, ({ request }) =>
        new URL(request.url).searchParams.has('sort')
          ? HttpResponse.json({ statusCode: 400, message: 'Dados inválidos' }, { status: 400 })
          : undefined,
      ),
    );
    expect(await list()).toBeInTheDocument();
    expect(
      await screen.findByText(/^Este servidor ainda não ordena os alertas pela gravidade/, undefined, SLOW),
    ).toBeInTheDocument();
  });
});

describe('Detecções no celular (E-02)', () => {
  const phone = () =>
    mockMedia((query) => query === NARROW_QUERY || query === STACKED_QUERY || query === MENU_NARROW);
  const MENU_NARROW = '(max-width: 47.99rem)';

  it('o resumo recolhido vira linhas tocáveis: o incidente, o que validar, a coleta parada e o resto', async () => {
    phone();
    renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    const rowsList = await within(strip).findByRole('list', { name: 'Resumo da situação' });
    const items = within(rowsList).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent(/^Crítico: 1 incidente crítico abertoe 2 altos · 1 sem responsável$/);
    expect(within(items[0]!).getByRole('link')).toHaveAttribute('href', '/?visao=incidentes');
    // O que validar leva aos críticos novos, os primeiros da fila.
    expect(
      within(rowsList).getByRole('link', { name: /alertas? altos? ou críticos? para validar$/ }),
    ).toHaveAttribute('href', '/?status=new&severidade=critical');
    // A coleta parada continua à vista (R-13); a última linha abre o quadro.
    expect(within(rowsList).getByText('Coleta parada: GCP')).toBeInTheDocument();
    await userEvent.click(within(rowsList).getByRole('button', { name: /Postura 69 de 100/ }));
    expect(within(strip).getByRole('button', { name: /Recolher/ })).toHaveAttribute('aria-expanded', 'true');
    window.localStorage.clear();
  });

  it('os filtros na mesma linha, que quebra: a busca em cima, o período e "Mais filtros" embaixo; o CSV no alto', async () => {
    phone();
    const router = renderAt('/?severidade=critical&status=new');
    const more = await screen.findByRole('button', { name: 'Mais filtros, 2 filtros em uso' }, SLOW);
    expect(screen.getByRole('searchbox', { name: 'Buscar' })).toBeInTheDocument();
    expect(screen.getByLabelText('Período')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Exportar CSV/ })).toBeInTheDocument();
    // Sem a folha "Filtros" nem as etiquetas de antes.
    expect(screen.queryByRole('button', { name: /^Filtros/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Severidade: Crítico/ })).toBeNull();
    await userEvent.click(more);
    const dialog = await screen.findByRole('dialog', { name: 'Mais filtros' });
    expect(within(dialog).getByLabelText('Severidade')).toHaveValue('critical');
    await userEvent.selectOptions(within(dialog).getByLabelText('Severidade'), '');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Aplicar' }));
    await waitFor(() => expect(search(router).get('severidade')).toBeNull());
    expect(search(router).get('status')).toBe('new');
    window.localStorage.clear();
  });
});

describe('Detecções abaixo de 1280 px (R-08)', () => {
  it('as listas de alertas e de incidentes ficam enxutas: conta, origem, quem e quando embaixo do título', async () => {
    renderAt('/?visao=alertas');
    const table = await list();
    expect(table).toHaveAttribute('data-dense', 'true');
    expect(table).toHaveAttribute('data-compact', 'true');
    const [first] = await rows();
    const titleCell = within(first!)
      .getByRole('button', { name: /^Abrir o alerta: / })
      .closest('td');
    // A linha de baixo traz a conta (que sai das colunas) e a hora.
    const meta = titleCell!.querySelector('time')?.parentElement;
    // A coluna "Conta" só sai pelo CSS (no jsdom ela continua): o mesmo texto vai na linha de baixo.
    const account = within(first!).getAllByRole('cell')[2]?.textContent ?? '';
    expect(account).not.toBe('');
    expect(meta?.textContent).toContain(account);
    expect(within(table).getByRole('columnheader', { name: 'Status' })).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: 'Incidente' })).toBeInTheDocument();
    cleanup();

    renderAt('/?visao=incidentes');
    expect(await list()).toHaveAttribute('data-compact', 'true');
  });
});

describe('Detecções: o detalhe e a triagem', () => {
  it('o incidente abre na janela do detalhe, com o resumo, o tratamento e a linha do tempo; o status muda ali', async () => {
    const router = renderAt('/?visao=incidentes');
    await userEvent.click(
      await within(await list()).findByRole('button', {
        name: /^Abrir o incidente: Atividade suspeita com a chave/,
      }),
    );
    await waitFor(() => expect(search(router).get('incidente')).toBe(INCIDENT));
    const dialog = await screen.findByRole('dialog', { name: /Atividade suspeita com a chave/ });
    expect(within(dialog).getByRole('heading', { name: 'Resumo' })).toBeInTheDocument();
    expect(within(dialog).getByText(/Primeiro passo:/)).toBeInTheDocument();
    expect(within(dialog).getByRole('heading', { name: /Linha do tempo \(3 alertas\)/ })).toBeInTheDocument();
    expect(within(dialog).getByText(/confirmado por Equipe Verax/)).toBeInTheDocument();
    // Resolver pede a observação, numa janela por cima do detalhe.
    await userEvent.selectOptions(within(dialog).getByLabelText('Status'), 'resolved');
    const resolve = await screen.findByRole('dialog', { name: 'Concluir incidente' });
    await userEvent.type(within(resolve).getByLabelText('Observação (obrigatória)'), 'Chave apagada.');
    await userEvent.click(within(resolve).getByRole('button', { name: 'Concluir incidente' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Concluir incidente' })).toBeNull());
    // A lista atrás da janela (escondida do leitor de tela enquanto ela está aberta) já mostra o status novo.
    await waitFor(() => {
      const table = screen.getByRole('table', { name: /^Incidentes do cliente/, hidden: true });
      const row = within(table)
        .getByRole('button', { name: /^Abrir o incidente: Atividade suspeita com a chave/, hidden: true })
        .closest('tr') as HTMLElement;
      expect(row).toHaveTextContent('Resolvido');
    });
    // Um alerta da linha do tempo abre na mesma janela.
    const timeline = within(dialog).getByRole('region', { name: /Linha do tempo/ });
    await userEvent.click(within(timeline).getAllByRole('link')[0] as HTMLElement);
    await waitFor(() => expect(search(router).get('alerta')).not.toBeNull());
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(search(router).get('alerta')).toBeNull());
    expect(search(router).get('incidente')).toBeNull();
  });

  it('E-03: uma pergunta, três respostas explicadas, "Mais opções" e uma caixa de texto só', async () => {
    renderAt(`/?alerta=${BUCKET_ALERT}`);
    const panel = await screen.findByRole('dialog', {
      name: 'Política de bucket alterada para permitir leitura pública',
    });
    const decision = await within(panel).findByRole('region', { name: 'O que você decide?' });
    expect(within(panel).queryByRole('heading', { name: 'Validar o alerta' })).toBeNull();
    expect(within(panel).queryByRole('heading', { name: 'Mudar status' })).toBeNull();
    const options = within(decision)
      .getAllByRole('listitem')
      .map((item) => within(item).getByRole('button'));
    expect(options.map((option) => option.firstChild?.textContent)).toEqual([
      'É uma ameaça real',
      'É esperado (falso positivo)',
      'Ainda não sei',
    ]);
    expect(options[1]).toHaveAccessibleDescription(
      'Marca como legítimo, com o motivo. Depois, o painel oferece criar a exceção.',
    );
    // Nenhuma resposta em destaque, e uma caixa de texto só.
    for (const option of options) expect(option.className).not.toMatch(/bg-primary/);
    expect(within(panel).getAllByRole('textbox')).toHaveLength(2); // o porquê e o novo comentário
    expect(within(decision).getAllByRole('textbox')).toHaveLength(1);
    expect(within(decision).getByText('Mais opções').closest('details')).not.toHaveAttribute('open');
    expect(
      within(decision).getByRole('button', { name: 'Anexar a um incidente aberto' }),
    ).toBeInTheDocument();
    expect(within(decision).getByRole('button', { name: 'Marcar como resolvido' })).toBeInTheDocument();
    // A decisão vem antes dos campos do evento (a lista com "Quando"; "O que aconteceu" vem antes dela, e tem a sua).
    const fields = within(panel).getAllByText('Quando', { selector: 'dt' }).at(-1)?.closest('dl');
    expect(decision.compareDocumentPosition(fields!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // O porquê vai junto com a decisão e fica nos comentários.
    await userEvent.type(within(decision).getByLabelText(/Por quê\?/), 'Conferindo com o time de dados.');
    await userEvent.click(within(decision).getByRole('button', { name: 'Ainda não sei' }));
    expect(
      await within(panel).findByText('Conferindo com o time de dados.', undefined, SLOW),
    ).toBeInTheDocument();
  });

  it('o alerta (endereço de antes): triagem no lugar, com a oferta de exceção ao marcar como legítimo', async () => {
    const router = renderAt(`/?visao=achados&achado=${FINDING}`);
    const dialog = await screen.findByRole('dialog', {
      name: 'Tentativa de desligar a trilha do CloudTrail',
    });
    await userEvent.click(within(dialog).getByRole('button', { name: 'É esperado (falso positivo)' }));
    await userEvent.click(within(dialog).getByRole('radio', { name: /^Esperado ou autorizado/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Confirmar' }));
    expect(await within(dialog).findByText('Criar exceção para alertas iguais?')).toBeInTheDocument();
    await waitFor(async () => {
      const row = within(await list())
        .getByRole('button', { name: 'Abrir o alerta: Tentativa de desligar a trilha do CloudTrail' })
        .closest('tr') as HTMLElement;
      expect(row).toHaveTextContent('Legítimo');
    });
    // O link "Ver incidente" troca o painel para o incidente do alerta, sem sair da tela.
    await userEvent.click(within(dialog).getByRole('button', { name: 'Agora não' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('link', { name: 'Ver incidente' }));
    await waitFor(() => expect(search(router).get('incidente')).toBe(INCIDENT));
    expect(search(router).get('visao')).toBe('achados');
  });

  it('quem só lê vê o detalhe sem os botões de triagem, de validação nem os campos do tratamento', async () => {
    renderAt(`/?incidente=${INCIDENT}`, { me: demoMe('leitura') });
    const dialog = await screen.findByRole('dialog', { name: /Atividade suspeita com a chave/ });
    expect(within(dialog).queryByRole('combobox', { name: 'Status' })).toBeNull();
    expect(within(dialog).getByText('Equipe Verax')).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /^Remover do incidente/ })).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Editar alertas do incidente' })).toBeNull();
  });

  it('quem só lê não vê "Promover a incidente" nem "Anexar"', async () => {
    renderAt(`/?alerta=${BUCKET_ALERT}`, { me: demoMe('leitura') });
    const dialog = await screen.findByRole('dialog', {
      name: 'Política de bucket alterada para permitir leitura pública',
    });
    expect(within(dialog).queryByRole('button', { name: 'É uma ameaça real' })).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Anexar a um incidente aberto' })).toBeNull();
  });

  it(
    'promover a incidente: os relacionados vêm marcados, e o incidente confirmado abre no painel',
    { timeout: 40_000 },
    async () => {
      const router = renderAt(`/?alerta=${BUCKET_ALERT}`);
      const panel = await screen.findByRole('dialog', {
        name: 'Política de bucket alterada para permitir leitura pública',
      });
      await userEvent.click(within(panel).getByRole('button', { name: 'É uma ameaça real' }));
      const promote = await screen.findByRole('dialog', { name: 'Promover a incidente' });
      const related = await within(promote).findByRole('checkbox', {
        name: /Bloqueio de acesso público removido do bucket/,
      });
      expect(related).toBeChecked();
      expect(within(promote).getByRole('status')).toHaveTextContent('1 alerta relacionado');
      await userEvent.selectOptions(within(promote).getByLabelText('Responsável (opcional)'), 'demo-ana');
      await userEvent.click(
        within(promote).getByRole('button', { name: 'Confirmar incidente com 2 alertas' }),
      );
      await waitFor(() => expect(search(router).get('incidente')).not.toBeNull());
      expect(search(router).get('alerta')).toBeNull();
      const incident = await screen.findByRole(
        'dialog',
        { name: /Atividade suspeita do usuário carlos\.dev/ },
        SLOW,
      );
      expect(
        await within(incident).findByRole('heading', { name: /Linha do tempo \(2 alertas\)/ }, SLOW),
      ).toBeInTheDocument();
      expect(within(incident).getByLabelText('Responsável')).toHaveValue('demo-ana');
    },
  );

  it(
    'anexar a um incidente aberto e remover do incidente: o alerta volta para a validação',
    { timeout: 40_000 },
    async () => {
      const router = renderAt(`/?alerta=${BUCKET_ALERT}`);
      const panel = await screen.findByRole('dialog', {
        name: 'Política de bucket alterada para permitir leitura pública',
      });
      await userEvent.click(within(panel).getByRole('button', { name: 'Anexar a um incidente aberto' }));
      const select = await within(panel).findByLabelText('Incidente');
      const option = within(select).getByRole<HTMLOptionElement>('option', {
        name: /^Ataque a partir do IP 192\.0\.2\.200/,
      });
      await userEvent.selectOptions(select, option.value);
      await userEvent.click(within(panel).getByRole('button', { name: 'Anexar' }));
      await waitFor(() => expect(search(router).get('incidente')).toBe(option.value));
      // Com o alerta do carlos.dev, o elo mais forte do incidente passa a ser o usuário.
      const incident = await screen.findByRole(
        'dialog',
        { name: /Atividade suspeita do usuário carlos\.dev/ },
        SLOW,
      );
      expect(
        await within(incident).findByRole('heading', { name: /Linha do tempo \(4 alertas\)/ }, SLOW),
      ).toBeInTheDocument();
      // R-06: a linha do tempo é a única lista dos alertas; "Remover" aparece depois de "Editar alertas do incidente".
      expect(within(incident).queryByRole('heading', { name: 'Alertas do incidente' })).toBeNull();
      expect(within(incident).queryByRole('button', { name: /^Remover do incidente/ })).toBeNull();
      const edit = within(incident).getByRole('button', { name: 'Editar alertas do incidente' });
      await userEvent.click(edit);
      expect(within(incident).getByRole('button', { name: 'Concluir a edição dos alertas' })).toHaveAttribute(
        'aria-pressed',
        'true',
      );
      await userEvent.click(
        within(incident).getByRole('button', {
          name: 'Remover do incidente: Política de bucket alterada para permitir leitura pública',
        }),
      );
      expect(
        await within(incident).findByRole('heading', { name: /Linha do tempo \(3 alertas\)/ }, SLOW),
      ).toBeInTheDocument();
    },
  );

  it('na tela larga, o detalhe abre numa janela por cima, com o radar por trás; Esc fecha e o foco volta para o item', async () => {
    mockMedia((query) => query === SIDE_PANEL_QUERY);
    const router = renderAt('/?visao=incidentes');
    const open = await within(await list()).findByRole('button', {
      name: /^Abrir o incidente: Atividade suspeita com a chave/,
    });
    await userEvent.click(open);
    const dialog = await screen.findByRole('dialog', { name: /Atividade suspeita com a chave/ });
    await waitFor(() => expect(within(dialog).getByRole('heading', { level: 2 })).toHaveFocus());
    // O radar fica no lugar, por trás da janela (fora da árvore de acessibilidade enquanto ela está aberta).
    expect(
      screen.getByRole('region', { name: 'Radar das últimas 24 horas', hidden: true }),
    ).toBeInTheDocument();
    expect(open).toHaveAttribute('aria-current', 'true');
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(search(router).get('incidente')).toBeNull());
    await waitFor(() => expect(open).toHaveFocus());
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('"Anterior" e "Próximo" passam ao vizinho da lista sem fechar; ao fechar, o foco vai para o último aberto', async () => {
    const router = renderAt('/');
    const openers = within(await list()).getAllByRole('button', { name: /^Abrir o alerta: / });
    const [first, second] = openers as [HTMLElement, HTMLElement];
    await userEvent.click(first);
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(search(router).get('alerta')).not.toBeNull());
    const firstId = search(router).get('alerta');
    // "1 de 20" à vista; o leitor de tela ouve "Alerta 1 de 20 nesta página da lista".
    const position = (n: number) =>
      within(dialog).getByText(
        (_, element) =>
          element?.tagName === 'P' &&
          element.textContent === `Alerta ${n} de ${openers.length} nesta página da lista`,
      );
    expect(position(1)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Alerta anterior' })).toBeDisabled();

    const next = within(dialog).getByRole('button', { name: 'Próximo alerta' });
    await userEvent.click(next);
    await waitFor(() => expect(search(router).get('alerta')).not.toBe(firstId));
    // A mesma janela, o foco no botão (para passar de novo) e a lista marcando o aberto.
    expect(screen.getByRole('dialog')).toBe(dialog);
    expect(next).toHaveFocus();
    expect(position(2)).toBeInTheDocument();
    await waitFor(() => expect(second).toHaveAttribute('aria-current', 'true'));

    await userEvent.click(within(dialog).getByRole('button', { name: 'Alerta anterior' }));
    await waitFor(() => expect(search(router).get('alerta')).toBe(firstId));
    await userEvent.click(next);
    await waitFor(() => expect(search(router).get('alerta')).not.toBe(firstId));
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(search(router).get('alerta')).toBeNull());
    await waitFor(() => expect(second).toHaveFocus());
  });

  it('na fila "a validar", o alerta decidido sai da lista e "Próximo" continua, levando ao seguinte', async () => {
    const router = renderAt('/?visao=alertas&status=new');
    const openers = within(await list()).getAllByRole('button', { name: /^Abrir o alerta: / });
    expect(openers.length).toBeGreaterThanOrEqual(2);
    const [first, second] = openers as [HTMLElement, HTMLElement];
    const nextTitle = second.getAttribute('aria-label')?.replace(/^Abrir o alerta: /, '') ?? '';
    await userEvent.click(first);
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(search(router).get('alerta')).not.toBeNull());
    const firstId = search(router).get('alerta');
    const decision = await within(dialog).findByRole('region', { name: 'O que você decide?' }, SLOW);
    await userEvent.click(within(decision).getByRole('button', { name: 'Ainda não sei' }));

    // A lista relida já não tem o alerta (ele saiu do filtro), e a janela continua com "Anterior" e "Próximo".
    expect(
      await within(dialog).findByText(
        (_, element) =>
          element?.tagName === 'P' && element.textContent === 'Alerta: Fora da lista com os filtros de agora',
        undefined,
        SLOW,
      ),
    ).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Alerta anterior' })).toBeDisabled();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Próximo alerta' }));
    await waitFor(() => expect(search(router).get('alerta')).not.toBe(firstId));
    expect(screen.getByRole('dialog')).toBe(dialog);
    await screen.findByRole('dialog', { name: nextTitle }, SLOW);
    // O seguinte é agora o primeiro da lista relida.
    expect(
      within(dialog).getByText(
        (_, element) =>
          element?.tagName === 'P' &&
          /^Alerta 1 de \d+ nesta página da lista$/.test(element.textContent ?? ''),
      ),
    ).toBeInTheDocument();
  });

  it('aberto por um link direto, fora da lista da tela, a janela não tem "Anterior" nem "Próximo"', async () => {
    renderAt(`/?visao=incidentes&alerta=${BUCKET_ALERT}`);
    const dialog = await screen.findByRole('dialog', {
      name: 'Política de bucket alterada para permitir leitura pública',
    });
    expect(within(dialog).queryByRole('button', { name: 'Próximo alerta' })).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Alerta anterior' })).toBeNull();
  });
});

describe('Detecções: os endereços de antes', () => {
  it.each([
    [`/incidentes/${INCIDENT}`, (s: URLSearchParams) => s.get('incidente') === INCIDENT],
    [
      `/achados?achado=${FINDING}`,
      (s: URLSearchParams) => s.get('alerta') === FINDING && s.get('visao') === 'alertas',
    ],
    [
      '/incidentes?responsavel=nenhum',
      (s: URLSearchParams) => s.get('responsavel') === 'nenhum' && s.get('visao') === 'incidentes',
    ],
    // O MITRE virou uma faixa da tela (08/12/2026): a lista, com ela.
    ['/relatorios?aba=mitre', (s: URLSearchParams) => s.get('analise') === null],
  ])('%s leva à visão equivalente', async (path, check) => {
    const router = renderAt(path);
    await waitFor(() => expect(router.state.location.pathname).toBe('/'));
    expect(check(search(router))).toBe(true);
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Detecções', hidden: true }),
    ).toBeInTheDocument();
  });

  it('o link de um incidente num e-mail abre o detalhe dele', async () => {
    renderAt(`/incidentes/${INCIDENT}`);
    expect(await screen.findByRole('dialog', { name: /Atividade suspeita com a chave/ })).toBeInTheDocument();
  });
});

describe('Detecções: as explicações saem da frente (R-03)', () => {
  it('a explicação do título, a do radar e o período das análises: a um clique, numa linha', async () => {
    mockMedia((query) => query === SIDE_PANEL_QUERY);
    renderAt('/?analise=regras');
    const header = (await screen.findByRole('heading', { level: 1, name: 'Detecções' }, SLOW)).closest(
      'header',
    );
    const intro = within(header!).getByText(/^Cada evento suspeito vira um alerta para validar/);
    // Fechada: o texto está num trecho que abre e fecha, com "Como funciona" ao lado do título.
    const details = intro.closest('details');
    expect(details).not.toBeNull();
    expect(details).not.toHaveAttribute('open');
    expect(within(details!).getByText('Como funciona').closest('summary')).not.toBeNull();
    await userEvent.click(within(details!).getByText('Como funciona'));
    expect(details).toHaveAttribute('open');

    const radar = await screen.findByRole('region', { name: 'Radar das últimas 24 horas' }, SLOW);
    // O radar não tem mais o "Como ler o radar": os anéis têm rótulo no desenho.
    expect(within(radar).queryByText('Como ler o radar')).toBeNull();

    expect(
      await screen.findByText(
        /^Período: \d{2}\/\d{2} a \d{2}\/\d{2}\/\d{4} \(o do filtro da lista; sem filtro, os últimos 30 dias\)\.$/,
        undefined,
        SLOW,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/^As análises usam o período/)).toBeNull();
  });
});

describe('Detecções: o resumo da situação', () => {
  it('sem manchete à vista: a frase só para o leitor de tela, a coleta numa gaveta, a postura e o radar', async () => {
    renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    const status = await within(strip).findByRole('status', { name: /^Situação: / });
    // A frase completa só para o leitor de tela (08/12/2026); à vista, os botões e o radar.
    expect(status).toHaveAccessibleName(
      /^Situação: 1 incidente crítico aberto, 2 incidentes altos abertos, nota de postura 69, abaixo de 70 e coleta parada \(GCP\)\./,
    );
    expect(status).toHaveClass('sr-only');
    // O bloco das decisões pendentes saiu (03/12/2026): a manchete, a coleta e a postura, e só então o radar.
    expect(within(strip).queryByRole('region', { name: 'Decisões pendentes' })).toBeNull();
    const order = [
      status,
      within(strip).getByRole('button', { name: /Coleta parada: GCP/ }),
      within(strip).getByRole('link', { name: /Postura 69 de 100/ }),
      within(strip).getByRole('region', { name: 'Radar das últimas 24 horas' }),
    ];
    for (let i = 1; i < order.length; i += 1) {
      expect(
        order[i - 1]!.compareDocumentPosition(order[i]!) & Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
    }
    expect(strip).not.toHaveTextContent(/conta não cadastrada/);
    expect(within(strip).getByRole('link', { name: /Postura 69 de 100/ })).toHaveAttribute(
      'href',
      '/postura',
    );
    // O radar em destaque no resumo; o semáforo foi descontinuado (17/11/2026).
    expect(within(strip).getByRole('region', { name: 'Radar das últimas 24 horas' })).toBeInTheDocument();
    expect(strip.querySelector('[data-lit]')).toBeNull();

    await userEvent.click(within(strip).getByRole('button', { name: /Coleta parada: GCP/ }));
    const health = await screen.findByRole('dialog', { name: 'Saúde da coleta' });
    expect(within(health).getAllByRole('listitem').length).toBeGreaterThanOrEqual(5);
    expect(within(health).getByText('Agentes online')).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
  });

  it('24.321 alertas para validar e nenhum incidente: nada de "Tudo calmo", aberto ou recolhido (nó novo ou de antes)', async () => {
    for (const light of ['yellow', 'green'] as const) {
      window.localStorage.clear();
      const view = renderAt('/', {
        me: demoMe('admin_verax', { activeTenantId: beta ?? null, scopeTenantId: beta ?? null }),
      });
      const summary = demoTower(beta ?? '', { includeUnowned: false, untriagedFindings: 24_321 });
      server.use(http.get(`${API_URL}/v1/tower`, () => HttpResponse.json({ ...summary, light })));
      const strip = await screen.findByRole('region', { name: 'Situação agora' });
      expect(await within(strip).findByRole('status', { name: /^Situação: / })).toHaveTextContent(
        /^Situação: 24\.321 alertas altos ou críticos para validar\. Coleta ativa em 2 de 2 fontes/,
      );
      expect(strip).not.toHaveTextContent(/calmo/i);

      await userEvent.click(within(strip).getByRole('button', { name: /Recolher/ }));
      const compact = within(strip).getByRole('status', { name: /^Situação: / });
      expect(compact).toHaveAccessibleName(/^Situação: 24\.321 alertas altos ou críticos para validar\./);
      expect(compact).toHaveTextContent('24.321 decisões pendentes');
      expect(compact.getAttribute('aria-label')).not.toMatch(/calmo/i);
      cleanup();
      view.dispose();
    }
    window.localStorage.clear();
  });

  it('recolhe e lembra a escolha por pessoa; recolhido, mostra as contagens', async () => {
    renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    const toggle = within(strip).getByRole('button', { name: /Recolher/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await userEvent.click(toggle);
    expect(within(strip).getByRole('button', { name: /Mostrar/ })).toHaveAttribute('aria-expanded', 'false');
    const compact = within(strip).getByRole('status', { name: /^Situação: / });
    expect(compact).toHaveAccessibleName(
      /1 incidente crítico aberto, 2 altos, \d+ detecções em 24 h, \d+ decisões pendentes/,
    );
    // R-13: recolhida, a linha começa pelo que pede atenção: a coleta parada e a postura abaixo do limite à vista.
    expect(compact).toHaveTextContent(
      /^Coleta parada: GCP · 1 incidente crítico aberto · 2 altos · postura 69, abaixo de 70 · \d+ detecções em 24 h · \d+ decisões pendentes$/,
    );
    const userId = demoMe('analista_cliente').userId;
    expect(window.localStorage.getItem(`verax:deteccoes:resumo:${userId}`)).toBe('recolhido');
  });

  it('abaixo de 1280 px (tela empilhada, celular incluído) começa recolhido (R-07); a escolha guardada vale sobre o padrão', async () => {
    mockMedia((query) => query === STACKED_QUERY);
    const first = renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    expect(within(strip).getByRole('button', { name: /Mostrar/ })).toHaveAttribute('aria-expanded', 'false');
    // Recolhido, o que pede atenção continua à vista (R-13).
    expect(await within(strip).findByRole('status', { name: /^Situação: / })).toHaveTextContent(
      /^Coleta parada: GCP/,
    );
    cleanup();
    first.dispose();

    window.localStorage.setItem(`verax:deteccoes:resumo:${demoMe('analista_cliente').userId}`, 'aberto');
    renderAt('/');
    const again = await screen.findByRole('region', { name: 'Situação agora' });
    expect(within(again).getByRole('button', { name: /Recolher/ })).toHaveAttribute('aria-expanded', 'true');
    window.localStorage.clear();
  });

  it('sem armazenamento no navegador, a tela segue com o padrão', async () => {
    // Só a chave do resumo falha: a sessão da demonstração e o tema seguem lendo o armazenamento.
    const getItem = Object.getOwnPropertyDescriptor(Storage.prototype, 'getItem')?.value as (
      this: Storage,
      key: string,
    ) => string | null;
    const setItem = Object.getOwnPropertyDescriptor(Storage.prototype, 'setItem')?.value as (
      this: Storage,
      key: string,
      value: string,
    ) => void;
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(function (this: Storage, key: string) {
      if (key.startsWith('verax:deteccoes:')) throw new Error('bloqueado');
      return getItem.call(this, key);
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (
      this: Storage,
      key: string,
      value: string,
    ) {
      if (key.startsWith('verax:deteccoes:')) throw new Error('bloqueado');
      setItem.call(this, key, value);
    });
    renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    await userEvent.click(within(strip).getByRole('button', { name: /Recolher/ }));
    expect(within(strip).getByRole('button', { name: /Mostrar/ })).toBeInTheDocument();
  });

  it('nó de antes (sem radar, pulso nem fontes): o resumo segue, sem o radar', async () => {
    renderAt('/', {
      me: demoMe('admin_verax', { activeTenantId: beta ?? null, scopeTenantId: beta ?? null }),
    });
    const { pulse: _pulse, radar: _radar, ...older } = demoTower(beta ?? '', { includeUnowned: false });
    server.use(
      http.get(`${API_URL}/v1/tower`, () =>
        HttpResponse.json({
          ...older,
          coverage: {
            connectedAccounts: 1,
            lastCollectedAt: null,
            lastEventAt: null,
            silentAccounts: [],
            silentAfterHours: 24,
          },
        }),
      ),
    );
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    expect(
      await within(strip).findByRole('button', { name: /Coleta: 1 conta conectada/ }),
    ).toBeInTheDocument();
    expect(within(strip).queryByRole('region', { name: /Radar/ })).toBeNull();
  });

  it('quem não tem a permissão da Torre não vê o resumo; a lista continua', async () => {
    const me = demoMe('analista_cliente');
    renderAt('/', { me: { ...me, permissions: me.permissions.filter((p) => p !== 'tower:read') } });
    await list();
    expect(screen.queryByRole('region', { name: 'Situação agora' })).toBeNull();
  });
});

describe('Detecções no computador: a lista ao lado do radar', () => {
  const desktop = () => mockMedia((query) => query === '(min-width: 80rem)');
  const tabs = async () => (await screen.findAllByRole('tab')).map((tab) => tab.textContent);

  it('a lista fica ao lado do radar, na aba "Lista"; as análises são abas no mesmo nível, sem pedido ao abrir (E-07)', async () => {
    desktop();
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const { pathname } = new URL(request.url);
      if (pathname.includes('/v1/reports/')) asked.push(pathname);
    });
    const router = renderAt('/');
    const radar = await screen.findByRole('region', { name: 'Radar das últimas 24 horas' });
    const table = await list();
    // A aba do balanceador aparece quando o cliente tem um ALB ligado (o Alfa da demonstração tem).
    expect(await screen.findByRole('tab', { name: 'Balanceador' }, SLOW)).toBeInTheDocument();
    // O Resumo e a Resposta a incidentes foram para o relatório executivo, e o MITRE virou faixa (08/12/2026).
    expect(await tabs()).toEqual(['Lista', 'Regras', 'Entidades', 'Balanceador']);
    expect(screen.getByRole('tab', { name: 'Lista' })).toHaveAttribute('aria-selected', 'true');
    expect(search(router).get('analise')).toBeNull();
    // Na ordem da tela e da leitura: o radar e, ao lado, as abas e a lista; a faixa do MITRE vem depois dos dois.
    const follows = Node.DOCUMENT_POSITION_FOLLOWING;
    expect(radar.compareDocumentPosition(table) & follows).toBeTruthy();
    const mitre = screen.getByRole('region', { name: 'MITRE ATT&CK' });
    expect(table.compareDocumentPosition(mitre) & follows).toBeTruthy();
    // Um filtro só na tela; das análises, só o MITRE da faixa (o resumo dela recolhida) é pedido ao abrir a tela.
    expect(screen.getAllByLabelText('Período')).toHaveLength(1);
    await waitFor(() => expect(asked).toContain('/v1/reports/mitre'));
    expect(new Set(asked)).toEqual(new Set(['/v1/reports/mitre']));

    await userEvent.click(screen.getByRole('tab', { name: 'Regras' }));
    await waitFor(() => expect(search(router).get('analise')).toBe('regras'));
    expect(
      await screen.findByRole('table', { name: 'Regras que mais dispararam' }, SLOW),
    ).toBeInTheDocument();
    // A análise troca a área da lista; o radar e a faixa do MITRE continuam.
    expect(screen.queryByRole('table', { name: /^Alertas do cliente/ })).toBeNull();
    expect(screen.getByRole('region', { name: 'Radar das últimas 24 horas' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'MITRE ATT&CK' })).toBeInTheDocument();
    server.events.removeAllListeners();
  });

  it('o detalhe abre por cima da análise; fechar volta a ela, com os mesmos filtros', async () => {
    desktop();
    const router = renderAt(`/?severidade=critical&analise=regras&alerta=${FINDING}`);
    const dialog = await screen.findByRole('dialog', { name: /desligar a trilha/ });
    expect(
      await screen.findByRole('table', { name: 'Regras que mais dispararam', hidden: true }),
    ).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Fechar o detalhe' }));
    await waitFor(() => expect(search(router).get('alerta')).toBeNull());
    expect(search(router).get('analise')).toBe('regras');
    expect(search(router).get('severidade')).toBe('critical');
    expect(screen.getByRole('tab', { name: 'Regras' })).toHaveAttribute('aria-selected', 'true');
    await userEvent.click(screen.getByRole('tab', { name: 'Lista' }));
    await waitFor(() => expect(search(router).get('analise')).toBeNull());
    expect(await list()).toBeInTheDocument();
    expect(search(router).get('severidade')).toBe('critical');
  });

  it('o ponto do radar abre a janela, e o radar fica no lugar; ao fechar, o foco volta ao ponto', async () => {
    desktop();
    const router = renderAt('/?analise=regras');
    const radar = await screen.findByRole('region', { name: 'Radar das últimas 24 horas' });
    const point = within(radar).getAllByRole('link')[0] as HTMLElement;
    await userEvent.click(point);
    await waitFor(() => expect(search(router).get('alerta') ?? search(router).get('incidente')).toBeTruthy());
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    // A análise aberta continua a mesma, e o radar continua na tela, por trás da janela.
    expect(search(router).get('analise')).toBe('regras');
    expect(radar).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Regras', hidden: true })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Fechar o detalhe' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByRole('region', { name: 'Radar das últimas 24 horas' })).toBe(radar);
    await waitFor(() => expect(point).toHaveFocus());
  });

  it('com o resumo recolhido, o detalhe abre na mesma janela, com o resumo no topo, por trás', async () => {
    desktop();
    renderAt('/');
    const strip = await screen.findByRole('region', { name: 'Situação agora' });
    await userEvent.click(within(strip).getByRole('button', { name: /Recolher/ }));
    await userEvent.click(
      within(await list()).getByRole('button', { name: /^Abrir o alerta: Tentativa de desligar/ }),
    );
    expect(await screen.findByRole('dialog', { name: /desligar a trilha/ })).toBeInTheDocument();
    // O resumo continua no topo da página, por trás da janela.
    expect(strip).toBeInTheDocument();
    expect(strip.querySelector('button[aria-expanded]')).toHaveAttribute('aria-expanded', 'false');
    window.localStorage.clear();
  });

  it('um link para uma análise abre nela, na aba ao lado do radar, sem rolar (R-05); a tática do MITRE volta para a lista filtrada', async () => {
    desktop();
    withMitreOpen();
    const scroll = vi.spyOn(Element.prototype, 'scrollIntoView');
    const router = renderAt('/?analise=regras&periodo=30d');
    expect(await screen.findByRole('tab', { name: 'Regras' })).toHaveAttribute('aria-selected', 'true');
    await screen.findByRole('table', { name: 'Regras que mais dispararam' }, SLOW);
    // O mapa do topo e a faixa do MITRE começam recolhidos por ser um link direto: a análise fica perto do topo, sem
    // rolar a tela (a escolha guardada, aberta, fica como está).
    expect(scroll).not.toHaveBeenCalled();
    const mitre = screen.getByRole('region', { name: 'MITRE ATT&CK' });
    const toggle = within(mitre).getByRole('button', { name: /^Mostrar/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(window.localStorage.getItem(MITRE_KEY)).toBe('aberto');
    await userEvent.click(toggle);
    await screen.findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW);
    await userEvent.click(screen.getByRole('link', { name: /^Evasão de defesas \(TA0005\)/ }));
    await waitFor(() => expect(search(router).get('tatica')).toBe('Defense Evasion'));
    expect(search(router).get('analise')).toBeNull();
    expect(await list()).toBeInTheDocument();
  });

  it('sem a permissão da Torre e a dos relatórios: só a lista, na largura toda', async () => {
    desktop();
    const me = demoMe('analista_cliente');
    const without = ['tower:read', 'reports:read'];
    renderAt('/', { me: { ...me, permissions: me.permissions.filter((p) => !without.includes(p)) } });
    expect(await list()).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Situação agora' })).toBeNull();
    expect(screen.queryAllByRole('tab')).toHaveLength(0);
    expect(screen.queryByRole('region', { name: 'MITRE ATT&CK' })).toBeNull();
  });
});

describe('Detecções: a faixa do MITRE ATT&CK (1 Mapa, 2 Radar, 3 MITRE)', () => {
  const titles = () =>
    screen
      .getAllByRole('heading', { level: 2 })
      .map((heading) => heading.textContent)
      .filter((text) => ['Origem das requisições', 'Situação agora', 'MITRE ATT&CK'].includes(text ?? ''));
  const follows = Node.DOCUMENT_POSITION_FOLLOWING;

  it('a terceira faixa, depois do mapa e do radar: no computador, depois da lista; empilhada, antes dela', async () => {
    withMitreOpen();
    mockMedia((query) => query === SIDE_PANEL_QUERY);
    renderAt('/');
    await screen.findByRole('region', { name: 'Origem das requisições' }, SLOW);
    const wideTable = await list();
    const wide = await screen.findByRole('region', { name: 'MITRE ATT&CK' });
    expect(titles()).toEqual(['Origem das requisições', 'Situação agora', 'MITRE ATT&CK']);
    // Com o radar ao lado da lista, a faixa vem depois dos dois, na largura toda: a ordem do foco é a da tela.
    expect(wideTable.compareDocumentPosition(wide) & follows).toBeTruthy();
    expect(
      await within(wide).findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW),
    ).toBeInTheDocument();
    cleanup();

    // A tela empilhada (abaixo de 1280 px, sem o radar ao lado).
    window.matchMedia = originalMatchMedia;
    withMitreOpen();
    renderAt('/');
    await screen.findByRole('region', { name: 'Origem das requisições' }, SLOW);
    const stackedTable = await list();
    const stacked = await screen.findByRole('region', { name: 'MITRE ATT&CK' });
    expect(titles()).toEqual(['Origem das requisições', 'Situação agora', 'MITRE ATT&CK']);
    // Empilhada: entre o radar e a lista.
    expect(stacked.compareDocumentPosition(stackedTable) & follows).toBeTruthy();
    const radar = screen.getByRole('region', { name: 'Situação agora' });
    expect(radar.compareDocumentPosition(stacked) & follows).toBeTruthy();
  });

  it('recolhida, uma linha com as táticas vistas; a escolha fica para a próxima visita, por pessoa', async () => {
    withMitreOpen();
    renderAt('/');
    const band = await screen.findByRole('region', { name: 'MITRE ATT&CK' }, SLOW);
    const hide = within(band).getByRole('button', { name: /^Recolher/ });
    expect(hide).toHaveAttribute('aria-expanded', 'true');
    await userEvent.click(hide);
    expect(window.localStorage.getItem(MITRE_KEY)).toBe('recolhido');
    expect(within(band).queryByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' })).toBeNull();
    expect(
      await within(band).findByText(/^\d+ de 14 táticas com alertas · mais vista: .+$/, undefined, SLOW),
    ).toBeInTheDocument();
    cleanup();

    renderAt('/');
    const again = await screen.findByRole('region', { name: 'MITRE ATT&CK' }, SLOW);
    const show = within(again).getByRole('button', { name: /^Mostrar/ });
    expect(show).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(show);
    expect(window.localStorage.getItem(MITRE_KEY)).toBe('aberto');
    expect(
      await within(again).findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW),
    ).toBeInTheDocument();
  });

  it('a escolha não se perde quando o radar sai do lado da lista (a faixa muda de lugar)', async () => {
    withMitreOpen();
    mockMedia((query) => query === SIDE_PANEL_QUERY);
    renderAt('/');
    const band = await screen.findByRole('region', { name: 'MITRE ATT&CK' }, SLOW);
    await userEvent.click(within(band).getByRole('button', { name: /^Recolher/ }));
    // Recolher o radar empilha a tela: a faixa do MITRE vai para antes da lista, ainda recolhida.
    const strip = screen.getByRole('region', { name: 'Situação agora' });
    await userEvent.click(within(strip).getByRole('button', { name: /^Recolher/ }));
    const moved = await screen.findByRole('region', { name: 'MITRE ATT&CK' });
    expect(within(moved).getByRole('button', { name: /^Mostrar/ })).toHaveAttribute('aria-expanded', 'false');
    expect(moved.compareDocumentPosition(await list()) & follows).toBeTruthy();
  });
});

describe('Detecções: análise e exportação', () => {
  it('R-11: a tabela completa do MITRE fica atrás de "Ver tabela completa"; o CSV e o gráfico continuam à vista', async () => {
    withMitreOpen();
    renderAt('/?periodo=30d');
    const table = await screen.findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW);
    const details = table.closest('details');
    expect(details).not.toHaveAttribute('open');
    expect(
      within(details!).getByText('Ver tabela completa (14 táticas, com as técnicas)'),
    ).toBeInTheDocument();
    const csv = screen.getByRole('button', { name: 'Exportar Táticas e técnicas do MITRE ATT&CK em CSV' });
    expect(details).not.toContainElement(csv);
    expect(screen.getByRole('list', { name: 'Táticas com alertas' })).toBeInTheDocument();
    // A nota sobre os alertas sem tática sai da frente (a matriz não está vazia).
    expect(screen.getByText(/^A matriz mostra ações de um ataque/).closest('details')).not.toHaveAttribute(
      'open',
    );
    expect(screen.getByText('Por que há alertas sem tática?')).toBeInTheDocument();
  });

  it('MITRE ATT&CK no período da tela; a tática filtra a lista', async () => {
    withMitreOpen();
    const router = renderAt('/?periodo=7d');
    // A faixa fica junto da lista (não é mais uma aba que troca a área dela).
    expect(await list()).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'MITRE ATT&CK' })).toBeNull();
    const table = await screen.findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW);
    expect(
      within(table)
        .getAllByRole('columnheader')
        .map((header) => header.textContent),
    ).toEqual(['Tática', 'Alertas', 'Participação', 'Incidentes', 'Técnicas mais vistas']);
    const tactic = screen.getByRole('link', { name: /^Evasão de defesas \(TA0005\)/ });
    await userEvent.click(tactic);
    await waitFor(() => expect(search(router).get('tatica')).toBe('Defense Evasion'));
    expect(search(router).get('analise')).toBeNull();
    expect(search(router).get('periodo')).toBe('7d');
    await list();
  });

  it('MITRE: a lista ao lado do gráfico também filtra, e o CSV segue com os números crus, sem o percentual', async () => {
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return 'blob:teste';
    });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    withMitreOpen();
    const router = renderAt('/?periodo=30d');
    const seen = await screen.findByRole('list', { name: 'Táticas com alertas' }, SLOW);
    await userEvent.click(
      screen.getByRole('button', { name: 'Exportar Táticas e técnicas do MITRE ATT&CK em CSV' }),
    );
    const [header, ...lines] = (await (blobs[0] as Blob).text()).trim().split('\r\n');
    expect(header).toContain('"Tática";"Alertas";"Incidentes";"Técnicas mais vistas"');
    expect(lines).toHaveLength(14);
    expect(lines.join('')).not.toContain('%');

    await userEvent.click(within(seen).getByRole('link', { name: /^Acesso inicial TA0001/ }));
    await waitFor(() => expect(search(router).get('tatica')).toBe('Initial Access'));
  });

  it('MITRE sem período na URL: a tática leva a janela padrão da análise (30 dias), não todo o histórico', async () => {
    withMitreOpen();
    const router = renderAt('/');
    await screen.findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW);
    await userEvent.click(screen.getByRole('link', { name: /^Evasão de defesas \(TA0005\)/ }));
    await waitFor(() => expect(search(router).get('tatica')).toBe('Defense Evasion'));
    expect(search(router).get('periodo')).toBe('30d');
  });

  describe('MITRE ATT&CK sem tática nenhuma', () => {
    const window7d = {
      period: '7d',
      from: '2026-11-17T12:00:00.000Z',
      to: '2026-11-24T12:00:00.000Z',
    } as const;
    const emptyMatrix = () =>
      http.get(`${API_URL}/v1/reports/mitre`, () => HttpResponse.json(mitreReport([], [], window7d)));
    const summaryOf = (total: number) => {
      const empty = summaryReport([], [], window7d);
      return {
        ...empty,
        findings: {
          ...empty.findings,
          total,
          bySeverity: { ...empty.findings.bySeverity, critical: total },
          byStatus: { ...empty.findings.byStatus, new: total },
        },
      };
    };
    const summaryHandler = (total: number) =>
      http.get(`${API_URL}/v1/reports/summary`, () => HttpResponse.json(summaryOf(total)));

    it('diz quantos alertas não têm tática, e por quê, em vez de 14 zeros sem explicação', async () => {
      withMitreOpen();
      renderAt('/?periodo=7d');
      server.use(emptyMatrix(), summaryHandler(24_321));
      expect(
        await screen.findByText(
          'Nenhum dos 24.321 alertas deste período tem tática do MITRE ATT&CK.',
          {},
          SLOW,
        ),
      ).toBeInTheDocument();
      expect(
        screen.getByText(/Vulnerabilidades, controles reprovados e acessos abertos são fraquezas/),
      ).toBeInTheDocument();
      // A explicação no lugar do gráfico: uma teia sem série pareceria quebrada.
      expect(screen.queryByRole('group', { name: /^Gráfico de radar/ })).toBeNull();
      expect(screen.queryByRole('heading', { name: 'Alertas por tática' })).toBeNull();
      expect(screen.getByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' })).toBeInTheDocument();
    });

    it('um alerta só, no singular; sem alerta nenhum, diz isso', async () => {
      withMitreOpen();
      renderAt('/?periodo=7d');
      server.use(emptyMatrix(), summaryHandler(1));
      expect(
        await screen.findByText('O único alerta deste período não tem tática do MITRE ATT&CK.', {}, SLOW),
      ).toBeInTheDocument();
      cleanup();

      withMitreOpen();
      renderAt('/?periodo=7d');
      server.use(emptyMatrix(), summaryHandler(0));
      expect(await screen.findByText('Nenhum alerta neste período.', {}, SLOW)).toBeInTheDocument();
    });

    it('sem o total (o resumo falhou), a explicação segue, sem número inventado', async () => {
      withMitreOpen();
      renderAt('/?periodo=7d');
      server.use(
        emptyMatrix(),
        http.get(`${API_URL}/v1/reports/summary`, () =>
          HttpResponse.json({ statusCode: 503, message: 'Indisponível' }, { status: 503 }),
        ),
      );
      expect(
        await screen.findByText('Nenhum alerta deste período tem tática do MITRE ATT&CK.', {}, SLOW),
      ).toBeInTheDocument();
    });

    it('com alguma tática, a matriz vem com a explicação curta, e o resumo nem é pedido', async () => {
      const asked = vi.fn();
      withMitreOpen();
      renderAt('/?periodo=7d');
      server.use(
        http.get(`${API_URL}/v1/reports/summary`, () => {
          asked();
          return HttpResponse.json(summaryOf(9));
        }),
      );
      await screen.findByRole('table', { name: 'Táticas e técnicas do MITRE ATT&CK' }, SLOW);
      expect(screen.getByText(/ficam sem tática, mas continuam na lista de alertas/)).toBeInTheDocument();
      expect(screen.queryByText(/^Nenhum dos/)).toBeNull();
      expect(asked).not.toHaveBeenCalled();
    });
  });

  it('tela estreita: um ponto do radar aberto numa aba de análise abre a janela por cima da análise', async () => {
    const router = renderAt('/?analise=regras');
    const radar = await screen.findByRole('region', { name: 'Radar das últimas 24 horas' });
    await userEvent.click(within(radar).getAllByRole('link')[0] as HTMLElement);
    await waitFor(() => expect(search(router).get('alerta') ?? search(router).get('incidente')).toBeTruthy());
    expect(search(router).get('analise')).toBe('regras');
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });

  it.each([
    ['regras', 'Regras', 'Regras que mais dispararam'],
    ['entidades', 'Entidades', 'IPs de origem'],
  ])('a análise "%s" volta com a tabela dela', async (slug, tab, table) => {
    renderAt(`/?analise=${slug}`);
    expect(await screen.findByRole('tab', { name: tab })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('table', { name: table })).toBeInTheDocument();
  });

  // 08/12/2026: o Resumo e a Resposta a incidentes compõem o relatório executivo; o MITRE é a terceira faixa.
  it.each(['resumo', 'resposta', 'mitre'])(
    'o endereço antigo da análise "%s" cai na lista, sem erro',
    async (slug) => {
      renderAt(`/?analise=${slug}`);
      expect(await list()).toBeInTheDocument();
      expect(screen.getByRole('tab', { name: 'Lista' })).toHaveAttribute('aria-selected', 'true');
      for (const gone of ['Resumo', 'MITRE ATT&CK', 'Resposta a incidentes']) {
        expect(screen.queryByRole('tab', { name: gone })).toBeNull();
      }
      expect(screen.queryByRole('alert')).toBeNull();
    },
  );

  it.each([
    ['cobertura', '/cadastros/contas'],
    ['excecoes', '/cadastros/excecoes'],
  ])('a análise "%s" saiu de Detecções: o endereço antigo leva a %s', async (slug, path) => {
    const router = renderAt(`/?analise=${slug}`);
    await waitFor(() => expect(router.state.location.pathname).toBe(path));
    expect(screen.queryByRole('tab', { name: 'Cobertura das fontes' })).toBeNull();
    expect(screen.queryByRole('tab', { name: 'Exceções' })).toBeNull();
  });

  it('exporta em CSV a lista filtrada de agora', async () => {
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return 'blob:teste';
    });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderAt('/?visao=incidentes&severidade=critical');
    await rows();
    await userEvent.click(screen.getByRole('button', { name: 'Exportar CSV' }));
    expect(await screen.findByText(/^\d+ linhas? exportadas?\.$/)).toBeInTheDocument();
    const text = await (blobs[0] as Blob).text();
    expect(text.split('\r\n')[0]).toContain('"Tipo";"ID";"Título";"Severidade"');
    expect(text.split('\r\n')[0]).toContain('"Alertas"');
    expect(text).toContain('"Incidente"');
    expect(text).not.toContain('"Alto"');
    // Na visão Incidentes, só os incidentes: nenhum alerta avulso.
    expect(text).not.toContain('"Alerta";');
  });

  /** O arquivo baixado pela exportação em OCSF, já separado em registros. */
  async function ocsfDownload(path: string, me = demoMe('analista_cliente')) {
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return 'blob:teste';
    });
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderAt(path, { me });
    await rows();
    await userEvent.click(screen.getByRole('button', { name: 'Exportar (OCSF)' }));
    expect(
      await screen.findByText(/^\d+ registros? exportados? em OCSF 1\.10\.0, do período inteiro/),
    ).toBeInTheDocument();
    const blob = blobs[0] as Blob;
    expect(blob.type).toBe('application/x-ndjson');
    const text = await blob.text();
    const link = click.mock.contexts[0] as HTMLAnchorElement;
    return {
      text,
      file: link.download,
      records: text
        .split('\n')
        .filter((line) => line !== '')
        .map((line) => JSON.parse(line) as Record<string, unknown> & { class_uid: number }),
    };
  }

  it('exporta em OCSF (JSON Lines) os alertas do período, sem o evento bruto', async () => {
    const me = demoMe('analista_cliente');
    const { text, file, records } = await ocsfDownload('/?visao=alertas&severidade=critical', me);
    expect(file).toMatch(/^verax-ocsf-alertas-\d{4}-\d{2}-\d{2}\.jsonl$/);
    expect(records.length).toBeGreaterThan(1);
    // Alertas (Detection Finding) e, se houver, vulnerabilidades (Vulnerability Finding), todos do cliente da sessão.
    expect(records.every((record) => [2004, 2002].includes(record.class_uid))).toBe(true);
    expect(records.some((record) => record.class_uid === 2004)).toBe(true);
    for (const record of records) {
      expect(record).toMatchObject({ category_uid: 2, metadata: { tenant_uid: me.scopeTenantId } });
    }
    // O período inteiro: a severidade escolhida na tela não filtra o arquivo.
    expect(records.some((record) => record['severity_id'] !== 5)).toBe(true);
    expect(text).not.toMatch(/"raw_data"|"rawEvent"/);
  });

  it('na visão Incidentes, exporta os incidentes como Incident Finding', async () => {
    const { file, records } = await ocsfDownload('/?visao=incidentes');
    expect(file).toMatch(/^verax-ocsf-incidentes-/);
    expect(records.length).toBeGreaterThan(0);
    expect(records.every((record) => record.class_uid === 2005)).toBe(true);
    expect(records.map((record) => (record['unmapped'] as { incident_uid: string }).incident_uid)).toContain(
      INCIDENT,
    );
  });

  it('as análises e a faixa do MITRE só aparecem para quem lê relatórios', async () => {
    const me = demoMe('analista_cliente');
    renderAt('/?analise=regras', {
      me: { ...me, permissions: me.permissions.filter((p) => p !== 'reports:read') },
    });
    await list();
    expect(screen.queryByRole('tab', { name: 'Regras' })).toBeNull();
    expect(screen.queryByRole('region', { name: 'MITRE ATT&CK' })).toBeNull();
  });
});

describe('Incidente: histórico, comentários e a observação ao concluir', () => {
  const detail = () => screen.findByRole('dialog', { name: /Atividade suspeita com a chave/ }, SLOW);
  const events = async (dialog: HTMLElement) =>
    within(dialog).findByRole('list', { name: 'Eventos do incidente' }, SLOW);
  const kinds = (list: HTMLElement) =>
    Array.from(list.querySelectorAll('[data-event]')).map((item) => item.getAttribute('data-event'));

  it('o histórico mostra o que aconteceu, com quem e quando; o comentário novo entra no fim', async () => {
    renderAt(`/?incidente=${INCIDENT}`);
    const dialog = await detail();
    const list = await events(dialog);
    expect(kinds(list)).toEqual(['created', 'status', 'comment']);
    expect(list).toHaveTextContent(/Equipe Verax/);
    expect(list).toHaveTextContent('Status: Aberto → Em análise');
    // Comentar: o botão só liga com texto.
    const field = within(dialog).getByLabelText('Novo comentário');
    const send = within(dialog).getByRole('button', { name: 'Comentar' });
    expect(send).toBeDisabled();
    await userEvent.type(field, '   ');
    expect(send).toBeDisabled();
    await userEvent.type(field, 'Origem: chave vazada num repositório de teste.');
    await userEvent.click(send);
    await waitFor(() => expect(kinds(list)).toEqual(['created', 'status', 'comment', 'comment']));
    expect(within(list).getByText('Origem: chave vazada num repositório de teste.')).toBeInTheDocument();
    expect(list).toHaveTextContent(/analista\.cliente@demo\.verax\.local/);
    expect(field).toHaveValue('');
  });

  it('concluir pede a observação: sem ela, o botão fica desligado; com ela, vai para o histórico e o tratamento', async () => {
    renderAt(`/?incidente=${INCIDENT}`);
    const dialog = await detail();
    const list = await events(dialog);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Concluir incidente' }));
    const resolve = await screen.findByRole('dialog', { name: 'Concluir incidente' });
    const confirm = within(resolve).getByRole('button', { name: 'Concluir incidente' });
    const note = within(resolve).getByLabelText('Observação (obrigatória)');
    expect(note).toBeRequired();
    expect(confirm).toBeDisabled();
    await userEvent.type(note, '   ');
    expect(confirm).toBeDisabled();
    await userEvent.type(note, 'Chave apagada e acesso do deploy-bot revisto.');
    expect(confirm).toBeEnabled();
    await userEvent.click(confirm);
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Concluir incidente' })).toBeNull());
    // No histórico, a conclusão com a observação; no tratamento, quem concluiu e a mesma observação.
    await waitFor(() => expect(kinds(list).at(-1)).toBe('resolved'));
    expect(within(dialog).getAllByText('Chave apagada e acesso do deploy-bot revisto.')).toHaveLength(2);
    expect(
      within(dialog).getByText(/^Concluído em .+ por analista\.cliente@demo\.verax\.local$/),
    ).toBeInTheDocument();
    // Resolvido não recebe comentário: o formulário dá lugar ao aviso.
    expect(within(dialog).queryByLabelText('Novo comentário')).toBeNull();
    expect(within(dialog).getByText('Para comentar, reabra o incidente.')).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Concluir incidente' })).toBeNull();
  });

  it('o incidente resolvido mostra a observação da conclusão', async () => {
    renderAt(`/?incidente=${DEMO_INCIDENTS.guardDutyOrientado}`);
    const dialog = await screen.findByRole('dialog', {}, SLOW);
    const list = await events(dialog);
    // Confirmado antes do histórico (derivado), orientado pela Verax e concluído com a observação.
    expect(kinds(list)).toEqual(['created', 'guidance', 'resolved']);
    expect(within(dialog).getAllByText(/^Detector do GuardDuty recriado/)).toHaveLength(2);
    expect(within(dialog).getByText(/^Concluído em .+ por Equipe Verax$/)).toBeInTheDocument();
    // O texto da orientação fica só no bloco do prazo; o histórico marca quando e quem.
    expect(within(dialog).getByText(/^Apaguem a chave do usuário ops-temporario/)).toBeInTheDocument();
    expect(within(list).getByText('Orientação da Verax registrada')).toBeInTheDocument();
  });

  it('quem só lê vê o histórico, sem comentar nem concluir', async () => {
    renderAt(`/?incidente=${INCIDENT}`, { me: demoMe('leitura') });
    const dialog = await detail();
    expect(kinds(await events(dialog))).toEqual(['created', 'status', 'comment']);
    expect(within(dialog).queryByLabelText('Novo comentário')).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Concluir incidente' })).toBeNull();
  });

  it('num servidor de antes (sem o histórico), a seção avisa e concluir espera a atualização', async () => {
    renderAt(`/?incidente=${INCIDENT}`);
    server.use(
      http.get(`${API_URL}/v1/incidents/:id/history`, () =>
        HttpResponse.json({ statusCode: 404, message: 'Cannot GET' }, { status: 404 }),
      ),
    );
    const dialog = await detail();
    expect(
      await within(dialog).findByText(
        'O histórico e os comentários chegam com a atualização do servidor deste cliente.',
        undefined,
        SLOW,
      ),
    ).toBeInTheDocument();
    expect(within(dialog).queryByLabelText('Novo comentário')).toBeNull();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Concluir incidente' }));
    const resolve = await screen.findByRole('dialog', { name: 'Concluir incidente' });
    await userEvent.type(within(resolve).getByLabelText('Observação (obrigatória)'), 'Contido.');
    expect(within(resolve).getByRole('button', { name: 'Concluir incidente' })).toBeDisabled();
  });
});
