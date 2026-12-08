import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryRouter } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { ME_QUERY_KEY } from '@/features/session/session';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import {
  demoAlbAddressDetail,
  demoAlbAddresses,
  demoAlbReport,
  DEMO_ALB_SOURCES,
} from '@/mocks/alb-addresses';
import { demoMe } from '@/mocks/fixtures';
import { AlbReportsView } from './alb-reports-view';
import { AnalyzeAddressButton } from './analyze-address-button';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const SCOPE = '018f2c1e-0000-7000-8000-00000000a1fa';
const NOW = new Date('2026-12-07T15:20:00.000Z');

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

/** As respostas da demonstração, e os pedidos que chegaram. O bloqueio nasce desligado no servidor. */
function answer({ missing = false, empty = false } = {}) {
  const asked: string[] = [];
  const params = (request: Request) => new URL(request.url).searchParams;
  blocking(false);
  server.use(
    http.get(`${API_URL}/v1/web-logs/addresses/detail`, ({ request }) => {
      asked.push(`detail?${params(request).toString()}`);
      if (missing) return HttpResponse.json({ statusCode: 404, message: 'x' }, { status: 404 });
      const query = params(request);
      return HttpResponse.json(
        demoAlbAddressDetail(
          {
            window: '24h',
            address: query.get('address') ?? '',
            ...(query.get('source') && { source: query.get('source') ?? '' }),
          },
          [],
          NOW,
        ),
      );
    }),
    http.get(`${API_URL}/v1/web-logs/addresses`, ({ request }) => {
      asked.push(`addresses?${params(request).toString()}`);
      if (missing) return HttpResponse.json({ statusCode: 404, message: 'x' }, { status: 404 });
      const data = demoAlbAddresses('24h', params(request).get('source') ?? undefined, [], NOW);
      return HttpResponse.json(empty ? { ...data, sources: [] } : data);
    }),
    http.get(`${API_URL}/v1/web-logs/report`, ({ request }) => {
      asked.push(`report?${params(request).toString()}`);
      return HttpResponse.json(demoAlbReport('24h', params(request).get('source') ?? undefined, NOW));
    }),
  );
  return asked;
}

function renderView(node = <AlbReportsView scope={SCOPE} />) {
  const client = createQueryClient();
  client.setQueryData(ME_QUERY_KEY, { ...demoMe('analista_cliente'), scopeTenantId: SCOPE });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const rowOf = (address: string) => {
  const cell = screen.getByRole('button', { name: `Abrir o detalhe de ${address}` });
  const row = cell.closest('tr');
  if (row === null) throw new Error('sem linha');
  return row;
};

/** A paginação da tabela dos principais IPs (ao lado do quadro). */
const addressPages = () => {
  const block = screen.getByRole('region', { name: 'Tabela: Principais IPs' }).parentElement;
  if (block === null) throw new Error('sem bloco');
  return within(block).getByRole('navigation', { name: 'Paginação' });
};

describe('relatórios do balanceador', () => {
  it('os principais IPs, com a marca e o motivo, a fonte confiável e a CDN à parte', async () => {
    answer();
    renderView();
    await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    const scan = rowOf('203.0.113.50');
    expect(within(scan).getByText('Fora do padrão')).toBeVisible();
    expect(within(scan).getByText(/^varredura: \d+% de 404 em \d+ rotas$/)).toBeVisible();
    expect(within(rowOf('198.51.100.24')).getByText('Fonte confiável')).toBeVisible();
    expect(screen.getByText('CDN ou proxy:')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Exportar Principais IPs em CSV' })).toBeEnabled();
    // Os demais relatórios.
    expect(await screen.findByRole('region', { name: 'Tabela: Principais rotas' })).toBeVisible();
    expect(screen.getByRole('region', { name: 'Tabela: Erros 5xx por rota' })).toBeVisible();
    expect(screen.getByRole('region', { name: 'Tabela: User agents' })).toBeVisible();
  });

  it('os principais IPs rolam por dentro do quadro e vêm em páginas', async () => {
    answer();
    renderView();
    const frame = await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    // O quadro de tabela: altura que encaixa na janela, rolagem por dentro e foco pelo teclado.
    expect(frame).toHaveClass('table-frame');
    expect(frame).toHaveAttribute('tabindex', '0');
    const nav = addressPages();
    const total = demoAlbAddresses('24h', undefined, [], NOW).addresses.length;
    expect(total).toBeGreaterThan(25);
    expect(nav).toHaveTextContent(`1–25 de ${total}`);
    expect(nav).toHaveTextContent('Página 1 de 2');
    expect(within(frame).getAllByRole('row')).toHaveLength(26);
    await userEvent.click(within(nav).getByRole('button', { name: 'Próxima página' }));
    expect(nav).toHaveTextContent(`26–${total} de ${total}`);
    expect(within(frame).getAllByRole('row')).toHaveLength(total - 25 + 1);
    // O tamanho da página: tudo numa página só, de volta à primeira.
    await userEvent.selectOptions(within(nav).getByLabelText('Por página'), '50');
    expect(nav).toHaveTextContent(`1–${total} de ${total}`);
    expect(within(frame).getAllByRole('row')).toHaveLength(total + 1);
  });

  it('trocar o balanceador volta a tabela à primeira página', async () => {
    answer();
    renderView();
    await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    await userEvent.click(within(addressPages()).getByRole('button', { name: 'Próxima página' }));
    expect(addressPages()).toHaveTextContent('Página 2 de 2');
    await userEvent.selectOptions(screen.getByLabelText('Balanceador'), DEMO_ALB_SOURCES[0].id);
    await waitFor(() => expect(addressPages()).toHaveTextContent('Página 1 de 2'));
  });

  it('o balanceador escolhido vai no pedido', async () => {
    const asked = answer();
    renderView();
    await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    const loja = DEMO_ALB_SOURCES[1];
    await userEvent.selectOptions(screen.getByLabelText('Balanceador'), loja.id);
    await waitFor(() => expect(asked).toContain(`addresses?window=24h&source=${loja.id}`));
    expect(asked).toContain(`report?window=24h&source=${loja.id}`);
  });

  it('o detalhe abre com a análise, a reputação e as ações', async () => {
    answer();
    blocking(true);
    renderView();
    await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    await userEvent.click(
      within(rowOf('203.0.113.12')).getByRole('button', { name: 'Abrir o detalhe de 203.0.113.12' }),
    );
    const sheet = await screen.findByRole('dialog', { name: '203.0.113.12' });
    expect(await within(sheet).findByRole('list', { name: 'Motivos' })).toHaveTextContent(
      'ferramenta de ataque: nuclei',
    );
    expect(within(sheet).getByText('Spamhaus DROP')).toBeVisible();
    expect(await within(sheet).findByRole('heading', { name: 'Ações' })).toBeVisible();
    // Sem alerta do balanceador, o bloqueio explica de onde ele sai; quem analisa não marca fonte confiável.
    expect(within(sheet).getByText(/O bloqueio no WAF sai de um alerta do balanceador/)).toBeVisible();
    expect(within(sheet).queryByRole('button', { name: 'Marcar como fonte confiável' })).toBeNull();
  });

  it('com o bloqueio desligado no servidor (o padrão), quem analisa não vê o quadro Ações vazio', async () => {
    answer();
    renderView();
    await screen.findByRole('region', { name: 'Tabela: Principais IPs' });
    await userEvent.click(
      within(rowOf('203.0.113.12')).getByRole('button', { name: 'Abrir o detalhe de 203.0.113.12' }),
    );
    const sheet = await screen.findByRole('dialog', { name: '203.0.113.12' });
    expect(await within(sheet).findByRole('list', { name: 'Motivos' })).toBeVisible();
    expect(within(sheet).queryByRole('heading', { name: 'Ações' })).toBeNull();
    expect(within(sheet).queryByText(/O bloqueio no WAF/)).toBeNull();
  });

  it('sem balanceador autorizado, o estado vazio; num nó de antes, o aviso', async () => {
    answer({ empty: true });
    renderView();
    expect(await screen.findByText('Nenhum balanceador com a leitura autorizada')).toBeVisible();
  });

  it('num nó de antes, o aviso, sem erro', async () => {
    answer({ missing: true });
    renderView();
    expect(
      await screen.findByText('Os relatórios do balanceador ainda não existem neste servidor'),
    ).toBeVisible();
  });

  it('"Analisar endereço" leva o IPv6 no /64', async () => {
    const asked = answer();
    renderView(<AnalyzeAddressButton ip="2001:db8:4a:1::17" />);
    await userEvent.click(screen.getByRole('button', { name: 'Analisar endereço' }));
    await screen.findByRole('dialog', { name: '2001:db8:4a:1::/64' });
    await waitFor(() =>
      expect(asked).toContain(
        `detail?${new URLSearchParams({ window: '24h', address: '2001:db8:4a:1::/64' })}`,
      ),
    );
  });

  it('nada para o que não é endereço', () => {
    renderView(<AnalyzeAddressButton ip="não-é-ip" />);
    expect(screen.queryByRole('button', { name: 'Analisar endereço' })).toBeNull();
  });
});
