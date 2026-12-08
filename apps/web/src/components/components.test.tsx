import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { ApiRequestError } from '@/lib/api-client';
import { BrandLockup, VeraxSymbol, VeraxWordmark } from './brand/logo';
import { StatTile } from './charts/stat-tile';
import { CatalogPage } from '@/pages/catalog/catalog-page';
import { DataTable } from './data-table';
import { useClientPage } from '@/lib/use-client-page';
import { DecisionCard } from './security/decision-card';
import { COLLECTION_STATE_STYLES } from '@/design/collection';
import { scoreSeverity } from '@/design/score';
import { ScoreMeter } from './security/score-meter';
import { SeverityBadge } from './security/severity-badge';
import { SourceHealthRow } from './security/source-health';
import { Timeline } from './security/timeline';
import { EmptyState, ErrorState, LoadingState } from './states';

describe('marca', () => {
  it('a marca do painel é uma imagem só, com o nome do produto', () => {
    render(<BrandLockup />);
    const brand = screen.getByRole('img', { name: 'Verax Control' });
    expect(brand).toHaveTextContent('CONTROL');
    // A logo dentro dela não se anuncia de novo.
    expect(brand.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });

  it('a logo segue a cor do texto e só tem nome acessível quando pedido', () => {
    const { container } = render(
      <>
        <VeraxWordmark label="Verax" />
        <VeraxSymbol />
      </>,
    );
    expect(screen.getByRole('img', { name: 'Verax' })).toHaveAttribute('fill', 'currentColor');
    expect(screen.getAllByRole('img')).toHaveLength(1);
    expect(container.querySelectorAll('svg[aria-hidden="true"]')).toHaveLength(1);
  });
});

describe('ScoreMeter', () => {
  it('expõe o valor como medidor acessível, com o estado por extenso', () => {
    render(<ScoreMeter score={62} />);
    const meter = screen.getByRole('meter', { name: 'Nota de postura' });
    expect(meter).toHaveAttribute('aria-valuenow', '62');
    expect(meter).toHaveAttribute('aria-valuetext', '62 de 100, em atenção');
    expect(screen.getByText('Em atenção')).toBeInTheDocument();
  });

  it('limita o valor entre 0 e 100', () => {
    render(<ScoreMeter score={140} />);
    expect(screen.getByRole('meter')).toHaveAttribute('aria-valuenow', '100');
  });

  it.each([
    [69, 'medium'],
    [70, 'ok'],
    [39, 'critical'],
    [40, 'medium'],
  ] as const)('nota %i é %s (atenção abaixo de 70, crítico abaixo de 40)', (score, severity) => {
    expect(scoreSeverity(score)).toBe(severity);
  });
});

describe('SeverityBadge', () => {
  it('mostra o rótulo em texto (não só a cor)', () => {
    render(<SeverityBadge severity="high" />);
    expect(screen.getByText('Alto')).toBeInTheDocument();
  });
});

describe('DecisionCard', () => {
  it('chama a ação e a ação secundária', async () => {
    const onAction = vi.fn();
    const onSecondary = vi.fn();
    render(
      <DecisionCard
        severity="critical"
        title="Incidente sem responsável"
        description="d"
        actionLabel="Assumir"
        onAction={onAction}
        secondaryLabel="Detalhes"
        onSecondary={onSecondary}
      />,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Assumir' }));
    await userEvent.click(screen.getByRole('button', { name: 'Detalhes' }));
    expect(onAction).toHaveBeenCalledOnce();
    expect(onSecondary).toHaveBeenCalledOnce();
    expect(screen.getByText('Crítico')).toBeInTheDocument();
  });

  it('em andamento, não deixa disparar de novo', () => {
    render(
      <DecisionCard severity="low" title="t" description="d" actionLabel="Agir" onAction={vi.fn()} busy />,
    );
    expect(screen.getByRole('button', { name: 'Agir' })).toBeDisabled();
  });
});

describe('DataTable', () => {
  const columns = [{ key: 'name', header: 'Nome', cell: (row: { id: string; name: string }) => row.name }];
  const rows = Array.from({ length: 10 }, (_, i) => ({ id: String(i), name: `Item ${i}` }));

  it('mostra a página recebida, a faixa e navega pela API', async () => {
    const onPageChange = vi.fn();
    render(
      <DataTable
        caption="Itens"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        page={2}
        pageSize={10}
        total={35}
        onPageChange={onPageChange}
      />,
    );
    expect(screen.getByRole('table', { name: 'Itens' })).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(11);
    expect(screen.getByText('11–20 de 35')).toBeInTheDocument();
    expect(screen.getByText('Página 2 de 4')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Próxima página' }));
    await userEvent.click(screen.getByRole('button', { name: 'Página anterior' }));
    expect(onPageChange.mock.calls).toEqual([[3], [1]]);
  });

  it('desabilita a navegação nas pontas', () => {
    render(
      <DataTable
        caption="Itens"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        page={1}
        pageSize={10}
        total={10}
        onPageChange={vi.fn()}
      />,
    );
    expect(screen.getByRole('button', { name: 'Página anterior' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Próxima página' })).toBeDisabled();
  });

  it('estados vazio, carregando e erro', async () => {
    const onRetry = vi.fn();
    const props = {
      caption: 'Itens',
      columns,
      rowKey: (r: { id: string }) => r.id,
      page: 1,
      pageSize: 10,
      onPageChange: vi.fn(),
    };
    const { rerender } = render(<DataTable {...props} rows={[]} total={0} emptyTitle="Nenhum item" />);
    expect(screen.getByText('Nenhum item')).toBeInTheDocument();

    rerender(<DataTable {...props} rows={undefined} total={0} loading />);
    expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');

    rerender(
      <DataTable
        {...props}
        rows={undefined}
        total={0}
        error={new ApiRequestError(403, 'x')}
        onRetry={onRetry}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Sem permissão para acessar isto.');
    await userEvent.click(screen.getByRole('button', { name: 'Tentar de novo' }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it('a tabela fica num quadro que rola por dentro, com nome e foco pelo teclado', () => {
    render(
      <DataTable
        caption="Itens"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        page={1}
        pageSize={10}
        total={10}
        onPageChange={vi.fn()}
      />,
    );
    const frame = screen.getByRole('region', { name: 'Tabela: Itens' });
    expect(frame).toHaveClass('table-frame');
    expect(frame).toHaveAttribute('tabindex', '0');
    expect(within(frame).getByRole('table', { name: 'Itens' })).toBeInTheDocument();
  });

  it('o tamanho da página só aparece com quem o troca, e cada troca avisa', async () => {
    const props = {
      caption: 'Itens',
      columns,
      rows,
      rowKey: (row: { id: string }) => row.id,
      page: 1,
      pageSize: 10,
      total: 35,
      onPageChange: vi.fn(),
    };
    const { rerender } = render(<DataTable {...props} />);
    expect(screen.queryByLabelText('Por página')).toBeNull();
    const onPageSizeChange = vi.fn();
    rerender(<DataTable {...props} onPageSizeChange={onPageSizeChange} />);
    const size = screen.getByLabelText('Por página');
    expect(
      within(size)
        .getAllByRole('option')
        .map((option) => option.textContent),
    ).toEqual(['10', '25', '50', '100']);
    await userEvent.selectOptions(size, '50');
    expect(onPageSizeChange).toHaveBeenCalledWith(50);
  });
});

describe('useClientPage', () => {
  const columns = [{ key: 'name', header: 'Nome', cell: (row: { id: string }) => row.id }];
  const all = Array.from({ length: 30 }, (_, i) => ({ id: `Item ${i + 1}` }));

  function Paged({ rows, resetKey }: { rows: { id: string }[]; resetKey?: string }) {
    const paged = useClientPage(rows, { pageSize: 10, resetKey });
    return <DataTable caption="Itens" columns={columns} rowKey={(row) => row.id} {...paged} />;
  }

  it('corta a página no navegador, troca de tamanho e volta ao começo com a chave', async () => {
    const { rerender } = render(<Paged rows={all} resetKey="a" />);
    expect(screen.getByText('1–10 de 30')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Próxima página' }));
    await userEvent.click(screen.getByRole('button', { name: 'Próxima página' }));
    expect(screen.getByText('21–30 de 30')).toBeInTheDocument();
    expect(screen.getByText('Item 21')).toBeInTheDocument();
    // A lista encolheu: a página fica dentro do total.
    rerender(<Paged rows={all.slice(0, 15)} resetKey="a" />);
    expect(screen.getByText('11–15 de 15')).toBeInTheDocument();
    // Outra chave (outro filtro): a primeira página.
    rerender(<Paged rows={all} resetKey="b" />);
    expect(screen.getByText('1–10 de 30')).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Por página'), '25');
    expect(screen.getByText('1–25 de 30')).toBeInTheDocument();
    expect(screen.getByText('Página 1 de 2')).toBeInTheDocument();
  });
});

describe('Timeline', () => {
  it('mostra data, título, origem e a severidade também em texto', () => {
    render(
      <Timeline
        events={[
          {
            id: '1',
            at: '2026-10-31T13:02:11Z',
            title: 'Login root sem MFA',
            severity: 'critical',
            source: 'CloudTrail',
          },
        ]}
      />,
    );
    expect(screen.getByText('Login root sem MFA')).toBeInTheDocument();
    expect(screen.getByText('(severidade Crítico)', { exact: false })).toBeInTheDocument();
    expect(screen.getByText('CloudTrail')).toBeInTheDocument();
    expect(screen.getByRole('listitem').querySelector('time')).toHaveAttribute(
      'dateTime',
      '2026-10-31T13:02:11.000Z',
    );
  });
});

describe('estados', () => {
  it('erro mostra o código para o suporte, sem detalhe técnico', () => {
    render(
      <ErrorState error={new ApiRequestError(500, 'TypeError: x is undefined', undefined, 'req-123')} />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('O servidor não conseguiu concluir a operação.');
    expect(screen.getByText('Código para o suporte: req-123')).toBeInTheDocument();
    expect(screen.queryByText(/TypeError/)).not.toBeInTheDocument();
  });

  it('vazio e carregando', () => {
    render(
      <>
        <EmptyState title="Vazio" description="Nada aqui" />
        <LoadingState label="Buscando" />
      </>,
    );
    expect(screen.getByText('Vazio')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('Buscando…');
  });
});

describe('SourceHealthRow', () => {
  const now = new Date('2026-11-05T12:00:00.000Z');

  it('cada estado com ícone e rótulo em texto (não só a cor), e o último dado de quem tem', () => {
    const { container } = render(
      <ul>
        <li>
          <SourceHealthRow
            name="AWS"
            description="CloudTrail, GuardDuty e WAF"
            state="collecting"
            lastDataAt="2026-11-05T11:58:00.000Z"
            note="último alerta há 3 dias"
            now={now}
          />
        </li>
        <li>
          <SourceHealthRow
            name="Cloudflare"
            state="delayed"
            lastDataAt="2026-11-05T11:15:00.000Z"
            now={now}
          />
        </li>
        <li>
          <SourceHealthRow name="GCP" state="stalled" lastDataAt="2026-11-05T06:00:00.000Z" now={now} />
        </li>
        <li>
          <SourceHealthRow name="Agentes" state="waiting" lastDataAt={null} now={now} />
        </li>
        <li>
          <SourceHealthRow
            name="Postura"
            state="not_configured"
            lastDataAt="2026-11-05T11:00:00.000Z"
            now={now}
          />
        </li>
      </ul>,
    );
    const rows = screen.getAllByRole('listitem');
    expect(rows.map((row) => row.textContent)).toEqual([
      'AWSColetandoCloudTrail, GuardDuty e WAFúltimo dado há 2 minutosúltimo alerta há 3 dias',
      'CloudflareAtrasadaúltimo dado há 45 minutos',
      'GCPParadaúltimo dado há 6 horas',
      'AgentesAguardando o primeiro dado',
      // A não configurada não mostra horário nenhum.
      'PosturaNão configurada',
    ]);
    // Um ícone de forma própria por estado, escondido do leitor de tela (o rótulo diz o estado).
    expect(container.querySelectorAll('svg[aria-hidden="true"]')).toHaveLength(5);
    expect(COLLECTION_STATE_STYLES.collecting.tone).toBe('text-ok');
    expect(COLLECTION_STATE_STYLES.stalled.tone).toBe('text-high');
  });
});

describe('StatTile', () => {
  it('rótulo como título do cartão, valor, detalhe e o link do detalhe à parte do gráfico', () => {
    render(
      <MemoryRouter>
        <StatTile
          label="Agentes online"
          value="3 de 5"
          detail="2 agentes sem conexão agora"
          link={{ to: '/cadastros/agentes', label: 'Ver agentes' }}
        />
      </MemoryRouter>,
    );
    const tile = screen.getByRole('region', { name: 'Agentes online' });
    expect(tile).toHaveTextContent('Agentes online3 de 52 agentes sem conexão agoraVer agentes');
    expect(within(tile).getByRole('link', { name: 'Ver agentes' })).toHaveAttribute(
      'href',
      '/cadastros/agentes',
    );
  });
});

describe('catálogo', () => {
  it('mostra todos os componentes de segurança', () => {
    // O cartão de número tem link: o catálogo vive dentro do roteador do painel.
    render(
      <MemoryRouter>
        <CatalogPage />
      </MemoryRouter>,
    );
    for (const name of [
      'Selo de severidade',
      'Medidor de nota',
      'Cartão de número com minigráfico',
      'Saúde da fonte',
      'Card de decisão',
      'Tabela com filtro e paginação',
      'Linha do tempo',
      'Estados',
      'Mapa de origens',
    ]) {
      expect(screen.getByRole('heading', { name })).toBeInTheDocument();
    }
    expect(screen.getAllByRole('meter')).toHaveLength(3);
  });
});

describe('DataTable no celular (E-05)', () => {
  interface Row {
    id: string;
    account: string;
    state: string;
    active: boolean;
  }
  const rows: Row[] = [
    { id: '1', account: '111122223333', state: 'Conectada', active: true },
    { id: '2', account: '222233334444', state: 'Erro', active: false },
  ];
  const open = vi.fn<(id: string) => void>();
  const columns = [
    {
      key: 'conta',
      header: 'Conta',
      card: 'title' as const,
      cell: (row: Row) => (
        <button
          type="button"
          onClick={() => {
            open(row.id);
          }}
        >
          {row.account}
        </button>
      ),
    },
    { key: 'conexao', header: 'Conexão', card: 'status' as const, cell: (row: Row) => row.state },
    {
      key: 'status',
      header: 'Status',
      cardOmit: (row: Row) => row.active,
      cell: (row: Row) => (row.active ? 'Ativa' : 'Inativa'),
    },
  ];
  const renderTable = () =>
    render(
      <DataTable
        caption="Contas de teste"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        page={1}
        pageSize={20}
        total={2}
        onPageChange={() => undefined}
      />,
    );

  it('abaixo de 768 px, cada linha vira um cartão: o título inteiro, o estado ao lado e o resto com o nome da coluna', async () => {
    const original = window.matchMedia.bind(window);
    const restore = Object.getOwnPropertyDescriptor(window, 'matchMedia');
    window.matchMedia = (query: string) => ({ ...original(query), matches: query.includes('max-width') });
    onTestFinished(() => {
      if (restore) Object.defineProperty(window, 'matchMedia', restore);
    });
    renderTable();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    const list = screen.getByRole('list', { name: 'Contas de teste' });
    const [first, second] = within(list).getAllByRole('listitem');
    expect(first).toHaveTextContent('111122223333Conectada');
    // "Ativa" é o normal e não ocupa espaço; "Inativa" aparece, com o rótulo da coluna.
    expect(first).not.toHaveTextContent('Ativa');
    expect(within(second as HTMLElement).getByText('Status:')).toBeInTheDocument();
    expect(second).toHaveTextContent('Status:Inativa');
    // O cartão inteiro abre o item; o caminho pelo teclado continua o botão do título.
    await userEvent.click(within(second as HTMLElement).getByText('Status:'));
    expect(open).toHaveBeenCalledWith('2');
  });

  it('no computador, a tabela de sempre', () => {
    renderTable();
    expect(screen.getByRole('table', { name: 'Contas de teste' })).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'Contas de teste' })).not.toBeInTheDocument();
  });
});
