import type { ExecutiveAlb, ExecutiveAlbAddress, WebReportRoute } from '@verax/shared';
import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { albPages } from './alb-pages';
import { AlbSection } from './alb-section';

const row = (address: string, changes: Partial<ExecutiveAlbAddress> = {}): ExecutiveAlbAddress => ({
  address,
  country: 'BR',
  requests: 100,
  blocked: 0,
  outlier: false,
  score: 0,
  reasons: [],
  ...changes,
});

const route = (path: string, requests: number, blocked = 0): WebReportRoute => ({
  path,
  requests,
  clientErrors: 0,
  serverErrors: 0,
  blocked,
});

const alb = (changes: Partial<ExecutiveAlb>): ExecutiveAlb => ({
  from: '2026-11-01T03:00:00.000Z',
  to: '2026-12-01T02:59:59.999Z',
  totals: { requests: 0, blocked: 0, addresses: 0, outliers: 0 },
  top: [],
  outliers: [],
  proxyRequests: null,
  partial: false,
  ...changes,
});

/** Os rótulos e os números das barras de um gráfico do PDF, de cima para baixo. */
const labels = (container: Element) =>
  [...container.querySelectorAll('.exec-rank-label')].map((node) => node.textContent);
const values = (container: Element) =>
  [...container.querySelectorAll('.exec-rank-value')].map((node) => node.textContent);

afterEach(cleanup);

describe('relatório executivo: o load balancer no PDF', () => {
  it('sem a rota ou sem requisição no período, nenhuma página', () => {
    expect(albPages('month', null)).toEqual([]);
    expect(albPages('month', alb({}))).toEqual([]);
  });

  it('com tráfego: os totais e os endereços em barras; os fora do padrão em página própria, com o motivo', () => {
    const odd = row('203.0.113.7', {
      requests: 900,
      blocked: 40,
      outlier: true,
      score: 6,
      reasons: ['varredura: 92% de 404 em 340 rotas'],
    });
    const pages = albPages(
      'week',
      alb({
        totals: { requests: 12_000, blocked: 40, addresses: 120, outliers: 1 },
        top: [row('198.51.100.2', { requests: 1200 }), odd],
        outliers: [odd],
      }),
    );
    expect(pages.map((page) => page.key)).toEqual(['load-balancer', 'load-balancer-fora-do-padrao']);
    const [main, outliers] = pages;
    expect(main?.title).toBe('12.000 requisições na semana.');
    const { container } = render(<>{main?.body}</>);
    expect(labels(container)).toEqual(['198.51.100.2 · BR', '203.0.113.7 · BR']);
    expect(values(container)).toEqual(['1.200', '900']);
    cleanup();

    expect(outliers?.title).toBe('1 endereço fora do padrão.');
    const second = render(<>{outliers?.body}</>);
    expect(second.container.querySelector('.exec-rank-note')?.textContent).toBe(
      'varredura: 92% de 404 em 340 rotas',
    );
  });

  it('os 10 fora do padrão vão do maior número de requisições para o menor; milhões abreviados no cartão', () => {
    const odd = [3, 9, 1, 7, 5, 8, 2, 6, 4, 10].map((thousands, index) =>
      row(`203.0.113.${index + 1}`, {
        requests: thousands * 1000,
        outlier: true,
        score: 5,
        reasons: ['enumeração'],
      }),
    );
    const pages = albPages(
      'month',
      alb({
        totals: { requests: 4_538_700, blocked: 22_800, addresses: 30, outliers: 14 },
        top: odd,
        outliers: odd,
      }),
    );
    const outliers = pages.find((page) => page.key === 'load-balancer-fora-do-padrao');
    expect(outliers?.subtitle).toBe('Os 10 com mais requisições, com o motivo principal.');
    const { container } = render(<>{outliers?.body}</>);
    expect(values(container)).toEqual([
      '10.000',
      '9.000',
      '8.000',
      '7.000',
      '6.000',
      '5.000',
      '4.000',
      '3.000',
      '2.000',
      '1.000',
    ]);
    cleanup();
    const [main] = pages;
    expect(main?.title).toBe('4.538.700 requisições no mês.');
    render(<>{main?.body}</>);
    expect(screen.getByText(/^4,5\smi$/)).toBeInTheDocument();
    expect(screen.getByText('22.800')).toBeInTheDocument();
  });

  it('as rotas: as mais pedidas e as mais barradas pelo WAF; o nó de antes, sem as rotas, fica sem a página', () => {
    const base = {
      totals: { requests: 5000, blocked: 150, addresses: 12, outliers: 0 },
      top: [row('198.51.100.2')],
    };
    expect(albPages('month', alb(base)).map((page) => page.key)).toEqual(['load-balancer']);

    const pages = albPages(
      'month',
      alb({
        ...base,
        routes: [route('/', 3000), route('/api/login', 900, 9), route('/.env', 160, 144)],
        blockedRoutes: [route('/.env', 160, 144), route('/api/login', 900, 9)],
      }),
    );
    const routes = pages.find((page) => page.key === 'load-balancer-rotas');
    expect(routes?.subtitle).toBe('As 3 mais pedidas e as 2 mais barradas pelo WAF.');
    const { container } = render(<>{routes?.body}</>);
    const [requested, blocked] = [...container.querySelectorAll('svg')];
    expect(labels(requested as Element)).toEqual(['/', '/api/login', '/.env']);
    expect(values(blocked as Element)).toEqual(['144', '9']);
  });
});

describe('relatório executivo: o load balancer na tela', () => {
  it('os top 10 em barras, sem tabela; com o nó de antes, sem as rotas', () => {
    const odd = row('203.0.113.7', {
      requests: 900,
      outlier: true,
      score: 6,
      reasons: ['enumeração de usuários'],
    });
    const { rerender } = render(
      <AlbSection
        alb={alb({
          totals: { requests: 12_000, blocked: 40, addresses: 120, outliers: 1 },
          top: [row('198.51.100.2', { requests: 1200, blocked: 40 }), odd],
          outliers: [odd],
          routes: [route('/', 3000), route('/.env', 160, 144)],
          blockedRoutes: [route('/.env', 160, 144)],
        })}
      />,
    );
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    const top = screen.getByRole('figure', { name: 'Os 2 endereços com mais requisições' });
    const items = within(top).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('198.51.100.2 · BR1.200');
    expect(items[0]).toHaveTextContent('Liberadas: 1.160, Barradas pelo WAF: 40');
    expect(items[1]).toHaveTextContent(/Fora do padrão$/);
    const outliers = screen.getByRole('figure', { name: 'O endereço fora do padrão' });
    expect(within(outliers).getByText('enumeração de usuários')).toBeInTheDocument();
    expect(screen.getByRole('figure', { name: 'As 2 rotas mais pedidas' })).toBeInTheDocument();
    expect(screen.getByRole('figure', { name: 'A rota mais barrada pelo WAF' })).toBeInTheDocument();

    rerender(
      <AlbSection
        alb={alb({
          totals: { requests: 100, blocked: 0, addresses: 1, outliers: 0 },
          top: [row('198.51.100.2')],
        })}
      />,
    );
    expect(screen.queryByRole('figure', { name: /rota/ })).not.toBeInTheDocument();
    expect(screen.getByText('Nenhum endereço fora do padrão no período.')).toBeInTheDocument();
  });
});
