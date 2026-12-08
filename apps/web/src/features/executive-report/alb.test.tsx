import type { ExecutiveAlb, ExecutiveAlbAddress } from '@verax/shared';
import { cleanup, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { albPages } from './alb-pages';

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

describe('relatório executivo: o load balancer', () => {
  it('sem a rota ou sem requisição no período, a página não entra no PDF', () => {
    expect(albPages('month', null)).toEqual([]);
    expect(albPages('month', alb({}))).toEqual([]);
  });

  it('com tráfego, a página diz o total e os fora do padrão', () => {
    const odd = row('203.0.113.7', {
      outlier: true,
      score: 6,
      reasons: ['varredura: 92% de 404 em 340 rotas'],
    });
    const [page] = albPages(
      'week',
      alb({
        totals: { requests: 12_000, blocked: 40, addresses: 120, outliers: 1 },
        top: [row('198.51.100.2'), odd],
        outliers: [odd],
      }),
    );
    expect(page?.key).toBe('load-balancer');
    expect(page?.title).toBe('12.000 requisições na semana.');
    expect(page?.subtitle).toBe('1 endereço fora do padrão, com o motivo.');
  });

  it('muitos fora do padrão: a tabela leva os 4 de mais requisições (3 com o aviso de parcial) e o subtítulo diz isso', () => {
    // Fora de ordem: a tabela vai do maior para o menor.
    const odd = [3, 9, 1, 7, 5, 8].map((thousands, index) =>
      row(`203.0.113.${index + 1}`, {
        requests: thousands * 1000,
        outlier: true,
        score: 5,
        reasons: ['enumeração'],
      }),
    );
    const base = {
      totals: { requests: 4_538_700, blocked: 22_800, addresses: 30, outliers: 6 },
      top: odd,
      outliers: odd,
    };
    for (const [partial, shown] of [
      [false, 4],
      [true, 3],
    ] as const) {
      const [page] = albPages('month', alb({ ...base, partial }));
      expect(page?.subtitle).toBe(
        `6 endereços fora do padrão; os ${shown} com mais requisições, com o motivo.`,
      );
      render(<>{page?.body}</>);
      const counts = screen
        .getAllByRole('row')
        .slice(1)
        .map((line) => line.querySelectorAll('td')[2]?.textContent);
      expect(counts).toEqual(['9.000', '8.000', '7.000', '5.000'].slice(0, shown));
      // O número exato fica no título; no cartão, milhões abreviados, que cabem na largura.
      expect(page?.title).toBe('4.538.700 requisições no mês.');
      expect(screen.getByText(/^4,5\smi$/)).toBeInTheDocument();
      expect(screen.getByText('22.800')).toBeInTheDocument();
      cleanup();
    }
  });
});
