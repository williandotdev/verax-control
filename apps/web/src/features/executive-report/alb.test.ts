import type { ExecutiveAlb, ExecutiveAlbAddress } from '@verax/shared';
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
});
