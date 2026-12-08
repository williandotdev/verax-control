import { describe, expect, it } from 'vitest';
import { EXECUTIVE_ALB_ROWS, executiveAlb, executiveAlbSchema } from './executive-alb.js';
import type { WebAddress, WebAlbPeriodSummary, WebReportRoute } from './web-addresses.js';

const address = (value: string, outlier: boolean, requests: number) =>
  ({
    address: value,
    country: 'BR',
    requests,
    blocked: 2,
    analysis: {
      state: outlier ? 'outlier' : 'normal',
      score: outlier ? 6 : 0,
      reasons: outlier ? [{ code: 'scan', weight: 3, text: 'varredura: 92% de 404 em 340 rotas' }] : [],
      skip: null,
    },
  }) as unknown as WebAddress;

const route = (path: string, requests: number, blocked = 0): WebReportRoute => ({
  path,
  requests,
  clientErrors: 0,
  serverErrors: 0,
  blocked,
});

const summary = (
  top: WebAddress[],
  outliers: WebAddress[],
  routes: WebReportRoute[] = [],
  blockedRoutes: WebReportRoute[] = [],
): WebAlbPeriodSummary =>
  ({
    from: '2026-11-01T03:00:00.000Z',
    to: '2026-12-01T02:59:59.999Z',
    totals: { requests: 5000, blocked: 12, status: {}, addresses: 40, outliers: outliers.length },
    top,
    outliers,
    throughProxy: null,
    routes,
    blockedRoutes,
  }) as unknown as WebAlbPeriodSummary;

/** Logo depois do fim do período de novembro: os 35 dias guardados cobrem o mês inteiro. */
const NOW = new Date('2026-12-02T12:00:00.000Z');

describe('relatório executivo: o ALB no período', () => {
  it('só o que o relatório mostra: endereço, país, contagens e o motivo em uma frase', () => {
    const odd = address('203.0.113.7', true, 900);
    const result = executiveAlb(summary([address('198.51.100.2', false, 1200), odd], [odd]), NOW);
    expect(executiveAlbSchema.parse(result)).toEqual(result);
    expect(result.totals).toEqual({ requests: 5000, blocked: 12, addresses: 40, outliers: 1 });
    expect(result.outliers).toEqual([
      {
        address: '203.0.113.7',
        country: 'BR',
        requests: 900,
        blocked: 2,
        outlier: true,
        score: 6,
        reasons: ['varredura: 92% de 404 em 340 rotas'],
      },
    ]);
    expect(result.proxyRequests).toBeNull();
    expect(result.partial).toBe(false);
  });

  it('período que começa antes dos 35 dias guardados: os números são parciais', () => {
    expect(executiveAlb(summary([], []), new Date('2026-12-08T12:00:00.000Z')).partial).toBe(true);
  });

  it('no máximo 10 endereços em cada lista', () => {
    const many = Array.from({ length: 14 }, (_, index) =>
      address(`198.51.100.${index + 1}`, false, 100 - index),
    );
    expect(executiveAlb(summary(many, []), NOW).top).toHaveLength(EXECUTIVE_ALB_ROWS);
  });

  it('as 10 rotas mais pedidas e as 10 mais barradas (sem as que não tiveram nenhuma barrada)', () => {
    const routes = Array.from({ length: 12 }, (_, index) => route(`/r/${index}`, 1000 - index));
    const blocked = [route('/.env', 160, 144), route('/api/login', 3100, 31), route('/', 38_000, 0)];
    const result = executiveAlb(summary([], [], routes, blocked), NOW);
    expect(executiveAlbSchema.parse(result)).toEqual(result);
    expect(result.routes).toHaveLength(EXECUTIVE_ALB_ROWS);
    expect(result.routes?.[0]).toEqual(route('/r/0', 1000));
    expect(result.blockedRoutes?.map((item) => item.path)).toEqual(['/.env', '/api/login']);
  });

  it('a resposta do nó de antes, sem as rotas, continua valendo', () => {
    const { routes: _routes, blockedRoutes: _blocked, ...before } = executiveAlb(summary([], []), NOW);
    expect(executiveAlbSchema.parse(before)).toEqual(before);
  });
});
