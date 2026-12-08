import { z } from 'zod';
import {
  WEB_ADDRESS_LIMITS,
  WEB_ADDRESS_RETENTION_DAYS,
  type WebAddress,
  type WebAlbPeriodSummary,
  webAddressValueSchema,
} from './web-addresses.js';

/**
 * O load balancer no relatório executivo (08/12/2026): os totais do ALB no período, os principais endereços e os fora do
 * padrão com o motivo, a partir de `WebAddressReportService.periodSummary` (os relatórios do ALB por endereço). Só o que o
 * relatório mostra: o endereço, o país, as contagens e os motivos em uma frase. Nenhuma linha de log.
 *
 * Rota própria (`GET /v1/reports/executive/alb?kind=week|month&start=AAAA-MM-DD`), com a permissão de ler os alertas (a
 * mesma dos relatórios do ALB) e só com os logs do balanceador ligados no nó (senão, 404 e a seção sai do relatório).
 */

/** Quantos endereços em cada lista. */
export const EXECUTIVE_ALB_ROWS = 10;
const MAX_REASONS = 8;

const count = z.int().min(0);

export const executiveAlbAddressSchema = z.strictObject({
  address: webAddressValueSchema,
  /** ISO 3166-1 alfa-2; `ZZ` sem país. */
  country: z.string().length(2),
  requests: count,
  /** Barradas pelo WAF. */
  blocked: count,
  outlier: z.boolean(),
  /** De 0 a 10: a soma dos pesos dos motivos. */
  score: z.int().min(0).max(WEB_ADDRESS_LIMITS.maxScore),
  /** Do mais forte para o mais fraco, em uma frase cada. */
  reasons: z.array(z.string().min(1).max(200)).max(MAX_REASONS),
});
export type ExecutiveAlbAddress = z.infer<typeof executiveAlbAddressSchema>;

export const executiveAlbSchema = z.strictObject({
  from: z.iso.datetime(),
  to: z.iso.datetime(),
  totals: z.strictObject({ requests: count, blocked: count, addresses: count, outliers: count }),
  /** Os principais endereços, por requisições. */
  top: z.array(executiveAlbAddressSchema).max(EXECUTIVE_ALB_ROWS),
  /** Os fora do padrão, da maior nota para a menor. */
  outliers: z.array(executiveAlbAddressSchema).max(EXECUTIVE_ALB_ROWS),
  /** As requisições por CDN ou proxy (o endereço é o da borda); null sem elas. */
  proxyRequests: count.nullable(),
  /**
   * O período começa antes dos 35 dias que o agregado por endereço fica guardado (`WEB_ADDRESS_RETENTION_DAYS`): os
   * números cobrem só a parte que ainda está guardada.
   */
  partial: z.boolean(),
});
export type ExecutiveAlb = z.infer<typeof executiveAlbSchema>;

function albAddress(item: WebAddress): ExecutiveAlbAddress {
  return {
    address: item.address,
    country: item.country,
    requests: item.requests,
    blocked: item.blocked,
    outlier: item.analysis.state === 'outlier',
    score: item.analysis.score,
    reasons: item.analysis.reasons.slice(0, MAX_REASONS).map((reason) => reason.text),
  };
}

/** O recorte do relatório executivo sobre o ALB no período. Pura: a API e a demonstração usam a mesma. */
export function executiveAlb(summary: WebAlbPeriodSummary, now: Date): ExecutiveAlb {
  const keptSince = now.getTime() - WEB_ADDRESS_RETENTION_DAYS * 24 * 60 * 60 * 1000;
  return {
    from: summary.from,
    to: summary.to,
    totals: {
      requests: summary.totals.requests,
      blocked: summary.totals.blocked,
      addresses: summary.totals.addresses,
      outliers: summary.totals.outliers,
    },
    top: summary.top.slice(0, EXECUTIVE_ALB_ROWS).map(albAddress),
    outliers: summary.outliers.slice(0, EXECUTIVE_ALB_ROWS).map(albAddress),
    proxyRequests: summary.throughProxy?.requests ?? null,
    partial: Date.parse(summary.from) < keptSince,
  };
}
