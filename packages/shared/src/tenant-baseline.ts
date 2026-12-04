import { z } from 'zod';
import type { SeveritySignalCode } from './finding-triage.js';

/**
 * Histórico do cliente, a linha de base (03/12/2026, parte 3 de 3 da triagem mais certeira): o que já foi visto nos alertas
 * de cada cliente, para dizer "novo para este cliente". O nó guarda só códigos (país, ASN) e resumos; o painel recebe só
 * o que é novo em cada alerta (`novelty` da avaliação, `GET /v1/findings/:id/assessment`), tirado dos motivos da severidade.
 *
 * - `country`: o país de um login no console que este cliente ainda não tinha.
 * - `network`: a rede (ASN) de um login no console que este cliente ainda não tinha.
 * - `user`: o usuário da AWS que nunca tinha aparecido agindo de um IP externo nos alertas deste cliente.
 * - `agent`: o User-Agent que nunca tinha aparecido numa rota de login deste cliente (logs do ALB).
 */
export const NOVELTY_KINDS = ['country', 'network', 'user', 'agent'] as const;
export type NoveltyKind = (typeof NOVELTY_KINDS)[number];

/** O motivo da severidade (`SEVERITY_SIGNALS`) que diz cada novidade. */
export const NOVELTY_SIGNAL: Readonly<Record<NoveltyKind, SeveritySignalCode>> = {
  country: 'first_seen_country',
  network: 'first_seen_asn',
  user: 'first_seen_user',
  agent: 'first_seen_agent',
};

export const noveltySchema = z
  .array(z.enum(NOVELTY_KINDS))
  .min(1)
  .max(NOVELTY_KINDS.length)
  .refine((kinds) => new Set(kinds).size === kinds.length);

/** O que é novo para o cliente, pelos motivos da severidade, na ordem de `NOVELTY_KINDS`; null sem nenhuma novidade. */
export function noveltyOf(reasons: readonly { code: string }[]): NoveltyKind[] | null {
  const codes = new Set(reasons.map((reason) => reason.code));
  const kinds = NOVELTY_KINDS.filter((kind) => codes.has(NOVELTY_SIGNAL[kind]));
  return kinds.length === 0 ? null : kinds;
}
