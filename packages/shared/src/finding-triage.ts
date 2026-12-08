import { z } from 'zod';
import {
  type CloseReason,
  closeReasonSchema,
  FINDING_SEVERITIES,
  type FindingSeverity,
  type FindingStatus,
} from './findings.js';
import { noveltySchema } from './tenant-baseline.js';
import { ipReputationSchema } from './ip-reputation.js';

/**
 * Triagem mais certeira (03/12/2026): a severidade ajustada pelo desfecho do evento e o motivo de quem fecha o alerta.
 *
 * - **Severidade ajustada.** A severidade da regra (`baseSeverity`) continua gravada; a do alerta (`severity`) é a ajustada,
 *   e é ela que ordena, filtra, conta nos casos e decide o aviso por e-mail. Cada ajuste leva o motivo legível (`reasons`):
 *   "o WAF barrou a requisição", "login no console depois de 12 falhas do mesmo IP". Sem ajuste, as duas são iguais e não
 *   há motivo.
 * - **Motivo do fechamento.** Marcar um alerta como legítimo ou resolvido (um por um ou em massa) pede um código curto
 *   (`CLOSE_REASONS`); o texto livre continua sendo o comentário (um alerta) ou o motivo da operação (em massa). Com os
 *   códigos, a qualidade de cada regra (falso positivo, verdadeiro positivo, tempo até a triagem) sai do próprio banco.
 */

/** Sentido de um sinal: elevou, rebaixou ou só informa (sem mudar a severidade). */
export const SEVERITY_SIGNAL_DIRECTIONS = ['up', 'down', 'info'] as const;
export type SeveritySignalDirection = (typeof SEVERITY_SIGNAL_DIRECTIONS)[number];

/**
 * Os sinais que ajustam a severidade. Lista fechada: o texto mostrado é o gravado no alerta, e o código diz de onde veio.
 * - `waf_blocked`: o WAF barrou a requisição do próprio evento (`BLOCK`).
 * - `waf_counted`: o WAF só contou a requisição de ataque (`COUNT`) ou a deixou passar (`ALLOW`).
 * - `network_rejected`: o grupo de segurança ou a ACL rejeitou as conexões (flow logs, `REJECT`).
 * - `http_contained`: os logs do balanceador mostram que nenhuma requisição foi respondida com conteúdo (403, 404, 429...).
 * - `http_answered_sensitive`: requisição de ataque respondida com sucesso (2xx) em rota sensível (login, administração).
 * - `login_after_failures`: login bem-sucedido depois de várias falhas do mesmo IP.
 * - `edge_mitigated`: o Cloudflare barrou ou desafiou as requisições na borda.
 * - `ip_contained`: o IP já está numa lista de bloqueio do WAF do cliente (o sinal de contenção, quando ligado).
 * - `first_seen_country`, `first_seen_asn`, `first_seen_user`, `first_seen_agent`: novo para este cliente (o histórico do
 *   cliente, `tenant-baseline.ts`): o país ou a rede de um login no console, o usuário agindo de IP externo, o User-Agent
 *   numa rota de login.
 * - `volume_above_baseline`: o volume do ataque passa do normal deste cliente no mesmo horário (os últimos 7 dias).
 * - `ip_blocklisted`: o IP de um alerta de ataque está numa lista pública de redes criminosas (`ip-reputation.ts`).
 * - `ip_tor`: o IP de um alerta de ataque era uma saída da rede Tor na data da tabela.
 * - `ip_shared`: o IP de um alerta de ataque é de operadora móvel ou residencial (possível CGNAT); só informa.
 * - `ip_seen_elsewhere`: o IP de origem foi confirmado como atacante num incidente de outro cliente da Verax (a
 *   inteligência compartilhada, `shared-intel.ts`).
 */
export const SEVERITY_SIGNALS = [
  'waf_blocked',
  'waf_counted',
  'network_rejected',
  'http_contained',
  'http_answered_sensitive',
  'login_after_failures',
  'edge_mitigated',
  'ip_contained',
  'first_seen_country',
  'first_seen_asn',
  'first_seen_user',
  'first_seen_agent',
  'volume_above_baseline',
  'ip_blocklisted',
  'ip_tor',
  'ip_shared',
  'ip_seen_elsewhere',
] as const;
export type SeveritySignalCode = (typeof SEVERITY_SIGNALS)[number];

/** Até quantos motivos um alerta guarda, e o tamanho do texto de cada um. */
export const MAX_SEVERITY_REASONS = 8;
export const MAX_SEVERITY_REASON_TEXT = 200;

/** Um motivo do ajuste: o código, o sentido e o texto em português (só números vindos do evento, nunca texto dele). */
export const severityReasonSchema = z.strictObject({
  code: z.enum(SEVERITY_SIGNALS),
  direction: z.enum(SEVERITY_SIGNAL_DIRECTIONS),
  text: z.string().min(1).max(MAX_SEVERITY_REASON_TEXT),
});
export type SeverityReason = z.infer<typeof severityReasonSchema>;

/** Os status que fecham um alerta: legítimo e resolvido. */
export const CLOSING_STATUSES = ['legitimate', 'resolved'] as const satisfies readonly FindingStatus[];
export type ClosingStatus = (typeof CLOSING_STATUSES)[number];
export function isClosingStatus(status: FindingStatus): status is ClosingStatus {
  return status === 'legitimate' || status === 'resolved';
}

/** Os motivos que cabem em cada status de fechamento, na ordem em que o painel os oferece. */
export const CLOSE_REASONS_BY_STATUS: Readonly<Record<ClosingStatus, readonly CloseReason[]>> = {
  legitimate: ['expected', 'false_positive', 'duplicate'],
  resolved: ['true_positive', 'contained', 'false_positive', 'duplicate'],
};

/** O motivo cabe no status? Fora dos status de fechamento, nenhum motivo cabe. */
export function closeReasonFits(status: FindingStatus, reason: CloseReason): boolean {
  return isClosingStatus(status) && CLOSE_REASONS_BY_STATUS[status].includes(reason);
}

/** A recusa de um fechamento sem motivo, ou com um motivo que não cabe no status. */
export const CLOSE_REASON_REQUIRED_CODE = 'CLOSE_REASON_REQUIRED';

/**
 * `GET /v1/findings/:id/assessment`: a severidade ajustada, a da regra e os motivos, e o motivo do fechamento. Rota à parte
 * do detalhe (o contrato dele é estrito): o nó de antes responde 404, e o painel mostra só a severidade do alerta.
 */
export const findingAssessmentSchema = z.strictObject({
  severity: z.enum(FINDING_SEVERITIES),
  /** A severidade da regra (a original). Igual a `severity` quando nada a ajustou. */
  baseSeverity: z.enum(FINDING_SEVERITIES),
  reasons: z.array(severityReasonSchema).max(MAX_SEVERITY_REASONS),
  closeReason: closeReasonSchema.nullable(),
  /** O que é novo para este cliente (`tenant-baseline.ts`), só quando há: o nó de antes não manda. */
  novelty: noveltySchema.optional(),
  /** A reputação do IP de origem (`ip-reputation.ts`); ausente sem IP, sem nada a dizer e no nó de antes. */
  reputation: ipReputationSchema.optional(),
});
export type FindingAssessment = z.infer<typeof findingAssessmentSchema>;

const SEVERITY_ORDER: Readonly<Record<FindingSeverity, number>> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

/** Comparação de severidades: positivo se `a` é mais grave que `b`. */
export function compareSeverity(a: FindingSeverity, b: FindingSeverity): number {
  return SEVERITY_ORDER[a] - SEVERITY_ORDER[b];
}

/** A mais grave das duas. */
export function higherSeverity(a: FindingSeverity, b: FindingSeverity): FindingSeverity {
  return compareSeverity(a, b) >= 0 ? a : b;
}
