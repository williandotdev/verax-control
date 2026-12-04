import {
  type CloseReason,
  type FindingAssessment,
  type FindingDetail,
  type FindingSeverity,
  type FindingStatus,
  isClosingStatus,
  noveltyOf,
  type SeverityReason,
} from '@verax/shared';
import { demoReputation, demoReputationReasons } from './ip-reputation';

/**
 * A severidade ajustada pelo desfecho e o motivo do fechamento na demonstração (03/12/2026). As fixtures guardam a severidade
 * já ajustada, como a API; a da regra e o motivo saem daqui: os bloqueios do WAF da demonstração ("WAF bloqueou...") ficam
 * um degrau abaixo da regra, com o motivo, como o nó faria. O motivo do fechamento fica num mapa ao lado do alerta.
 */

const closeReasons = new WeakMap<FindingDetail, CloseReason>();

/** Grava (ou limpa, fora dos status de fechamento) o motivo do fechamento do alerta. */
export function setDemoCloseReason(
  finding: FindingDetail,
  status: FindingStatus,
  reason: CloseReason | null | undefined,
): void {
  if (isClosingStatus(status) && reason != null) closeReasons.set(finding, reason);
  else closeReasons.delete(finding);
}

export function demoCloseReason(finding: FindingDetail): CloseReason | null {
  return closeReasons.get(finding) ?? null;
}

const UP: Readonly<Record<FindingSeverity, FindingSeverity>> = {
  low: 'medium',
  medium: 'high',
  high: 'critical',
  critical: 'critical',
};

function demoReasons(finding: FindingDetail): { base: FindingSeverity; reasons: SeverityReason[] } | null {
  if (finding.source === 'waf' && finding.title.startsWith('WAF bloqueou')) {
    return {
      base: UP[finding.severity],
      reasons: [
        {
          code: 'waf_blocked',
          direction: 'down',
          text: 'O WAF barrou a requisição (BLOCK): ela não chegou à aplicação.',
        },
      ],
    };
  }
  // O histórico do cliente: o login da raiz vindo de um país e de uma rede que ele ainda não tinha. Alto pela regra, o sinal
  // fraco não leva a crítico: fica como informação, e o alerta mostra "novo para este cliente".
  if (finding.source === 'cloudtrail' && finding.title === 'Login do usuário root no console') {
    return {
      base: finding.severity,
      reasons: [
        {
          code: 'first_seen_country',
          direction: 'info',
          text: 'Primeiro login no console deste cliente vindo deste país (US).',
        },
        {
          code: 'first_seen_asn',
          direction: 'info',
          text: 'Primeiro login no console deste cliente vindo desta rede (AS64500).',
        },
      ],
    };
  }
  if (finding.source === 'vpc_flow') {
    return {
      base: UP[finding.severity],
      reasons: [
        {
          code: 'network_rejected',
          direction: 'down',
          text: 'O grupo de segurança ou a ACL da rede rejeitou as conexões (REJECT).',
        },
      ],
    };
  }
  return null;
}

/** A severidade da regra, quando o desfecho a ajustou (o que a API grava em `baseSeverity`). */
export function demoBaseSeverity(finding: FindingDetail): FindingSeverity | null {
  return demoReasons(finding)?.base ?? null;
}

/** `GET /v1/findings/:id/assessment` na demonstração. */
export function demoAssessment(finding: FindingDetail): FindingAssessment {
  const adjusted = demoReasons(finding);
  const novelty = noveltyOf(adjusted?.reasons ?? []);
  const reputation = demoReputation(finding.actor.ip);
  return {
    severity: finding.severity,
    baseSeverity: adjusted?.base ?? finding.severity,
    reasons: [...(adjusted?.reasons ?? []), ...demoReputationReasons(finding)],
    closeReason: demoCloseReason(finding),
    ...(novelty !== null && { novelty }),
    ...(reputation !== undefined && { reputation }),
  };
}
