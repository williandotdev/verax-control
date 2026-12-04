import {
  agentIdOfRef,
  type CloseReason,
  type FindingPeriod,
  type FindingSource,
  type FindingStatus,
  type FindingType,
} from '@verax/shared';
import { CircleCheck, CircleDot, type LucideIcon, Search, ShieldCheck } from 'lucide-react';

export const FINDING_STATUS_LABELS: Readonly<Record<FindingStatus, { label: string; icon: LucideIcon }>> = {
  new: { label: 'Novo', icon: CircleDot },
  investigating: { label: 'Em análise', icon: Search },
  legitimate: { label: 'Legítimo', icon: ShieldCheck },
  resolved: { label: 'Resolvido', icon: CircleCheck },
};

/**
 * De onde veio o alerta. Os serviços da AWS levam o nome do produto, o mesmo das fontes de log em Contas cloud (o
 * Security Hub, o Inspector e o IAM Access Analyzer chegam pela API de achados de cada um).
 */
export const FINDING_SOURCE_LABELS: Readonly<Record<FindingSource, string>> = {
  cloudtrail: 'CloudTrail',
  guardduty: 'GuardDuty',
  waf: 'WAF',
  security_hub: 'Security Hub',
  inspector: 'Inspector',
  access_analyzer: 'IAM Access Analyzer',
  vpc_flow: 'VPC Flow Logs',
  alb: 'ALB (logs de acesso)',
  cloudwatch_logs: 'CloudWatch Logs',
  gcp_audit: 'GCP (auditoria)',
  cloudflare_audit: 'Cloudflare (auditoria)',
  cloudflare_waf: 'Cloudflare (eventos de segurança)',
  wazuh_agent: 'Agente (instância)',
};

/**
 * De onde veio o achado, por extenso: `conta 111122223333` ou, nos alertas das instâncias do cliente, `agente 001`
 * (a origem `agent:<id>` do contrato).
 */
export function findingOriginLabel(origin: string): string {
  const agentId = agentIdOfRef(origin);
  return agentId === null ? `conta ${origin}` : `agente ${agentId}`;
}

/** A origem como identificador curto, sem a palavra: a conta como está, o agente como `agente 001`. */
export function findingOriginId(origin: string): string {
  const agentId = agentIdOfRef(origin);
  return agentId === null ? origin : `agente ${agentId}`;
}

export const FINDING_PERIOD_LABELS: Readonly<Record<FindingPeriod, string>> = {
  '24h': 'Últimas 24 horas',
  '7d': 'Últimos 7 dias',
  '30d': 'Últimos 30 dias',
  '90d': 'Últimos 90 dias',
  '12m': 'Últimos 12 meses',
};

/** O tipo do alerta (E-06): as filas dos casos. */
export const FINDING_TYPE_LABELS: Readonly<Record<FindingType, string>> = {
  detection: 'Detecção',
  posture: 'Postura',
  vulnerability: 'Vulnerabilidade',
};

/** O motivo do fechamento (03/12/2026), com a explicação curta que o painel mostra ao escolher. */
export const CLOSE_REASON_LABELS: Readonly<Record<CloseReason, { label: string; hint: string }>> = {
  expected: {
    label: 'Esperado ou autorizado',
    hint: 'Aconteceu e era permitido (manutenção, automação conhecida).',
  },
  false_positive: { label: 'Falso positivo', hint: 'A regra errou: o evento não é o que ela diz.' },
  duplicate: { label: 'Duplicado', hint: 'O mesmo fato já está em outro alerta ou incidente.' },
  true_positive: {
    label: 'Verdadeiro positivo, tratado',
    hint: 'Era ataque ou problema real, e já foi tratado.',
  },
  contained: { label: 'Contido', hint: 'Era ataque, mas foi barrado antes de causar dano.' },
};
