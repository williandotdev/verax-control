import type { FindingDetail, IpReputation, SeverityReason } from '@verax/shared';

/**
 * A reputação do IP de origem na demonstração (03/12/2026). Os endereços da demonstração são das faixas de documentação
 * (RFC 5737), que no nó não têm reputação; aqui, alguns ganham uma, fictícia, com os ASNs de documentação (RFC 5398) e
 * operadoras de exemplo, para mostrar o que o nó mostra: a força bruta vinda de uma rede da Spamhaus DROP, o login do root por
 * uma saída do Tor, os logins de operadora móvel e de provedor residencial (possível CGNAT) e o ataque de uma nuvem.
 *
 * As listas só caem em alertas altos (o sinal fraco não leva a crítico): o motivo é "informação", como no nó, e a severidade
 * da fixture não muda.
 */

type DemoReputation = Omit<IpReputation, 'asOf'>;

const HOSTING: DemoReputation = {
  lists: [],
  asn: 64_504,
  org: 'Nuvem Exemplo Inc.',
  network: 'hosting',
  sharedIpPossible: false,
};
const RESIDENTIAL: DemoReputation = {
  lists: [],
  asn: 64_503,
  org: 'Provedor Exemplo Fibra Ltda',
  network: 'residential',
  sharedIpPossible: true,
};
const MOBILE: DemoReputation = {
  lists: [],
  asn: 64_502,
  org: 'Operadora Móvel Exemplo S.A.',
  network: 'mobile',
  sharedIpPossible: true,
};

const DEMO_REPUTATION: Readonly<Record<string, DemoReputation>> = {
  '192.0.2.61': {
    lists: ['spamhaus_drop'],
    asn: 64_500,
    org: 'Hospedagem Exemplo Ltda',
    network: 'hosting',
    sharedIpPossible: false,
  },
  '203.0.113.50': {
    lists: ['tor_exit'],
    asn: 64_501,
    org: 'Exemplo Relay e.V.',
    network: 'unknown',
    sharedIpPossible: false,
  },
  '192.0.2.200': HOSTING,
  '192.0.2.150': HOSTING,
  '203.0.113.99': MOBILE,
  '203.0.113.80': MOBILE,
  '203.0.113.44': RESIDENTIAL,
  '203.0.113.10': RESIDENTIAL,
  '203.0.113.12': RESIDENTIAL,
};

/** A data das listas: hoje, à meia-noite (a demonstração está sempre com a versão nova). */
function asOf(): string {
  const today = new Date();
  return new Date(Date.UTC(today.getFullYear(), today.getMonth(), today.getDate(), 3)).toISOString();
}

/** `reputation` da avaliação do alerta na demonstração; ausente para os endereços sem reputação. */
export function demoReputation(ip: string | null): IpReputation | undefined {
  const known = ip === null ? undefined : DEMO_REPUTATION[ip];
  return known === undefined ? undefined : { ...known, asOf: asOf() };
}

const ATTACK_SOURCES: ReadonlySet<FindingDetail['source']> = new Set([
  'waf',
  'alb',
  'cloudflare_waf',
  'vpc_flow',
]);
const ATTACK_TACTICS: ReadonlySet<string> = new Set([
  'Initial Access',
  'Credential Access',
  'Reconnaissance',
]);

const dateText = (iso: string): string => {
  const [year, month, day] = iso.slice(0, 10).split('-');
  return `${day ?? ''}/${month ?? ''}/${year ?? ''}`;
};

/** Os motivos que a reputação dá no alerta de ataque, com os textos do nó (`reputation-signals.ts`). */
export function demoReputationReasons(finding: FindingDetail): SeverityReason[] {
  const reputation = demoReputation(finding.actor.ip);
  const attack =
    ATTACK_SOURCES.has(finding.source) || finding.mitreTactics.some((tactic) => ATTACK_TACTICS.has(tactic));
  if (reputation === undefined || !attack) return [];
  const date = dateText(reputation.asOf);
  const reasons: SeverityReason[] = [];
  if (reputation.lists.includes('spamhaus_drop')) {
    reasons.push({
      code: 'ip_blocklisted',
      direction: 'info',
      text: `O IP de origem está na lista Spamhaus DROP (redes sequestradas ou de operadores criminosos) de ${date}.`,
    });
  }
  if (reputation.lists.includes('tor_exit')) {
    reasons.push({
      code: 'ip_tor',
      direction: 'info',
      text: `O IP de origem era uma saída da rede Tor em ${date}: quem está atrás dele não se identifica.`,
    });
  }
  if (reputation.sharedIpPossible) {
    const kind = reputation.network === 'mobile' ? 'de operadora móvel' : 'de provedor residencial';
    reasons.push({
      code: 'ip_shared',
      direction: 'info',
      text: `O IP de origem é ${kind}: pode ser compartilhado por muitas pessoas (CGNAT), e bloqueá-lo pode atingir outros usuários.`,
    });
  }
  return reasons;
}
