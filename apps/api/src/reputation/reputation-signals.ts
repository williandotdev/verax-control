import type { FindingDraft } from '../alerts/finding-draft.js';
import type { SeveritySignal } from '../alerts/severity-adjust.js';
import { type IpReputationTable, sharedIpReputation } from './ip-reputation.js';

/**
 * Os sinais da reputação do IP de origem na severidade ajustada (`alerts/severity-adjust.ts`), só em alerta de ataque:
 * - IP na DROP da Spamhaus (`ip_blocklisted`) ou saída do Tor (`ip_tor`): elevam, **fracos** (vêm de fora do evento: no
 *   máximo até alto, e nunca a crítico);
 * - IP de operadora móvel ou residencial (`ip_shared`): só informa ("possível IP compartilhado"), para quem pensa em
 *   bloquear.
 *
 * Sem consulta a banco nem à rede: busca em memória. Os textos são fixos (só a data da tabela entra neles); o nome da
 * operadora, que vem do registro do ASN, fica só no detalhe. Com a tabela velha (mais de 90 dias), as listas não dão sinal.
 */

/** As fontes em que todo alerta é tráfego de alguém de fora tentando entrar. */
const ATTACK_SOURCES: ReadonlySet<FindingDraft['logSource']> = new Set([
  'waf',
  'alb',
  'cloudflare_waf',
  'vpc_flow',
]);
/** As táticas do MITRE ATT&CK de quem está do lado de fora: acesso inicial, credenciais e reconhecimento. */
const ATTACK_TACTICS: ReadonlySet<string> = new Set([
  'initial access',
  'credential access',
  'reconnaissance',
  'ta0001',
  'ta0006',
  'ta0043',
]);

/** É um alerta de ataque vindo de fora: as fontes de tráfego (WAF, ALB, Cloudflare, flow logs) ou as táticas de entrada. */
export function isAttackAlert(draft: Pick<FindingDraft, 'logSource' | 'mitreTactics'>): boolean {
  if (ATTACK_SOURCES.has(draft.logSource)) return true;
  return draft.mitreTactics.some((tactic) => ATTACK_TACTICS.has(tactic.trim().toLowerCase()));
}

const dateText = (iso: string): string => {
  const [year, month, day] = iso.slice(0, 10).split('-');
  return `${day ?? ''}/${month ?? ''}/${year ?? ''}`;
};

/** Os sinais da reputação do IP do alerta. Nunca lança: sem tabela, sem IP ou fora de alerta de ataque, nenhum. */
export function reputationSignals(
  draft: Pick<FindingDraft, 'logSource' | 'mitreTactics' | 'sourceIp'>,
  now: Date,
  table: () => IpReputationTable | null = sharedIpReputation,
): SeveritySignal[] {
  if (draft.sourceIp === null || !isAttackAlert(draft)) return [];
  try {
    const lookup = table();
    const reputation = lookup?.reputationOf(draft.sourceIp) ?? null;
    if (lookup === null || reputation === null) return [];
    const signals: SeveritySignal[] = [];
    const date = dateText(reputation.asOf);
    if (!lookup.isStale(now.getTime())) {
      if (reputation.lists.includes('spamhaus_drop')) {
        signals.push({
          code: 'ip_blocklisted',
          direction: 'up',
          strength: 'weak',
          text: `O IP de origem está na lista Spamhaus DROP (redes sequestradas ou de operadores criminosos) de ${date}.`,
        });
      }
      if (reputation.lists.includes('tor_exit')) {
        signals.push({
          code: 'ip_tor',
          direction: 'up',
          strength: 'weak',
          text: `O IP de origem era uma saída da rede Tor em ${date}: quem está atrás dele não se identifica.`,
        });
      }
    }
    if (reputation.sharedIpPossible) {
      const kind = reputation.network === 'mobile' ? 'de operadora móvel' : 'de provedor residencial';
      signals.push({
        code: 'ip_shared',
        direction: 'info',
        strength: 'weak',
        text: `O IP de origem é ${kind}: pode ser compartilhado por muitas pessoas (CGNAT), e bloqueá-lo pode atingir outros usuários.`,
      });
    }
    return signals;
  } catch {
    return [];
  }
}
