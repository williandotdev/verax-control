import type { WafBlockGuard, WafBlockGuardResult, WafVeraxRule } from '@verax/shared';
import { type Ip, parseCidr, parseIp } from '../weblogs/ip.js';
import { formatIp, valueContains } from './waf-values.js';

/**
 * As travas do bloqueio de um IP, puras: o serviço junta os fatos (o WAF lido, a pilha, as listas, o tráfego) e esta
 * função decide cada trava. Nenhuma depende de outra: a tela mostra todas, as que passaram e as que falharam.
 */

/** Regras de detecção sem um IP único por trás (a força bruta distribuída): o botão não aparece. */
export const DISTRIBUTED_RULES: ReadonlySet<string> = new Set(['990407']);

/**
 * Faixas de uso especial (RFC 6890 e sucessoras) que nunca são bloqueadas: privadas, loopback, link-local, CGNAT
 * (100.64/10, o endereço da operadora, compartilhado por muitos clientes), multicast, reservadas e as de transição. As
 * de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) ficam de fora de propósito: não são
 * roteáveis (bloqueá-las não barra ninguém) e são as que os testes e a demonstração usam.
 */
export const SPECIAL_PURPOSE_RANGES = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::/128',
  '::1/128',
  '100::/64',
  '2002::/16',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
] as const;

export interface GuardFacts {
  nodeEnabled: boolean;
  tenantEnabled: boolean;
  /** A pilha do bloqueio está pronta na conta (o papel e a etiqueta das listas). */
  blockerReady: boolean;
  /** As regras que usam a lista de bloqueio da Verax nas Web ACLs lidas. */
  rules: readonly WafVeraxRule[];
  /** O IP de origem do alerta, como veio. */
  ip: string | null;
  ruleId: string;
  /** As listas de liberação do cliente que contêm o IP (`ipContainment(...).allowed`). */
  allowedBy: readonly string[];
  /** As listas que pedem para não bloquear ("Do not auto-block") que contêm o IP. */
  protectedBy: readonly string[];
  /** A CDN dona do endereço (CloudFront, Cloudflare), pelas faixas publicadas. */
  cdn: string | null;
  /** O que nunca é bloqueado, do node.conf: IPs de saída da Verax, health checks (faixas). */
  neverCidrs: readonly string[];
  /** As fontes confiáveis do cliente (proxies, parceiros) cadastradas nos ataques web. */
  trustedCidrs: readonly string[];
  openEntries: number;
  maxEntries: number;
  shared: { suspected: boolean; reasons: readonly string[] };
  /** A confirmação explícita do IP compartilhado. */
  confirmShared: boolean;
}

function inAny(ip: Ip, cidrs: readonly string[]): string | null {
  for (const cidr of cidrs) {
    const parsed = parseCidr(cidr);
    if (parsed !== null && valueContains(cidr, ip)) return cidr;
  }
  return null;
}

/** O endereço único do texto (sem faixa), ou null. */
export function singleAddress(text: string | null): Ip | null {
  if (text === null || text.includes('/')) return null;
  return parseIp(text.trim());
}

/** O endereço como entrada da lista: `/32` ou `/128`. */
export function hostEntry(ip: Ip): string {
  return `${formatIp(ip)}/${ip.version === 4 ? 32 : 128}`;
}

export function evaluateGuards(facts: GuardFacts): WafBlockGuardResult[] {
  const ip = singleAddress(facts.ip);
  const result = (guard: WafBlockGuard, ok: boolean, detail: string | null = null): WafBlockGuardResult => ({
    guard,
    ok,
    detail: ok ? null : detail,
  });
  const blockRules = facts.rules.filter((rule) => rule.mode === 'block');
  const special = ip === null ? null : inAny(ip, SPECIAL_PURPOSE_RANGES);
  const never = ip === null ? null : inAny(ip, facts.neverCidrs);
  const trusted = ip === null ? null : inAny(ip, facts.trustedCidrs);
  return [
    result('node_enabled', facts.nodeEnabled, 'desligado no servidor (WAF_BLOCKING)'),
    result('tenant_enabled', facts.tenantEnabled, 'desligado para este cliente'),
    result('blocker_ready', facts.blockerReady, 'a pilha verax-control-blocker não está pronta'),
    result('rule_present', blockRules.length > 0, 'nenhuma regra da Web ACL usa a lista da Verax'),
    result(
      'single_ip_alert',
      facts.ip !== null && !DISTRIBUTED_RULES.has(facts.ruleId),
      'ataque distribuído, sem um IP único',
    ),
    result('single_address', ip !== null, 'não é um endereço único (/32 ou /128)'),
    result('public_address', ip !== null && special === null, special ?? 'endereço inválido'),
    result('not_customer_allowed', facts.allowedBy.length === 0, facts.allowedBy.join(', ').slice(0, 200)),
    result('not_protected_list', facts.protectedBy.length === 0, facts.protectedBy.join(', ').slice(0, 200)),
    result('not_cdn', facts.cdn === null, facts.cdn),
    result('not_never_list', never === null, never),
    result('not_trusted_source', trusted === null, trusted),
    result(
      'capacity',
      facts.openEntries < facts.maxEntries,
      `${facts.openEntries} de ${facts.maxEntries} entradas em uso`,
    ),
    result(
      'not_shared',
      !facts.shared.suspected || facts.confirmShared,
      facts.shared.reasons.join('; ').slice(0, 200) || 'sinal de IP compartilhado',
    ),
  ];
}

/** Todas passaram. */
export function guardsPass(results: readonly WafBlockGuardResult[]): boolean {
  return results.every((item) => item.ok);
}
