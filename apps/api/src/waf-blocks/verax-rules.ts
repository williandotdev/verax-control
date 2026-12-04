import {
  WAF_VERAX_SET_NAMES,
  type WafBlockMode,
  type WafVeraxRule,
  type WafWebAclSummary,
  wafStepOf,
} from '@verax/shared';

const MODE_OF_SET = new Map<string, WafBlockMode>(
  (Object.entries(WAF_VERAX_SET_NAMES) as [WafBlockMode, Record<string, string>][]).flatMap(([mode, names]) =>
    Object.values(names).map((name) => [name, mode] as const),
  ),
);

type RuleSummary = WafWebAclSummary['rules'][number];

/** Uma liberação por lista de IPs (o escritório, a CDN): a regra da Verax vem depois dela. */
function isListAllow(rule: RuleSummary): boolean {
  return rule.action === 'allow' && rule.ipSets.some((set) => !set.negated);
}

/** Uma liberação ampla (por país, cabeçalho...): a regra da Verax vem antes dela. */
function isBroadAllow(rule: RuleSummary): boolean {
  return rule.action === 'allow' && !isListAllow(rule);
}

/**
 * As regras das Web ACLs lidas que usam uma lista da Verax: o degrau (a ação da regra: contar, desafiar ou bloquear) e
 * a posição. A regra da Verax precisa vir depois das liberações por lista de IPs (o escritório, a CDN): um IP liberado
 * pelo cliente seria barrado antes de chegar à liberação (`allowRulesAfter`). E antes das liberações amplas (por país,
 * sem lista de IPs): o tráfego liberado por elas não chega à regra da Verax (`broadAllowsBefore`).
 */
export function veraxRulesOf(webAcls: readonly WafWebAclSummary[]): WafVeraxRule[] {
  const rules: WafVeraxRule[] = [];
  for (const acl of webAcls) {
    for (const rule of acl.rules) {
      const mode = rule.ipSets
        .filter((set) => !set.negated)
        .map((set) => MODE_OF_SET.get(set.name))
        .find((value) => value !== undefined);
      if (mode === undefined) continue;
      rules.push({
        webAclName: acl.name,
        region: acl.region,
        scope: acl.scope,
        ruleName: rule.name,
        priority: rule.priority,
        action: rule.action,
        mode,
        step: wafStepOf(rule.action),
        allowRulesAfter: acl.rules
          .filter((other) => isListAllow(other) && other.priority > rule.priority)
          .map((other) => other.name)
          .slice(0, 50),
        broadAllowsBefore: acl.rules
          .filter((other) => isBroadAllow(other) && other.priority < rule.priority)
          .map((other) => other.name)
          .slice(0, 50),
      });
    }
  }
  return rules.slice(0, 20);
}

/**
 * A prioridade sugerida para a regra nova: a primeira livre depois da última liberação por lista de IPs (ou do começo,
 * sem nenhuma). Se ela cair depois de uma liberação ampla, a tela avisa para renumerar.
 */
export function suggestedPriority(acl: WafWebAclSummary): number {
  const used = new Set(acl.rules.map((rule) => rule.priority));
  const allows = acl.rules.filter(isListAllow).map((rule) => rule.priority);
  let priority = allows.length > 0 ? Math.max(...allows) + 1 : 0;
  while (used.has(priority)) priority += 1;
  return priority;
}
