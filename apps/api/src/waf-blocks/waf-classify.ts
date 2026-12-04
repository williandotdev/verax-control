import {
  isProtectedWafListDescription,
  WAF_VERAX_LIST_PREFIX,
  type WafEntryKind,
  type WafListKind,
  type WafListOrigin,
  type WafListUsage,
  type WafRuleAction,
  type WafScope,
  type WafWebAclSummary,
} from '@verax/shared';
import type { WafAccountScan, WafWebAclRead } from './waf-read.js';
import { scopeKey } from './waf-read.js';

/**
 * Do que a leitura achou ao que a tela mostra: cada lista (IP set ou regra de impressões digitais) com o uso pelas
 * regras e a origem, e a diferença entre o que está na lista agora e o que estava (as entradas novas e as que saíram).
 * Tudo puro: o banco fica com a tarefa (`waf-blocks-job.ts`).
 */

/** Uma regra que usa a lista. */
export interface WafListUse {
  webAcl: string;
  webAclArn: string;
  rule: string;
  priority: number;
  action: WafRuleAction;
  negated: boolean;
}

export interface WafEntryValue {
  kind: WafEntryKind;
  value: string;
}

export interface ScannedList {
  kind: WafListKind;
  key: string;
  name: string;
  description: string | null;
  region: string;
  scope: WafScope;
  awsId: string | null;
  ipVersion: 'IPV4' | 'IPV6' | null;
  entries: WafEntryValue[];
  truncated: boolean;
  uses: WafListUse[];
}

/** O sentido da regra para quem está na lista: o `NOT` inverte liberação e bloqueio, e tira o resto. */
function effectiveUse(use: WafListUse): WafListUsage | null {
  if (use.action === 'allow') return use.negated ? null : 'allow';
  if (use.action === 'block') return use.negated ? 'allow' : 'block';
  if (use.action === 'challenge' || use.action === 'captcha') return use.negated ? null : 'challenge';
  if (use.action === 'count') return use.negated ? null : 'count';
  return null;
}

const USAGE_ORDER: readonly WafListUsage[] = ['allow', 'block', 'challenge', 'count'];

/**
 * Para que a lista serve: o uso mais conservador entre as regras que a usam (liberação antes de bloqueio, bloqueio
 * antes de desafio, desafio antes de contagem). Sem regra, `unused`.
 */
export function listUsage(uses: readonly WafListUse[]): WafListUsage {
  const found = new Set(uses.map(effectiveUse));
  return USAGE_ORDER.find((usage) => found.has(usage)) ?? 'unused';
}

/** Saídas da lista em 7 dias a partir das quais ela é tratada como de uma automação (entradas com prazo). */
export const AUTOMATION_CHURN = 10;

/**
 * De quem é a lista. A Verax: o nome começa com `verax-` (as listas da pilha). A automação do cliente: o nome ou a
 * descrição falam em automação (`auto`, como `BloquearAuto` e `Block-AutoJA4`), ou a lista gira (ao menos
 * `AUTOMATION_CHURN` entradas saíram em 7 dias). O resto é manual do cliente.
 */
export function listOrigin(name: string, description: string | null, recentRemovals: number): WafListOrigin {
  if (name.toLowerCase().startsWith(WAF_VERAX_LIST_PREFIX)) return 'verax';
  // Sem expressão regular: "auto" no nome, ou na descrição que não é um pedido para não bloquear ("Do not auto-block").
  const named = name.toLowerCase().includes('auto');
  const described =
    description !== null &&
    description.toLowerCase().includes('auto') &&
    !isProtectedWafListDescription(description);
  if (named || described) return 'customer_automation';
  return recentRemovals >= AUTOMATION_CHURN ? 'customer_automation' : 'customer_manual';
}

export function isProtectedList(description: string | null): boolean {
  return isProtectedWafListDescription(description);
}

/** As regras de cada IP set, pelo ARN. */
function usesByIpSet(webAcls: readonly WafWebAclRead[]): Map<string, WafListUse[]> {
  const uses = new Map<string, WafListUse[]>();
  for (const acl of webAcls) {
    for (const rule of acl.rules) {
      for (const ipSet of rule.ipSets) {
        const list = uses.get(ipSet.arn) ?? [];
        list.push({
          webAcl: acl.name,
          webAclArn: acl.arn,
          rule: rule.name,
          priority: rule.priority,
          action: rule.action,
          negated: ipSet.negated,
        });
        uses.set(ipSet.arn, list);
      }
    }
  }
  return uses;
}

/** As listas da leitura: cada IP set e cada regra que compara impressões digitais de TLS. */
export function scannedLists(scan: Pick<WafAccountScan, 'webAcls' | 'ipSets'>): ScannedList[] {
  const uses = usesByIpSet(scan.webAcls);
  const lists: ScannedList[] = scan.ipSets.map((set) => ({
    kind: 'ip_set',
    key: set.arn,
    name: set.name,
    description: set.description,
    region: set.region,
    scope: set.scope,
    awsId: set.id,
    ipVersion: set.ipVersion,
    entries: set.addresses.map((value) => ({ kind: 'ip', value })),
    truncated: set.truncated,
    uses: uses.get(set.arn) ?? [],
  }));
  for (const acl of scan.webAcls) {
    for (const rule of acl.rules) {
      if (rule.fingerprints.length === 0) continue;
      lists.push({
        kind: 'fingerprint_rule',
        key: `${acl.arn}#${rule.name}`,
        name: rule.name,
        description: null,
        region: acl.region,
        scope: acl.scope,
        awsId: null,
        ipVersion: null,
        entries: rule.fingerprints.map(({ kind, value }) => ({ kind, value })),
        truncated: false,
        uses: [
          {
            webAcl: acl.name,
            webAclArn: acl.arn,
            rule: rule.name,
            priority: rule.priority,
            action: rule.action,
            negated: false,
          },
        ],
      });
    }
  }
  return lists;
}

/** Se a lista estava num escopo lido por inteiro (só então ela pode ter sumido). */
export function wasFullyRead(
  list: { scope: string; region: string },
  complete: ReadonlySet<string>,
): boolean {
  return complete.has(scopeKey(list.scope as WafScope, list.region));
}

/**
 * A diferença entre os valores ativos guardados e os da leitura: os que entraram (novos) e os que saíram (pelo id da
 * linha). Um valor repetido conta uma vez.
 */
export function diffEntries(
  active: readonly { id: string; value: string }[],
  current: readonly WafEntryValue[],
): { added: WafEntryValue[]; removed: string[] } {
  const now = new Map(current.map((entry) => [entry.value, entry]));
  const before = new Set(active.map((entry) => entry.value));
  const added = [...now.values()].filter((entry) => !before.has(entry.value));
  const removed = active.filter((entry) => !now.has(entry.value)).map((entry) => entry.id);
  return { added, removed };
}

/** O resumo das Web ACLs para a tela (os nomes das listas, sem os ARNs). */
export function webAclSummaries(webAcls: readonly WafWebAclRead[], readAt: Date): WafWebAclSummary[] {
  return webAcls.map((acl) => ({
    name: acl.name,
    region: acl.region,
    scope: acl.scope,
    defaultAction: acl.defaultAction,
    rules: acl.rules.map((rule) => ({
      name: rule.name,
      priority: rule.priority,
      action: rule.action,
      ipSets: rule.ipSets.map(({ name, negated }) => ({ name, negated })),
      fingerprints: rule.fingerprints.length,
      rateBased: rule.rateBased,
      ruleGroup: rule.ruleGroup,
    })),
    readAt: readAt.toISOString(),
  }));
}
