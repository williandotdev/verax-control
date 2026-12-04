import {
  GetIPSetCommand,
  GetWebACLCommand,
  ListWebACLsCommand,
  type Rule,
  type Statement,
  type WAFV2Client,
} from '@aws-sdk/client-wafv2';
import { WAF_LIMITS, type WafRuleAction, type WafScope } from '@verax/shared';
import { awsErrorName } from '../aws/web-identity.js';
import { normalizeFingerprint, normalizeWafCidr } from './waf-values.js';

/**
 * A leitura do WAF de uma conta, só com chamadas de leitura (`ListWebACLs`, `GetWebACL`, `GetIPSet`),
 * pelos clientes da descoberta (a trava de só leitura, o sinal, o tempo máximo e a fila em toda chamada). Nada é
 * alterado: a Verax nunca escreve nas regras nem nas listas do cliente.
 *
 * - **Onde:** as regiões dadas (as monitoradas e as com recurso), no escopo REGIONAL, e o escopo CLOUDFRONT, que a AWS
 *   atende só em us-east-1.
 * - **As regras:** nome, prioridade e ação de cada uma; as listas de IPs que ela usa (com o `NOT`, que inverte o
 *   sentido), as impressões digitais de TLS que ela compara (`ByteMatchStatement` no `JA4Fingerprint` ou no
 *   `JA3Fingerprint`), se é por taxa e se só usa um grupo de regras (o conteúdo do grupo não é lido).
 * - **As listas:** os IP sets que as regras usam (o ARN na regra traz o nome e o ID; uma lista sem regra não barra nem
 *   libera nada), com o conteúdo, até o teto. A AWS devolve os endereços como foram escritos: cada um é normalizado
 *   (`normalizeWafCidr`), e o que não é faixa é descartado e contado.
 * - **Falhas:** a leitura recusada pelo papel (`AccessDenied`) é a pilha anterior ao modelo 5 (`permission_missing`,
 *   com a ação); outra falha numa região deixa a leitura parcial, e as listas daquela região ficam como estavam.
 */

export type WafSender = Pick<WAFV2Client, 'send'>;
export interface WafClients {
  wafv2(region: string): WafSender;
}

/** A região em que a AWS atende o escopo CLOUDFRONT. */
export const WAF_CLOUDFRONT_REGION = 'us-east-1';

export interface WafIpSetUse {
  arn: string;
  name: string;
  negated: boolean;
}

export interface WafFingerprintRead {
  kind: 'ja4' | 'ja3';
  value: string;
}

export interface WafRuleRead {
  name: string;
  priority: number;
  action: WafRuleAction;
  ipSets: WafIpSetUse[];
  fingerprints: WafFingerprintRead[];
  rateBased: boolean;
  ruleGroup: boolean;
}

export interface WafWebAclRead {
  arn: string;
  id: string;
  name: string;
  region: string;
  scope: WafScope;
  defaultAction: 'allow' | 'block';
  rules: WafRuleRead[];
}

export interface WafIpSetRead {
  arn: string;
  id: string;
  name: string;
  description: string | null;
  region: string;
  scope: WafScope;
  ipVersion: 'IPV4' | 'IPV6';
  /** Normalizados e sem repetição. */
  addresses: string[];
  /** Endereços que não são faixa (descartados). */
  dropped: number;
  truncated: boolean;
}

export interface WafAccountScan {
  webAcls: WafWebAclRead[];
  ipSets: WafIpSetRead[];
  /** Os escopos lidos por inteiro (`REGIONAL:sa-east-1`, `CLOUDFRONT:us-east-1`): só neles uma lista some. */
  complete: Set<string>;
  /** A primeira leitura recusada pelo papel (`wafv2:GetWebACL`), ou null. */
  deniedAction: string | null;
  /** Os códigos das falhas que deixaram a leitura parcial. */
  failures: string[];
  truncated: boolean;
}

export function scopeKey(scope: WafScope, region: string): string {
  return `${scope}:${region}`;
}

const NAME = /^[\w-]{1,128}$/;
const ID = /^[0-9a-f-]{1,64}$/;

function text(value: unknown, max = 2048): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= max ? value : null;
}

/** As partes de um ARN de IP set: `arn:aws:wafv2:<região>:<conta>:(regional|global)/ipset/<nome>/<id>`. */
export function parseIpSetArn(
  arn: string,
): { region: string; accountId: string; scope: WafScope; name: string; id: string } | null {
  const parts = arn.split(':');
  if (parts.length !== 6 || parts[0] !== 'arn' || parts[2] !== 'wafv2') return null;
  const [, , , region = '', accountId = '', resource = ''] = parts;
  const path = resource.split('/');
  if (path.length !== 4 || path[1] !== 'ipset') return null;
  const [kind, , name = '', id = ''] = path;
  if (kind !== 'regional' && kind !== 'global') return null;
  if (!/^\d{12}$/.test(accountId) || !NAME.test(name) || !ID.test(id)) return null;
  return { region, accountId, scope: kind === 'global' ? 'CLOUDFRONT' : 'REGIONAL', name, id };
}

function ruleAction(rule: Rule): WafRuleAction {
  const action = rule.Action;
  if (action === undefined) return 'none';
  if (action.Block !== undefined) return 'block';
  if (action.Allow !== undefined) return 'allow';
  if (action.Count !== undefined) return 'count';
  if (action.Challenge !== undefined) return 'challenge';
  if (action.Captcha !== undefined) return 'captcha';
  return 'none';
}

function searchText(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (value instanceof Uint8Array) return new TextDecoder('utf-8', { fatal: false }).decode(value);
  return null;
}

interface StatementFacts {
  ipSets: Map<string, WafIpSetUse>;
  fingerprints: Map<string, WafFingerprintRead>;
  rateBased: boolean;
  ruleGroup: boolean;
}

/** Percorre a declaração da regra (E, OU, NÃO, por taxa), até 10 níveis. */
function walk(
  statement: Statement | undefined,
  negated: boolean,
  facts: StatementFacts,
  depth: number,
): void {
  if (statement === undefined || depth > 10) return;
  const ipSet = statement.IPSetReferenceStatement;
  if (ipSet !== undefined) {
    const arn = text(ipSet.ARN);
    const parsed = arn === null ? null : parseIpSetArn(arn);
    if (arn !== null && parsed !== null && facts.ipSets.size < 20) {
      facts.ipSets.set(`${arn}|${negated}`, { arn, name: parsed.name, negated });
    }
  }
  const match = statement.ByteMatchStatement;
  if (match !== undefined && !negated) {
    const field = match.FieldToMatch;
    const kind =
      field?.JA4Fingerprint !== undefined ? 'ja4' : field?.JA3Fingerprint !== undefined ? 'ja3' : null;
    const raw = searchText(match.SearchString);
    const value = kind === null || raw === null ? null : normalizeFingerprint(kind, raw);
    if (kind !== null && value !== null && facts.fingerprints.size < WAF_LIMITS.fingerprintsPerRule) {
      facts.fingerprints.set(`${kind}:${value}`, { kind, value });
    }
  }
  for (const inner of statement.AndStatement?.Statements ?? []) walk(inner, negated, facts, depth + 1);
  for (const inner of statement.OrStatement?.Statements ?? []) walk(inner, negated, facts, depth + 1);
  if (statement.NotStatement !== undefined)
    walk(statement.NotStatement.Statement, !negated, facts, depth + 1);
  if (statement.RateBasedStatement !== undefined) {
    facts.rateBased = true;
    walk(statement.RateBasedStatement.ScopeDownStatement, negated, facts, depth + 1);
  }
  if (
    statement.RuleGroupReferenceStatement !== undefined ||
    statement.ManagedRuleGroupStatement !== undefined
  ) {
    facts.ruleGroup = true;
  }
}

/** Uma regra da Web ACL como a leitura a guarda; null se não tem nome ou prioridade. */
export function readRule(rule: Rule): WafRuleRead | null {
  const name = text(rule.Name, 128);
  if (name === null || !NAME.test(name) || typeof rule.Priority !== 'number' || rule.Priority < 0)
    return null;
  const facts: StatementFacts = {
    ipSets: new Map(),
    fingerprints: new Map(),
    rateBased: false,
    ruleGroup: false,
  };
  walk(rule.Statement, false, facts, 0);
  return {
    name,
    priority: rule.Priority,
    action: ruleAction(rule),
    ipSets: [...facts.ipSets.values()],
    fingerprints: [...facts.fingerprints.values()],
    rateBased: facts.rateBased,
    ruleGroup: facts.ruleGroup || rule.OverrideAction !== undefined,
  };
}

/** O tipo de falha: recusa do papel, região indisponível (não habilitada) ou outra. */
function failureKind(error: unknown): 'denied' | 'unavailable' | 'missing' | 'other' {
  const name = awsErrorName(error);
  if (name === 'AccessDenied' || name === 'AccessDeniedException') return 'denied';
  if (name === 'WAFNonexistentItemException') return 'missing';
  if (
    ['UnrecognizedClientException', 'InvalidClientTokenId', 'OptInRequired', 'AuthFailure'].includes(name)
  ) {
    return 'unavailable';
  }
  return 'other';
}

/** Uma ação recusada: a leitura daquele escopo para, e a conta fica com `permission_missing`. */
class WafDenied extends Error {
  constructor(readonly action: string) {
    super(`leitura do WAF recusada: ${action}`);
    this.name = 'WafDenied';
  }
}

async function call<T>(action: string, task: () => Promise<T>): Promise<T | null> {
  try {
    return await task();
  } catch (error) {
    const kind = failureKind(error);
    if (kind === 'denied') throw new WafDenied(action);
    if (kind === 'missing') return null;
    throw error;
  }
}

async function readScope(
  waf: WafSender,
  region: string,
  scope: WafScope,
  budget: { webAcls: number; ipSets: number },
  signal: AbortSignal | undefined,
): Promise<{ webAcls: WafWebAclRead[]; ipSets: WafIpSetRead[]; truncated: boolean }> {
  let truncated = false;
  const webAcls: WafWebAclRead[] = [];
  let marker: string | undefined;
  const summaries: { id: string; name: string; arn: string }[] = [];
  do {
    signal?.throwIfAborted();
    const page = await call('wafv2:ListWebACLs', () =>
      waf.send(new ListWebACLsCommand({ Scope: scope, NextMarker: marker, Limit: 100 })),
    );
    const items = page?.WebACLs ?? [];
    for (const acl of items) {
      const id = text(acl.Id, 64);
      const name = text(acl.Name, 128);
      const arn = text(acl.ARN);
      if (id !== null && name !== null && arn !== null) summaries.push({ id, name, arn });
    }
    marker = items.length === 0 ? undefined : (page?.NextMarker ?? undefined);
  } while (marker !== undefined && summaries.length < budget.webAcls);
  if (marker !== undefined || summaries.length > budget.webAcls) truncated = true;

  for (const summary of summaries.slice(0, budget.webAcls)) {
    signal?.throwIfAborted();
    const out = await call('wafv2:GetWebACL', () =>
      waf.send(new GetWebACLCommand({ Scope: scope, Name: summary.name, Id: summary.id })),
    );
    const acl = out?.WebACL;
    if (acl === undefined) continue;
    const rules = (acl.Rules ?? [])
      .slice(0, WAF_LIMITS.rulesPerWebAcl)
      .flatMap((rule) => {
        const read = readRule(rule);
        return read === null ? [] : [read];
      })
      .sort((a, b) => a.priority - b.priority);
    if ((acl.Rules ?? []).length > WAF_LIMITS.rulesPerWebAcl) truncated = true;
    webAcls.push({
      ...summary,
      region,
      scope,
      defaultAction: acl.DefaultAction?.Block !== undefined ? 'block' : 'allow',
      rules,
    });
  }
  budget.webAcls -= webAcls.length;

  // As listas que as regras usam, pelo ARN (que traz o nome e o ID): uma lista sem regra não barra nem libera nada, e
  // o papel não precisa listar os IP sets da conta.
  const ipSets: WafIpSetRead[] = [];
  const setSummaries = new Map<
    string,
    { id: string; name: string; arn: string; description: string | null }
  >();
  for (const acl of webAcls) {
    for (const rule of acl.rules) {
      for (const use of rule.ipSets) {
        const parsed = parseIpSetArn(use.arn);
        if (parsed === null || parsed.scope !== scope || parsed.region !== region) continue;
        setSummaries.set(use.arn, { id: parsed.id, name: parsed.name, arn: use.arn, description: null });
      }
    }
  }
  if (setSummaries.size > budget.ipSets) truncated = true;

  for (const summary of [...setSummaries.values()].slice(0, budget.ipSets)) {
    signal?.throwIfAborted();
    const out = await call('wafv2:GetIPSet', () =>
      waf.send(new GetIPSetCommand({ Scope: scope, Name: summary.name, Id: summary.id })),
    );
    const set = out?.IPSet;
    if (set === undefined) continue;
    const raw = set.Addresses ?? [];
    const addresses = new Set<string>();
    let dropped = 0;
    for (const value of raw.slice(0, WAF_LIMITS.entriesPerList)) {
      const normalized = typeof value === 'string' ? normalizeWafCidr(value) : null;
      if (normalized === null) dropped += 1;
      else addresses.add(normalized);
    }
    ipSets.push({
      ...summary,
      description: text(set.Description, 256) ?? summary.description,
      region,
      scope,
      ipVersion: set.IPAddressVersion === 'IPV6' ? 'IPV6' : 'IPV4',
      addresses: [...addresses].sort(),
      dropped,
      truncated: raw.length > WAF_LIMITS.entriesPerList,
    });
  }
  budget.ipSets -= ipSets.length;
  return { webAcls, ipSets, truncated };
}

/** Lê o WAF da conta nas regiões dadas e no escopo CLOUDFRONT. */
export async function scanWaf(
  clients: WafClients,
  regions: readonly string[],
  { signal }: { signal?: AbortSignal } = {},
): Promise<WafAccountScan> {
  const scan: WafAccountScan = {
    webAcls: [],
    ipSets: [],
    complete: new Set(),
    deniedAction: null,
    failures: [],
    truncated: false,
  };
  const budget = { webAcls: WAF_LIMITS.webAclsPerAccount, ipSets: WAF_LIMITS.ipSetsPerAccount };
  const targets: { region: string; scope: WafScope }[] = [
    ...regions.map((region) => ({ region, scope: 'REGIONAL' as const })),
    { region: WAF_CLOUDFRONT_REGION, scope: 'CLOUDFRONT' },
  ];
  // Uma região por vez: o teto da conta vale na ordem, e a fila dos clientes já limita as chamadas.
  for (const { region, scope } of targets) {
    signal?.throwIfAborted();
    try {
      const read = await readScope(clients.wafv2(region), region, scope, budget, signal);
      scan.webAcls.push(...read.webAcls);
      scan.ipSets.push(...read.ipSets);
      scan.truncated ||= read.truncated;
      scan.complete.add(scopeKey(scope, region));
    } catch (error) {
      signal?.throwIfAborted();
      if (error instanceof WafDenied) {
        scan.deniedAction ??= error.action;
        continue;
      }
      const kind = failureKind(error);
      // A região não habilitada não tem WAF: nada some dela, e a leitura não fica parcial por isso.
      if (kind === 'unavailable') continue;
      scan.failures.push(awsErrorName(error) || 'erro');
    }
  }
  return scan;
}
