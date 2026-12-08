import { createHash } from 'node:crypto';
import { WAF_IOC_JA4_RULE } from '@verax/shared';
import { type FindingDraft, severityOfLevel } from '../alerts/finding-draft.js';
import { detectionResource, TENANT_RULES } from '../detection-rules/tenant-rules.js';
import type { WafHit } from './detections.js';
import { type WafEvidence, type WafEvidenceContext, wafEvidenceOf } from './evidence.js';
import { WAF_INSIGHTS_RULES } from './rules.js';

/**
 * De detecção a achado. A fonte é `waf` (`FINDING_SOURCES`, a mesma dos alertas do WAF lidos pelo Wazuh), o sistema é
 * `aws` (o worker), e a evidência fica no lugar do evento bruto, que não existe.
 *
 * **Chave:** `aws/<conta>/wafq:<sha40(regra|grupo|impressão|família|rota|regra gerenciada|nível)>`; a versão é a hora cheia
 * (UTC) da última atividade, como no ALB: um achado em aberto por ator, e no máximo uma reincidência por hora depois da
 * triagem. O nível entra na chave: a escalada é um achado novo, com o aviso dela.
 *
 * **Recurso:** o grupo do log do WAF (`waf-logs:<grupo>`), que junta no caso os achados da mesma regra no mesmo WAF; na
 * 990603, a regra do cliente (`detection:<id>`), como as outras de IOC. O endereço só vai no achado quando a detecção é de
 * um endereço só: a de muitos (proxies residenciais) não aponta nenhum, e não vira bloqueio de IP.
 */
export interface WafFindingDraft extends FindingDraft {
  logSource: 'waf';
  evidence: WafEvidence;
}

export interface WafSource {
  tenantId: string;
  /** A conta AWS (12 algarismos). */
  accountId: string;
  region: string;
  logGroup: string;
}

const iso = (ms: number): string => new Date(ms).toISOString();
const hourOf = (ms: number): string => iso(Math.floor(ms / 3_600_000) * 3_600_000);
const unique = (values: readonly string[]): string[] => [...new Set(values)].sort();

export function wafFindingKey(source: WafSource, hit: WafHit): string {
  const identity = [
    hit.rule,
    source.logGroup,
    hit.ja4 ?? '',
    hit.family ?? '',
    // A rota separa só a enumeração (cada rota é um alvo); nas outras, trocar de rota não faz outro achado.
    hit.rule === '990704' ? (hit.route?.masked ?? '') : '',
    hit.managed ?? '',
    hit.ioc?.id ?? '',
    String(hit.level),
  ].join('|');
  const digest = createHash('sha256').update(identity, 'utf8').digest('hex').slice(0, 40);
  return `aws/${source.accountId}/wafq:${digest}`;
}

/** O nome do evento: só códigos e contagens (nada que o atacante escreveu, fora a rota já mascarada). */
function eventNameOf(hit: WafHit): string {
  const parts: string[] = [];
  if (hit.ioc !== undefined) parts.push(hit.ioc.name);
  if (hit.ja4 !== null) parts.push(`JA4 ${hit.ja4}`);
  if (hit.family !== null) parts.push(hit.family);
  if (hit.managed !== null) parts.push(hit.managed);
  if (hit.route !== null && hit.rule !== '990702' && hit.rule !== WAF_IOC_JA4_RULE)
    parts.push(hit.route.masked);
  parts.push(`${hit.counters.requests} req.`);
  if (hit.counters.clients > 1) parts.push(`${hit.counters.clients} IPs`);
  return parts.join(' · ').slice(0, 256);
}

export function toWafFindingDraft(
  source: WafSource,
  hit: WafHit,
  context: Omit<WafEvidenceContext, 'logGroup'>,
): WafFindingDraft {
  const key = wafFindingKey(source, hit);
  const version = hourOf(hit.lastMs);
  const rule = hit.rule === WAF_IOC_JA4_RULE ? null : WAF_INSIGHTS_RULES[hit.rule];
  const ioc = rule === null;
  const title = rule === null ? TENANT_RULES[WAF_IOC_JA4_RULE].title : rule.title;
  const tactics = rule === null ? [] : rule.tactics;
  return {
    tenantId: source.tenantId,
    accountId: source.accountId,
    source: 'aws',
    sourceEventId: key,
    occurredAt: iso(hit.lastMs),
    severity: severityOfLevel(hit.level),
    ruleId: hit.rule,
    ruleLevel: hit.level,
    title,
    logSource: 'waf',
    eventName: eventNameOf(hit),
    region: source.region,
    resource: ioc && hit.ioc !== undefined ? detectionResource(hit.ioc.id) : `waf-logs:${source.logGroup}`,
    actorUser: null,
    actorType: null,
    accessKeyId: null,
    sourceIp: hit.client,
    mitreTactics: unique(tactics),
    mitreTechniques: unique(hit.techniques),
    recurrence: { lastSeenAt: version, chainKey: key, sourceEventId: `${key}@${version}` },
    evidence: wafEvidenceOf(hit, { ...context, logGroup: source.logGroup }),
  };
}
