import {
  SHARED_INTEL_MAX_REPORTED,
  SHARED_INTEL_MAX_TOOLS,
  SHARED_INTEL_TOOLS,
  SHARED_INTEL_VALIDITY_DAYS,
  type SharedIntelReported,
  type SharedIntelTool,
  sharedIntelIpValue,
  sharedIntelReportedSchema,
} from '@verax/shared';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';
import { IpIndex } from '../detection-rules/ip-index.js';
import {
  IOC_FINDING_SOURCES,
  SHARED_ALB_RULE,
  SHARED_FINDING_RULE,
} from '../detection-rules/tenant-rules.js';
import { indicatorAddress, isExcludedOnNode } from './excluded-networks.js';

/**
 * Os indicadores que o nó manda para a inteligência compartilhada: os dos alertas que uma pessoa encerrou como **ataque
 * confirmado** num incidente. O critério (fase 1), alerta por alerta:
 *
 * - o alerta está num incidente (só nasce quando alguém com `incidents:write` promove alertas: a taxonomia do produto
 *   chama o incidente de "ameaça confirmada");
 * - e foi resolvido (`resolved`) com o desfecho de ataque: verdadeiro positivo (`true_positive`) ou contido
 *   (`contained`). Estar no incidente não basta: a promoção leva todos os alertas pendentes do caso, e os casos de
 *   trilha (CloudTrail, auditoria da GCP e do Cloudflare) juntam por regra e ator, com qualquer IP, inclusive o do
 *   escritório do próprio cliente. Aberto, em análise, legítimo e os motivos `false_positive`, `expected` e `duplicate`
 *   ficam de fora;
 * - de uma fonte de detecção, em que o endereço é de quem agiu (as do IOC, `IOC_FINDING_SOURCES`, e o balanceador), nos
 *   últimos `SHARED_INTEL_VALIDITY_DAYS` dias;
 * - fora os alertas da própria inteligência compartilhada (990604 e 990605): o que veio de outro cliente não volta como
 *   confirmação deste.
 *
 * Do alerta sai só o endereço (o IPv4, ou a rede /64 do IPv6), as famílias de ferramenta de ataque que a evidência do
 * balanceador viu e os dias (UTC) da primeira e da última vez. Ficam de fora os endereços das faixas reservadas, dos
 * grandes provedores de nuvem e CDN, das redes possivelmente compartilhadas (`excluded-networks.ts`) e das listas de
 * isenção do próprio cliente (`allow`). Nada do cliente vai junto: nem conta, usuário, rota, host, horário ou o id dele.
 */

const DAY_MS = 24 * 60 * 60 * 1000;
/** Os alertas lidos numa montagem (os mais recentes): sobra para os 300 indicadores. */
const MAX_FINDINGS = 5_000;
const DETECTION_SOURCES = [...IOC_FINDING_SOURCES, 'alb'] as const;
/** O desfecho de ataque confirmado (`CLOSE_REASONS_BY_STATUS.resolved` sem os que dizem que não era ataque). */
const CONFIRMED_REASONS = ['true_positive', 'contained'];
const TOOLS: ReadonlySet<string> = new Set(SHARED_INTEL_TOOLS);

const dayOf = (at: Date): string => at.toISOString().slice(0, 10);

/** As famílias de ferramenta de ataque da evidência do balanceador (`userAgents.families`), se houver. */
function toolsOf(evidence: unknown): SharedIntelTool[] {
  if (typeof evidence !== 'object' || evidence === null) return [];
  const agents = (evidence as { userAgents?: { families?: unknown } }).userAgents;
  const families = Array.isArray(agents?.families) ? agents.families : [];
  return families.filter(
    (family): family is SharedIntelTool => typeof family === 'string' && TOOLS.has(family),
  );
}

/**
 * As faixas das listas de isenção (`allow`) do cliente: o que ele diz ser legítimo nunca sai como indicador nem acusa
 * ninguém nele. `index` tem as faixas; `within64` as redes /64 que têm uma faixa IPv6 isenta mais estreita dentro (o
 * parceiro `2001:db8:1:2::50/128` isenta o indicador `2001:db8:1:2::/64`, que o contém).
 */
export interface TenantAllow {
  index: IpIndex;
  within64: ReadonlySet<string>;
}

export async function tenantAllow(prisma: PrismaService, tenantId: string, now: Date): Promise<TenantAllow> {
  const db = scopeToTenant(prisma, tenantId);
  const entries = await db.detectionListEntry.findMany({
    where: {
      list: { kind: 'ip_cidr', purpose: 'allow' },
      OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
    },
    select: { value: true },
    take: 100_000,
  });
  const index = new IpIndex();
  const within64 = new Set<string>();
  for (const entry of entries) {
    index.add(entry.value);
    const [address = '', prefix] = entry.value.split('/');
    if (address.includes(':') && Number(prefix ?? '128') >= 64) {
      const network = sharedIntelIpValue(address);
      if (network !== null) within64.add(network);
    }
  }
  return { index, within64 };
}

/** O indicador de endereço tem algum endereço em comum com uma faixa isenta do cliente. */
export function allowCovers(allow: TenantAllow, value: string): boolean {
  return allow.index.hasText(indicatorAddress(value)) || allow.within64.has(value);
}

/** Os indicadores confirmados do cliente, os mais recentes primeiro, até `SHARED_INTEL_MAX_REPORTED`. */
export async function confirmedIndicators(
  prisma: PrismaService,
  tenantId: string,
  now: Date,
): Promise<SharedIntelReported[]> {
  const db = scopeToTenant(prisma, tenantId);
  const findings = await db.finding.findMany({
    where: {
      incidentId: { not: null },
      sourceIp: { not: null },
      status: 'resolved',
      closeReason: { in: CONFIRMED_REASONS },
      logSource: { in: [...DETECTION_SOURCES] },
      ruleId: { notIn: [SHARED_ALB_RULE, SHARED_FINDING_RULE] },
      occurredAt: { gte: new Date(now.getTime() - SHARED_INTEL_VALIDITY_DAYS * DAY_MS) },
    },
    select: { id: true, sourceIp: true, occurredAt: true, logSource: true },
    orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
    take: MAX_FINDINGS,
  });
  if (findings.length === 0) return [];
  // As ferramentas só existem na evidência dos alertas do balanceador: lida só deles (poucos num incidente).
  const albIds = findings.filter((finding) => finding.logSource === 'alb').map((finding) => finding.id);
  const evidence = new Map(
    albIds.length === 0
      ? []
      : (
          await db.findingEvidence.findMany({
            where: { findingId: { in: albIds } },
            select: { findingId: true, data: true },
          })
        ).map((row) => [row.findingId, row.data] as const),
  );
  const allow = await tenantAllow(prisma, tenantId, now);
  const today = dayOf(now);
  const byValue = new Map<string, { first: string; last: string; tools: Set<SharedIntelTool> }>();
  const verdicts = new Map<string, boolean>();
  for (const finding of findings) {
    if (finding.sourceIp === null) continue;
    const value = sharedIntelIpValue(finding.sourceIp);
    if (value === null) continue;
    let usable = verdicts.get(value);
    if (usable === undefined) {
      usable = !isExcludedOnNode(value) && !allowCovers(allow, value);
      verdicts.set(value, usable);
    }
    if (!usable) continue;
    // O dia do alerta, nunca depois de hoje (o relógio da origem pode estar adiantado).
    const day = dayOf(finding.occurredAt) > today ? today : dayOf(finding.occurredAt);
    const held = byValue.get(value);
    const tools = toolsOf(evidence.get(finding.id));
    if (held === undefined) {
      byValue.set(value, { first: day, last: day, tools: new Set(tools) });
      continue;
    }
    if (day < held.first) held.first = day;
    if (day > held.last) held.last = day;
    for (const tool of tools) held.tools.add(tool);
  }
  const indicators: SharedIntelReported[] = [];
  for (const [value, held] of byValue) {
    const parsed = sharedIntelReportedSchema.safeParse({
      kind: 'ip',
      value,
      tools: [...held.tools].sort().slice(0, SHARED_INTEL_MAX_TOOLS),
      firstSeen: held.first,
      lastSeen: held.last,
    });
    if (parsed.success) indicators.push(parsed.data);
  }
  indicators.sort((a, b) => b.lastSeen.localeCompare(a.lastSeen) || a.value.localeCompare(b.value));
  return indicators.slice(0, SHARED_INTEL_MAX_REPORTED);
}
