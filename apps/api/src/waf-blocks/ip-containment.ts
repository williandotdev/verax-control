import type {
  IpContainment,
  IpContainmentMatch,
  WafListKind,
  WafListOrigin,
  WafListUsage,
} from '@verax/shared';
import { z } from 'zod';
import type { Prisma } from '../generated/prisma/client.js';
import { parseIp } from '../weblogs/ip.js';
import { formatIp, valueContains } from './waf-values.js';

/**
 * O IP já está contido no WAF do cliente? A resposta reutilizável da leitura do WAF (`waf-blocks-job.ts`): o selo no
 * alerta e, na triagem por desfecho, o rebaixamento de um alerta cujo IP já está barrado.
 *
 * ```ts
 * ipContainment(db, '203.0.113.7')          // um IP
 * ipContainmentMany(db, ['203.0.113.7', ...]) // vários, numa consulta só (a triagem em lote)
 * ```
 *
 * - `db` é o cliente do escopo do cliente: `prisma.scoped()` na API ou `prisma.forTenant(id)` num job. Nunca o cliente
 *   sem escopo: a consulta não filtra o cliente por conta própria.
 * - `blocked`: as listas ativas que contêm o IP e que uma regra Block usa (sem `NOT`), com a regra, a Web ACL, a
 *   prioridade e "na lista desde".
 * - `allowed`: as listas de liberação que o contêm (regra Allow, ou Block com a lista negada).
 * - `contained`: há um bloqueio que vale, isto é, sem uma regra Allow de prioridade anterior na mesma Web ACL que libere
 *   o IP antes (`shadowedBy`). Só o bloqueio conta: desafio (Challenge/CAPTCHA) e contagem não contêm.
 * - O IP do alerta é comparado com as faixas (`203.0.113.0/24` contém `203.0.113.7`); um texto que não é endereço
 *   devolve tudo vazio.
 *
 * Só o que a última leitura viu: uma lista que sumiu ou uma entrada que saiu não conta.
 */

export type WafContainmentDb = Pick<Prisma.TransactionClient, 'wafList' | 'wafListEntry' | 'wafRead'>;

const useSchema = z.object({
  webAcl: z.string().regex(/^[\w-]{1,128}$/),
  webAclArn: z.string().max(2048),
  rule: z.string().regex(/^[\w-]{1,128}$/),
  priority: z.number().int().min(0),
  action: z.enum(['allow', 'block', 'count', 'challenge', 'captcha', 'none']),
  negated: z.boolean(),
});
type Use = z.infer<typeof useSchema>;

function usesOf(json: unknown): Use[] {
  if (!Array.isArray(json)) return [];
  return json.flatMap((item) => {
    const parsed = useSchema.safeParse(item);
    return parsed.success ? [parsed.data] : [];
  });
}

interface Candidate {
  value: string;
  firstSeenAt: Date;
  list: {
    name: string;
    kind: string;
    usage: string;
    origin: string;
    usedBy: unknown;
  };
}

function empty(ip: string | null, readAt: Date | null): IpContainment {
  return { ip, contained: false, blocked: [], allowed: [], readAt: readAt?.toISOString() ?? null };
}

/** As entradas ativas de IP que podem conter algum dos endereços: o próprio endereço (`/32`, `/128`) e as faixas. */
async function candidates(db: WafContainmentDb, hosts: readonly string[]): Promise<Candidate[]> {
  return db.wafListEntry.findMany({
    where: {
      kind: 'ip',
      removedAt: null,
      list: { missingSince: null, usage: { in: ['allow', 'block'] } },
      OR: [
        { value: { in: [...hosts] } },
        { AND: [{ NOT: { value: { endsWith: '/32' } } }, { NOT: { value: { endsWith: '/128' } } }] },
      ],
    },
    select: {
      value: true,
      firstSeenAt: true,
      list: { select: { name: true, kind: true, usage: true, origin: true, usedBy: true } },
    },
    take: 20_000,
  });
}

function matchesOf(ipText: string, rows: readonly Candidate[]): Pick<IpContainment, 'blocked' | 'allowed'> {
  const ip = parseIp(ipText);
  if (ip === null) return { blocked: [], allowed: [] };
  const blocked: (IpContainmentMatch & { webAclArn: string })[] = [];
  const allowed: (IpContainmentMatch & { webAclArn: string; trueAllow: boolean })[] = [];
  for (const row of rows) {
    if (!valueContains(row.value, ip)) continue;
    for (const use of usesOf(row.list.usedBy)) {
      const base = {
        listName: row.list.name,
        listKind: row.list.kind as WafListKind,
        usage: row.list.usage as WafListUsage,
        origin: row.list.origin as WafListOrigin,
        value: row.value,
        since: row.firstSeenAt.toISOString(),
        webAclName: use.webAcl,
        ruleName: use.rule,
        priority: use.priority,
        shadowedBy: null,
        webAclArn: use.webAclArn,
      };
      if (use.action === 'block' && !use.negated) blocked.push(base);
      else if (use.action === 'allow' && !use.negated) allowed.push({ ...base, trueAllow: true });
      else if (use.action === 'block' && use.negated) allowed.push({ ...base, trueAllow: false });
    }
  }
  const strip = <T extends { webAclArn: string }>({ webAclArn: _arn, ...rest }: T) => rest;
  return {
    blocked: blocked
      .map((match) => {
        // Uma regra Allow anterior na mesma Web ACL termina a avaliação antes: o bloqueio não vale.
        const shadow = allowed
          .filter(
            (allow) =>
              allow.trueAllow && allow.webAclArn === match.webAclArn && allow.priority < match.priority,
          )
          .sort((a, b) => a.priority - b.priority)[0];
        return { ...strip(match), shadowedBy: shadow?.ruleName ?? null };
      })
      .sort((a, b) => a.since.localeCompare(b.since))
      .slice(0, 50),
    allowed: allowed
      .map(({ trueAllow: _allow, ...match }) => strip(match))
      .sort((a, b) => a.priority - b.priority)
      .slice(0, 50),
  };
}

async function lastReadAt(db: WafContainmentDb): Promise<Date | null> {
  const read = await db.wafRead.findFirst({
    where: { readAt: { not: null } },
    orderBy: { readAt: 'desc' },
    select: { readAt: true },
  });
  return read?.readAt ?? null;
}

/** Vários IPs numa consulta só (a triagem em lote). A chave do mapa é o texto recebido. */
export async function ipContainmentMany(
  db: WafContainmentDb,
  ips: readonly string[],
): Promise<Map<string, IpContainment>> {
  const result = new Map<string, IpContainment>();
  const readAt = await lastReadAt(db);
  const hosts = new Set<string>();
  for (const text of ips) {
    const ip = parseIp(text.trim());
    if (ip !== null) hosts.add(`${formatIp(ip)}/${ip.version === 4 ? 32 : 128}`);
  }
  const rows = hosts.size === 0 || readAt === null ? [] : await candidates(db, [...hosts]);
  for (const text of ips) {
    const ip = parseIp(text.trim());
    if (ip === null) {
      result.set(text, empty(null, readAt));
      continue;
    }
    const { blocked, allowed } = matchesOf(text.trim(), rows);
    result.set(text, {
      ip: formatIp(ip),
      contained: blocked.some((match) => match.shadowedBy === null),
      blocked,
      allowed,
      readAt: readAt?.toISOString() ?? null,
    });
  }
  return result;
}

/** Um IP. `null` (o alerta sem IP de origem) devolve tudo vazio. */
export async function ipContainment(db: WafContainmentDb, ip: string | null): Promise<IpContainment> {
  if (ip === null) return empty(null, await lastReadAt(db));
  return (await ipContainmentMany(db, [ip])).get(ip) ?? empty(null, null);
}
