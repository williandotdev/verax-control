import { WAF_BLOCKED_DAYS } from '@verax/shared';
import type { Prisma } from '../generated/prisma/client.js';
import { usageDay } from '../usage/usage-meter.js';
import { formatIp, normalizeWafCidr } from '../waf-blocks/waf-values.js';
import { parseCidr, parseIp } from '../weblogs/ip.js';
import type { BlockedRow } from './rows.js';

/**
 * As requisições barradas dos IPs das listas de bloqueio do cliente (10/12/2026), a parte do log do WAF no motivo de cada
 * bloqueio da tela Bloqueios. A terceira consulta da janela (`blockedQuery`) conta as barradas por endereço e regra, sem
 * nada do cliente no texto; aqui, no nó, só ficam os endereços que estão nas listas de bloqueio da conta e da região do
 * grupo (o resto da resposta é descartado), somados por valor da lista e regra. Nenhuma linha de log.
 *
 * **Custo.** Cada consulta varre a janela inteira: a terceira soma uma varredura do log por dia (50% a mais sobre as duas
 * de sempre). Por isso ela só roda quando a conta e a região têm IP em lista de bloqueio, e para quando a fonte já varreu
 * um terço do teto do dia: o resto fica para as detecções, que importam mais no dia de ataque. O volume dela entra no
 * medidor "analisado", como o das outras.
 */

/** Os valores lidos por conta e região (muito acima do real: o teto da AWS é 10.000 por lista). */
export const BLOCKED_CANDIDATES_MAX = 50_000;
/** Linhas (valor e regra) gravadas por janela, as de mais requisições primeiro; além disso, a janela conta como parcial. */
export const BLOCKED_COUNTS_PER_WINDOW = 2_000;
/** A contagem para quando a fonte já varreu esta fração do teto do dia. */
export const BLOCKED_SCAN_SHARE = 1 / 3;
/** Os dias que as linhas ficam: o período da tela e mais um (o dia que vira no meio da leitura). */
export const BLOCKED_RETENTION_DAYS = WAF_BLOCKED_DAYS + 1;
const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Os valores das listas de bloqueio de uma conta e região, para achar quais contêm um endereço: o endereço único direto,
 * e a faixa pelo prefixo (só os prefixos que existem nas listas são tentados).
 */
export class BlockedMatcher {
  private readonly values: ReadonlySet<string>;
  private readonly prefixes: Readonly<Record<4 | 6, readonly number[]>>;

  constructor(values: Iterable<string>) {
    const known = new Set<string>();
    const prefixes: Record<4 | 6, Set<number>> = { 4: new Set(), 6: new Set() };
    for (const value of values) {
      const cidr = parseCidr(value);
      // Só o valor na forma canônica da leitura do WAF (`waf-values.ts`): é a que a busca monta.
      if (cidr === null || normalizeWafCidr(value) !== value) continue;
      known.add(value);
      prefixes[cidr.version].add(cidr.prefix);
    }
    this.values = known;
    const sorted = (set: Set<number>) => [...set].sort((a, b) => b - a);
    this.prefixes = { 4: sorted(prefixes[4]), 6: sorted(prefixes[6]) };
  }

  get size(): number {
    return this.values.size;
  }

  /** Os valores que contêm o endereço, do mais específico para o mais largo. */
  match(address: string): string[] {
    const ip = parseIp(address);
    if (ip === null) return [];
    const host = formatIp(ip);
    const found: string[] = [];
    for (const prefix of this.prefixes[ip.version]) {
      const value = normalizeWafCidr(`${host}/${prefix}`);
      if (value !== null && this.values.has(value)) found.push(value);
    }
    return found;
  }
}

/** Os endereços e faixas das listas de bloqueio ativas da conta e da região (pelo escopo do cliente). */
export async function loadBlockedMatcher(
  db: Pick<Prisma.TransactionClient, 'wafListEntry'>,
  cloudAccountId: string,
  region: string,
): Promise<BlockedMatcher> {
  const rows = await db.wafListEntry.findMany({
    where: {
      kind: 'ip',
      removedAt: null,
      list: { cloudAccountId, region, usage: 'block', missingSince: null },
    },
    select: { value: true },
    distinct: ['value'],
    orderBy: { value: 'asc' },
    take: BLOCKED_CANDIDATES_MAX,
  });
  return new BlockedMatcher(rows.map((row) => row.value));
}

export interface BlockedTally {
  value: string;
  rule: string;
  requests: number;
  lastMs: number;
}

/**
 * As linhas da consulta que caem nas listas, somadas por valor e regra (o endereço numa faixa e também sozinho conta nos
 * dois). `truncated`: passou do teto de linhas gravadas, e a janela conta como parcial.
 */
export function tallyBlocked(
  rows: readonly BlockedRow[],
  matcher: BlockedMatcher,
): { counts: BlockedTally[]; truncated: boolean } {
  const byKey = new Map<string, BlockedTally>();
  for (const row of rows) {
    for (const value of matcher.match(row.ip)) {
      const key = `${value} ${row.rule}`;
      const known = byKey.get(key);
      if (known === undefined) {
        byKey.set(key, { value, rule: row.rule, requests: row.requests, lastMs: row.lastMs });
      } else {
        known.requests = Math.min(Number.MAX_SAFE_INTEGER, known.requests + row.requests);
        known.lastMs = Math.max(known.lastMs, row.lastMs);
      }
    }
  }
  const counts = [...byKey.values()].sort(
    (a, b) =>
      b.requests - a.requests ||
      (a.value < b.value ? -1 : a.value > b.value ? 1 : a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0),
  );
  return {
    counts: counts.slice(0, BLOCKED_COUNTS_PER_WINDOW),
    truncated: counts.length > BLOCKED_COUNTS_PER_WINDOW,
  };
}

/** Soma as contagens da janela no dia dela, na transação que anda o cursor (uma vez por janela). */
export async function addBlocked(
  tx: Prisma.TransactionClient,
  target: { tenantId: string; sourceId: string; windowStart: Date },
  counts: readonly BlockedTally[],
): Promise<void> {
  if (counts.length === 0) return;
  const day = usageDay(target.windowStart);
  await tx.$executeRaw`
    INSERT INTO "WafBlockedCount" AS held
      ("tenantId", "sourceId", "day", "value", "rule", "requests", "lastAt", "updatedAt")
    SELECT ${target.tenantId}::uuid, ${target.sourceId}::uuid, ${day}::date, item.value, item.rule,
      item.requests::bigint, item.last_at::timestamptz, now()
    FROM unnest(
      ${counts.map((count) => count.value)}::text[],
      ${counts.map((count) => count.rule)}::text[],
      ${counts.map((count) => String(Math.max(0, Math.round(count.requests))))}::text[],
      ${counts.map((count) => new Date(count.lastMs).toISOString())}::text[]
    ) AS item(value, rule, requests, last_at)
    ON CONFLICT ("tenantId", "sourceId", "day", "value", "rule") DO UPDATE SET
      "requests" = held."requests" + EXCLUDED."requests",
      "lastAt" = GREATEST(held."lastAt", EXCLUDED."lastAt"),
      "updatedAt" = now()`;
}

/** Tira o que passou do período, do cliente. */
export async function purgeBlocked(
  db: Pick<Prisma.TransactionClient, 'wafBlockedCount'>,
  tenantId: string,
  now: Date,
): Promise<number> {
  const cutoff = new Date(usageDay(now).getTime() - BLOCKED_RETENTION_DAYS * DAY_MS);
  const { count } = await db.wafBlockedCount.deleteMany({ where: { tenantId, day: { lt: cutoff } } });
  return count;
}
