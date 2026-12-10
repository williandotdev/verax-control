import {
  WAF_BLOCKED_DAYS,
  type WafBlockAlert,
  type WafBlockedCount,
  type WafBlockLocation,
  type WafEntryKind,
  type WafListUsage,
} from '@verax/shared';
import type { Prisma } from '../generated/prisma/client.js';
import { type IpCountry, loadIpCountry } from '../geo/ip-country.js';
import { sharedIpCity } from '../geo/ip-city.js';
import { lookupIpNetwork } from '../reputation/ip-reputation.js';
import { usageDay } from '../usage/usage-meter.js';
import { singleAddressOf } from './waf-values.js';

/**
 * O que a tela Bloqueios mostra de cada valor da página, além da lista (10/12/2026):
 *
 * - **O lugar e a rede** do endereço único (`/32`, `/128`): o país do `user-country` (o mesmo das outras telas), o estado e
 *   a cidade da DB-IP Lite (só quando o país dela é o mesmo; sem país no `user-country`, vale o dela) e a operadora e o
 *   tipo de rede da tabela de reputação. Tudo das tabelas embutidas na versão: nenhum endereço sai do nó.
 * - **O último alerta** da Verax com o endereço como origem, do cliente da sessão (índice parcial em `Finding`).
 * - **As barradas** nos últimos 7 dias pelo log do WAF (`WafBlockedCount`, a tarefa `waf-insights`), só nas listas de
 *   bloqueio e só onde há log do WAF lido na conta e na região da lista; o total é piso quando alguma janela do período
 *   não foi contada.
 *
 * Tudo pelo cliente da sessão: o banco só é lido com o `tenantId` dele.
 */

export interface MotiveEntry {
  id: string;
  kind: WafEntryKind;
  value: string;
  usage: WafListUsage;
  cloudAccountId: string;
  region: string;
}

export interface EntryMotive {
  location: WafBlockLocation | null;
  lastAlert: WafBlockAlert | null;
  blocked: WafBlockedCount | null;
}

const DAY_MS = 24 * 60 * 60 * 1000;
/** A virada do dia no calendário de Brasília (o `day` das contagens). */
const BRASILIA_OFFSET_MS = 3 * 60 * 60 * 1000;

/** A tabela de países, aberta uma vez; null se não abriu (a tela segue sem o país). */
let countries: { table: IpCountry | null } | undefined;
function countryTable(): IpCountry | null {
  if (countries === undefined) {
    try {
      countries = { table: loadIpCountry() };
    } catch {
      countries = { table: null };
    }
  }
  return countries.table;
}

/** O lugar e a rede de um endereço; null sem nada a dizer. */
export function locationOf(address: string): WafBlockLocation | null {
  const country = countryTable()?.countryOf(address) ?? null;
  const place = sharedIpCity()?.placeOf(address) ?? null;
  const network = lookupIpNetwork(address);
  // A cidade e o estado só valem no país mostrado: com o `user-country` dizendo outro, ficam de fora.
  const samePlace = place !== null && (country === null || place.country === country);
  const location: WafBlockLocation = {
    country: country ?? place?.country ?? null,
    state: samePlace ? place.state : null,
    city: samePlace ? place.city : null,
    asn: network !== null && network.asn > 0 ? network.asn : null,
    org: network?.org === '' ? null : (network?.org ?? null),
    network: network?.network ?? null,
  };
  return Object.values(location).every((value) => value === null) ? null : location;
}

/** O começo do período das barradas: a meia-noite (de Brasília) de 6 dias antes de hoje. */
export function blockedSince(now: Date): { day: Date; at: Date } {
  const day = new Date(usageDay(now).getTime() - (WAF_BLOCKED_DAYS - 1) * DAY_MS);
  return { day, at: new Date(day.getTime() + BRASILIA_OFFSET_MS) };
}

const n = (value: bigint | number | null | undefined): number =>
  value === null || value === undefined ? 0 : Math.min(Number.MAX_SAFE_INTEGER, Number(value));

/** O lugar, o último alerta e as barradas de cada valor (pelo `id`). */
export async function blockMotives(
  db: Prisma.TransactionClient,
  tenantId: string,
  entries: readonly MotiveEntry[],
  now: Date,
): Promise<Map<string, EntryMotive>> {
  const addresses = new Map<string, string>();
  for (const entry of entries) {
    const address = entry.kind === 'ip' ? singleAddressOf(entry.value) : null;
    if (address !== null) addresses.set(entry.id, address);
  }
  const counted = entries.filter((entry) => entry.kind === 'ip' && entry.usage === 'block');
  const [alerts, blocked] = await Promise.all([
    lastAlerts(db, tenantId, [...new Set(addresses.values())]),
    blockedCounts(db, tenantId, counted, now),
  ]);
  const out = new Map<string, EntryMotive>();
  for (const entry of entries) {
    const address = addresses.get(entry.id);
    out.set(entry.id, {
      location: address === undefined ? null : locationOf(address),
      lastAlert: address === undefined ? null : (alerts.get(address) ?? null),
      blocked: blocked.get(entry.id) ?? null,
    });
  }
  return out;
}

/** O alerta mais recente de cada endereço, do cliente. */
async function lastAlerts(
  db: Prisma.TransactionClient,
  tenantId: string,
  addresses: readonly string[],
): Promise<Map<string, WafBlockAlert>> {
  const out = new Map<string, WafBlockAlert>();
  if (addresses.length === 0) return out;
  const rows = await db.$queryRaw<
    { sourceIp: string; id: string; ruleId: string; title: string; occurredAt: Date }[]
  >`
    SELECT DISTINCT ON ("sourceIp") "sourceIp", "id", "ruleId", "title", "occurredAt"
    FROM "Finding"
    WHERE "tenantId" = ${tenantId}::uuid AND "sourceIp" = ANY(${addresses}::text[])
    ORDER BY "sourceIp", "occurredAt" DESC, "id" DESC`;
  for (const row of rows) {
    if (row.ruleId.length === 0) continue;
    out.set(row.sourceIp, {
      findingId: row.id,
      ruleId: row.ruleId,
      title: row.title.slice(0, 500),
      occurredAt: row.occurredAt.toISOString(),
    });
  }
  return out;
}

/** As barradas dos últimos 7 dias de cada valor das listas de bloqueio, onde há log do WAF lido. */
async function blockedCounts(
  db: Prisma.TransactionClient,
  tenantId: string,
  entries: readonly MotiveEntry[],
  now: Date,
): Promise<Map<string, WafBlockedCount>> {
  const out = new Map<string, WafBlockedCount>();
  if (entries.length === 0) return out;
  const since = blockedSince(now);
  const accounts = [...new Set(entries.map((entry) => entry.cloudAccountId))];
  const values = [...new Set(entries.map((entry) => entry.value))];
  const [coverage, counts] = await Promise.all([
    // As janelas analisadas e as contadas, por conta e região: sem nenhuma, não há log do WAF lido ali.
    db.$queryRaw<{ cloudAccountId: string; region: string; windows: bigint; counted: bigint }[]>`
      SELECT s."cloudAccountId", s."region", sum(a."windows" + a."skipped")::bigint AS "windows",
        sum(a."countedWindows")::bigint AS "counted"
      FROM "AnalyzedUsageDay" AS a
      JOIN "AwsSource" AS s ON s."id" = a."sourceId" AND s."tenantId" = a."tenantId"
      WHERE a."tenantId" = ${tenantId}::uuid AND a."day" >= ${since.day}::date
        AND s."cloudAccountId" = ANY(${accounts}::uuid[])
      GROUP BY s."cloudAccountId", s."region"`,
    db.$queryRaw<
      {
        cloudAccountId: string;
        region: string;
        value: string;
        rule: string;
        requests: bigint;
        lastAt: Date;
      }[]
    >`
      SELECT s."cloudAccountId", s."region", c."value", c."rule", sum(c."requests")::bigint AS "requests",
        max(c."lastAt") AS "lastAt"
      FROM "WafBlockedCount" AS c
      JOIN "AwsSource" AS s ON s."id" = c."sourceId" AND s."tenantId" = c."tenantId"
      WHERE c."tenantId" = ${tenantId}::uuid AND c."day" >= ${since.day}::date
        AND c."value" = ANY(${values}::text[]) AND s."cloudAccountId" = ANY(${accounts}::uuid[])
      GROUP BY s."cloudAccountId", s."region", c."value", c."rule"`,
  ]);
  const where = (account: string, region: string) => `${account}|${region}`;
  const covered = new Map(
    coverage
      .filter((row) => n(row.windows) > 0)
      .map((row) => [where(row.cloudAccountId, row.region), n(row.counted) >= n(row.windows)]),
  );
  const byValue = new Map<string, { rule: string; requests: number; lastAt: Date }[]>();
  for (const row of counts) {
    const key = `${where(row.cloudAccountId, row.region)}|${row.value}`;
    const list = byValue.get(key) ?? [];
    list.push({ rule: row.rule, requests: n(row.requests), lastAt: row.lastAt });
    byValue.set(key, list);
  }
  for (const entry of entries) {
    const complete = covered.get(where(entry.cloudAccountId, entry.region));
    // Sem log do WAF lido na conta e na região da lista: o motivo fica sem esta parte.
    if (complete === undefined) continue;
    const rules = (byValue.get(`${where(entry.cloudAccountId, entry.region)}|${entry.value}`) ?? []).sort(
      (a, b) => b.requests - a.requests || (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0),
    );
    const lastAt = rules.reduce<Date | null>(
      (latest, rule) => (latest === null || rule.lastAt > latest ? rule.lastAt : latest),
      null,
    );
    out.set(entry.id, {
      requests: Math.min(
        Number.MAX_SAFE_INTEGER,
        rules.reduce((sum, rule) => sum + rule.requests, 0),
      ),
      since: since.at.toISOString(),
      lastAt: lastAt?.toISOString() ?? null,
      complete,
      rules: rules.slice(0, 3).map(({ rule, requests }) => ({ rule, requests })),
    });
  }
  return out;
}
