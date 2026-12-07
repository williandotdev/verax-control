import {
  WEB_SUSPECT_ORIGINS_LIMIT,
  WEB_SUSPECT_ORIGINS_PER_HOUR,
  WEB_TRAFFIC_WINDOW_HOURS,
  type WebSuspectOrigin,
  type WebSuspectOrigins,
  type WebSuspectOriginsQuery,
} from '@verax/shared';
import { type Cidr, cidrContains, ipOfClientKey, parseCidr, parseIp } from '../ip.js';
import type { OriginRoute } from '../origins.js';
import type { StoredOrigin } from '../store/suspect-origin-store.js';

/**
 * A lista de origens suspeitas de um país (`GET /v1/web-logs/traffic/origins`) a partir do que está no banco. Puro; quem lê
 * é o `web-traffic.service.ts`.
 */

/** Até o teto do inteiro seguro do JSON: o banco soma em 64 bits. */
const safe = (value: bigint): number => Math.min(Number.MAX_SAFE_INTEGER, Number(value));

export function originKind(origin: string): WebSuspectOrigin['kind'] {
  if (origin.endsWith('/64')) return 'ipv6_64';
  return origin.endsWith('/24') ? 'ipv4_24' : 'ipv4';
}

/** A faixa que a origem representa: o endereço (/32), a rede /24 ou o /64. */
export function originCidr(origin: string): Cidr | null {
  const kind = originKind(origin);
  if (kind === 'ipv4') {
    const ip = parseIp(origin);
    return ip === null ? null : { ...ip, prefix: 32 };
  }
  if (kind === 'ipv4_24') return parseCidr(origin);
  const ip = ipOfClientKey(origin);
  return ip === null ? null : { ...ip, prefix: 64 };
}

/** A origem inteira está numa fonte confiável em vigor (uma faixa igual ou mais larga que a dela). */
export function isExpected(origin: string, trusted: readonly string[]): boolean {
  const range = originCidr(origin);
  if (range === null) return false;
  return trusted.some((text) => {
    const cidr = parseCidr(text);
    return cidr !== null && cidr.prefix <= range.prefix && cidrContains(cidr, range);
  });
}

export interface OriginAlerts {
  count: number;
  latestId: string | null;
}

export function buildOrigins(input: {
  query: WebSuspectOriginsQuery;
  now: Date;
  stored: readonly StoredOrigin[];
  total: number;
  details: ReadonlyMap<string, { routes: OriginRoute[]; toolNames: string[] }>;
  alerts: ReadonlyMap<string, OriginAlerts>;
  trusted: readonly string[];
}): WebSuspectOrigins {
  const { query, now, stored, total, details, alerts, trusted } = input;
  const origins = stored.slice(0, WEB_SUSPECT_ORIGINS_LIMIT).map((row): WebSuspectOrigin => {
    const detail = details.get(row.origin);
    const alert = alerts.get(row.origin);
    const requests = safe(row.lines);
    return {
      origin: row.origin,
      kind: originKind(row.origin),
      members: safe(row.members),
      requests,
      attacks: Math.min(requests, safe(row.attacks)),
      probes: safe(row.probes),
      tools: safe(row.tools),
      loginFailures: Math.min(requests, safe(row.loginFailures)),
      blocked: Math.min(requests, safe(row.blocked)),
      ambiguous: Math.min(requests, safe(row.ambiguous)),
      firstSeenAt: new Date(row.firstSeenAt).toISOString(),
      lastSeenAt: new Date(row.lastSeenAt).toISOString(),
      routes: (detail?.routes ?? []).map(({ p, n }) => ({ path: p, count: n })),
      toolNames: detail?.toolNames ?? [],
      alerts: alert?.count ?? 0,
      latestAlertId: alert?.latestId ?? null,
      expected: isExpected(row.origin, trusted),
    };
  });
  return {
    window: query.window,
    windowHours: WEB_TRAFFIC_WINDOW_HOURS[query.window],
    country: query.country,
    focus: query.focus,
    group: query.group,
    generatedAt: now.toISOString(),
    origins,
    total: Math.max(total, origins.length),
    limit: WEB_SUSPECT_ORIGINS_LIMIT,
    perHour: WEB_SUSPECT_ORIGINS_PER_HOUR,
  };
}
