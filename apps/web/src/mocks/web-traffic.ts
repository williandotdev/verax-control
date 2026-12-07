import {
  type FindingDetail,
  WEB_LOGS_DISABLED_CODE,
  WEB_SUSPECT_ORIGINS_LIMIT,
  WEB_SUSPECT_ORIGINS_PER_HOUR,
  WEB_TRAFFIC_RECENT_MINUTES,
  WEB_TRAFFIC_WINDOW_HOURS,
  type WebSuspectOrigin,
  type WebSuspectOrigins,
  type WebSuspectOriginsQuery,
  webSuspectOriginsQuerySchema,
  webSuspectOriginsSchema,
  type WebTraffic,
  type WebTrafficCountry,
  type WebTrafficCounts,
  webTrafficQuerySchema,
  webTrafficSchema,
  type WebTrafficState,
  type WebTrafficWindow,
} from '@verax/shared';
import { delay, http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_CODES, seeded } from '@/pages/catalog/world-map-demo';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';
import { demoWebLogsEnabled } from './web-logs';

/**
 * O mapa de origens da demonstração: dados fictícios que andam com o relógio e são sempre os mesmos no mesmo minuto. Só a
 * Alfa tem balanceador com a leitura autorizada (os três autorizados de `DEMO_ALBS`); a Beta vê a tela sem a faixa.
 * `localStorage['verax.mock.traffic']` escolhe outra situação; com os ataques web desligados, não há mapa.
 */
export const MOCK_TRAFFIC_MODES = ['ok', 'slow', 'stale', 'waiting', 'no_source', 'off', 'error'] as const;
export type MockTrafficMode = (typeof MOCK_TRAFFIC_MODES)[number];

const MINUTE_MS = 60_000;
const SLOT_MS = 5 * MINUTE_MS;
const HOUR_MS = 60 * MINUTE_MS;

/** Quantos países mandam requisições num dia. */
const COUNTRIES = 64;
/** O volume do maior, por dia. */
const TOP_PER_DAY = 184_000;
/** Os intervalos de 15 minutos de um dia. */
const QUARTERS = 96;

const none: WebTrafficCounts = { requests: 0, blocked: 0, flagged: 0, loginFailures: 0 };

/** O dia de um país: a cauda longa, com a sondagem de fundo de todo lugar e alguns poucos com muita. */
function dayOf(index: number): WebTrafficCounts {
  const random = seeded(1_000 + index);
  const requests = Math.max(1, Math.round((TOP_PER_DAY / (index + 1) ** 1.6) * (0.7 + random() * 0.6)));
  // Um em cada nove passa do limite da marca; nos outros, um punhado de sondagens.
  const loud = index % 9 === 5;
  const flagged = Math.min(requests, Math.floor(loud ? 60 + random() * 240 : random() * 9));
  return {
    requests: loud ? Math.max(requests, 400) : requests,
    flagged,
    blocked: Math.floor(flagged * random()),
    loginFailures: Math.floor((index % 4 === 1 ? 40 : 3) * random()),
  };
}

/** Os últimos 15 minutos de um país: os maiores, sempre; os outros, conforme o minuto. */
function recentOf(day: WebTrafficCounts, index: number, minute: number) {
  const random = seeded(minute * 512 + index);
  const active = index < 6 || random() < 0.45;
  if (!active) return { recentRequests: 0, recentFlagged: 0 };
  const recentRequests = Math.max(1, Math.round((day.requests / QUARTERS) * (0.5 + random())));
  const flagged = day.flagged > 20 && random() < 0.5 ? 1 + Math.floor(random() * 4) : 0;
  return { recentRequests, recentFlagged: Math.min(recentRequests, flagged) };
}

const scaled = (counts: WebTrafficCounts, factor: number): WebTrafficCounts => ({
  requests: Math.round(counts.requests * factor),
  blocked: Math.round(counts.blocked * factor),
  flagged: Math.round(counts.flagged * factor),
  loginFailures: Math.round((counts.loginFailures ?? 0) * factor),
});

/** O mapa de um cliente neste minuto. */
export function demoWebTraffic(mode: WebTrafficState, window: WebTrafficWindow, now: Date): WebTraffic {
  const minute = Math.floor(now.getTime() / MINUTE_MS);
  // O intervalo fecha 10 minutos depois do fim, como na leitura de verdade.
  const closed = Math.floor((now.getTime() - 10 * MINUTE_MS) / SLOT_MS) * SLOT_MS;
  const lastClosed = mode === 'stale' ? closed - 4 * HOUR_MS : closed;
  const empty = mode === 'waiting' || mode === 'no_source';
  const hours = WEB_TRAFFIC_WINDOW_HOURS[window];
  const days = hours / 24;
  // O total anda devagar com o relógio, sem pular de um minuto para o outro.
  const drift = 1 + Math.sin(minute / 90) * 0.04;
  const countries: WebTrafficCountry[] = empty
    ? []
    : DEMO_CODES.slice(0, COUNTRIES)
        .map((code, index) => {
          const day = dayOf(index);
          const counts = scaled(day, days * drift);
          const recent =
            mode === 'stale' ? { recentRequests: 0, recentFlagged: 0 } : recentOf(day, index, minute);
          return { code, ...counts, ...recent };
        })
        .sort((a, b) => b.requests - a.requests);
  const group = (requests: number, blocked: number, flagged: number, loginFailures = 0) =>
    empty ? none : scaled({ requests, blocked, flagged, loginFailures }, days * drift);
  return webTrafficSchema.parse({
    state: mode,
    window,
    windowHours: hours,
    generatedAt: now.toISOString(),
    recentMinutes: WEB_TRAFFIC_RECENT_MINUTES,
    lastClosedAt: empty ? null : new Date(lastClosed).toISOString(),
    lastLogAt: empty ? null : new Date(lastClosed + 2 * MINUTE_MS + 14_000).toISOString(),
    countries,
    unknown: group(1_204, 3, 18, 4),
    throughProxy: group(20_480, 12, 96),
    internal: group(3_310, 0, 0),
    unverified: none,
    sources:
      mode === 'no_source'
        ? { authorized: 0, collecting: 0, observing: 0, failing: 0 }
        : mode === 'waiting'
          ? { authorized: 1, collecting: 0, observing: 1, failing: 0 }
          : mode === 'stale'
            ? { authorized: 3, collecting: 0, observing: 2, failing: 3 }
            : { authorized: 3, collecting: 3, observing: 2, failing: 0 },
  } satisfies WebTraffic);
}

/**
 * Quem mandou as suspeitas de um país, na demonstração: sempre as mesmas origens (endereços de documentação, RFC 5737 e
 * 3849), com os números do país. Algumas têm alertas na Alfa; o "Bloquear IP" sai do mais recente dos logs do balanceador
 * (a força bruta de 192.0.2.61), como na API. Uma tem registros sem como saber se o WAF barrou (`ambiguous`).
 */
const DEMO_ORIGINS: readonly {
  origin: string;
  probes: number;
  tools: number;
  loginFailures: number;
  blocked: number;
  ambiguous: number;
  routes: readonly [string, number][];
  toolNames: readonly string[];
}[] = [
  {
    origin: '203.0.113.12',
    probes: 412,
    tools: 380,
    loginFailures: 0,
    blocked: 640,
    ambiguous: 0,
    routes: [
      ['/.env', 160],
      ['/.git/config', 120],
      ['/wp-login.php', 80],
      ['/admin/{num}', 52],
    ],
    toolNames: ['nuclei'],
  },
  {
    origin: '192.0.2.61',
    probes: 0,
    tools: 0,
    loginFailures: 268,
    blocked: 0,
    ambiguous: 0,
    routes: [['/api/login', 268]],
    toolNames: [],
  },
  {
    origin: '198.51.100.23',
    probes: 96,
    tools: 96,
    loginFailures: 0,
    blocked: 96,
    ambiguous: 0,
    routes: [
      ['/phpmyadmin/index.php', 48],
      ['/.aws/credentials', 48],
    ],
    toolNames: ['sqlmap'],
  },
  {
    origin: '198.51.100.24',
    probes: 64,
    tools: 0,
    loginFailures: 0,
    blocked: 0,
    ambiguous: 0,
    routes: [['/server-status', 64]],
    toolNames: [],
  },
  {
    origin: '203.0.113.31',
    probes: 40,
    tools: 0,
    loginFailures: 12,
    blocked: 10,
    ambiguous: 8,
    routes: [
      ['/backup.zip', 30],
      ['/api/login', 12],
      ['/config.php.bak', 10],
    ],
    toolNames: [],
  },
  {
    origin: '2001:db8:0:7::/64',
    probes: 22,
    tools: 0,
    loginFailures: 0,
    blocked: 22,
    ambiguous: 0,
    routes: [['/.env.production', 22]],
    toolNames: [],
  },
];

/** A lista de origens de um país neste minuto: os números andam com o país, a lista é sempre a mesma. */
export function demoSuspectOrigins(
  query: WebSuspectOriginsQuery,
  findings: readonly FindingDetail[],
  now: Date,
): WebSuspectOrigins {
  const hours = WEB_TRAFFIC_WINDOW_HOURS[query.window];
  const from = now.getTime() - hours * HOUR_MS;
  const factor = Math.max(1, Math.round(hours / 24));
  const rows: WebSuspectOrigin[] = DEMO_ORIGINS.map((item, index) => {
    const probes = item.probes * factor;
    const tools = item.tools * factor;
    const attacks = Math.max(probes, tools);
    const loginFailures = item.loginFailures * factor;
    const requests = attacks + loginFailures;
    const own = findings.filter(
      (finding) => finding.actor.ip === item.origin && Date.parse(finding.occurredAt) >= from,
    );
    const fromBalancer = own.filter((finding) => finding.source === 'alb');
    return {
      origin: item.origin,
      kind: item.origin.endsWith('/64') ? 'ipv6_64' : 'ipv4',
      members: 1,
      requests,
      attacks,
      probes,
      tools,
      loginFailures,
      blocked: Math.min(requests, item.blocked * factor),
      ambiguous: Math.min(requests - Math.min(requests, item.blocked * factor), item.ambiguous * factor),
      firstSeenAt: new Date(now.getTime() - (hours - index) * 50 * MINUTE_MS).toISOString(),
      lastSeenAt: new Date(now.getTime() - (index + 1) * 17 * MINUTE_MS).toISOString(),
      routes: item.routes.map(([path, count]) => ({ path, count: count * factor })),
      toolNames: [...item.toolNames],
      alerts: own.length,
      latestAlertId: fromBalancer[0]?.id ?? null,
      expected: item.origin === '198.51.100.24',
    };
  });
  const focused = rows
    .filter((row) =>
      query.focus === 'attack' ? row.attacks > 0 : query.focus === 'login' ? row.loginFailures > 0 : true,
    )
    .sort((a, b) => (query.focus === 'login' ? b.loginFailures - a.loginFailures : b.requests - a.requests));
  const origins = query.group === 'network' ? byNetwork(focused) : focused;
  return webSuspectOriginsSchema.parse({
    window: query.window,
    windowHours: hours,
    country: query.country,
    focus: query.focus,
    group: query.group,
    generatedAt: now.toISOString(),
    origins: origins.slice(0, WEB_SUSPECT_ORIGINS_LIMIT),
    total: origins.length,
    limit: WEB_SUSPECT_ORIGINS_LIMIT,
    perHour: WEB_SUSPECT_ORIGINS_PER_HOUR,
  } satisfies WebSuspectOrigins);
}

/** Os IPv4 juntos na rede /24, como a API faz (o IPv6 já é o /64). */
function byNetwork(rows: readonly WebSuspectOrigin[]): WebSuspectOrigin[] {
  const groups = new Map<string, WebSuspectOrigin>();
  for (const row of rows) {
    const key = row.kind === 'ipv4' ? row.origin.replace(/\.\d+$/, '.0/24') : row.origin;
    const held = groups.get(key);
    if (held === undefined) {
      groups.set(key, {
        ...row,
        origin: key,
        kind: row.kind === 'ipv4' ? 'ipv4_24' : row.kind,
        alerts: 0,
        latestAlertId: null,
        expected: false,
      });
      continue;
    }
    held.members += 1;
    for (const counter of [
      'requests',
      'attacks',
      'probes',
      'tools',
      'loginFailures',
      'blocked',
      'ambiguous',
    ] as const)
      held[counter] += row[counter];
    held.routes = [...held.routes, ...row.routes].sort((a, b) => b.count - a.count).slice(0, 5);
    held.toolNames = [...new Set([...held.toolNames, ...row.toolNames])].slice(0, 3);
    if (row.firstSeenAt < held.firstSeenAt) held.firstSeenAt = row.firstSeenAt;
    if (row.lastSeenAt > held.lastSeenAt) held.lastSeenAt = row.lastSeenAt;
  }
  return [...groups.values()].sort((a, b) => b.requests - a.requests);
}

function storedMode(): MockTrafficMode | undefined {
  const stored = typeof window === 'undefined' ? null : window.localStorage.getItem('verax.mock.traffic');
  return MOCK_TRAFFIC_MODES.find((mode) => mode === stored);
}

const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code !== undefined && { code }) }, { status });

export function createWebTrafficHandlers(state: MockState, findings: ReadonlyMap<string, FindingDetail[]>) {
  return [
    http.get(`${API_URL}/v1/web-logs/traffic/origins`, ({ request }) => {
      if (!state.me) return problem(401, 'Não autenticado');
      const mode = state.traffic ?? storedMode() ?? 'ok';
      if (mode === 'off' || !demoWebLogsEnabled(state))
        return problem(404, 'Os ataques web não estão ligados.', WEB_LOGS_DISABLED_CODE);
      const { scopeTenantId } = state.me;
      if (!scopeTenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      const query = webSuspectOriginsQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Pedido inválido');
      return HttpResponse.json(demoSuspectOrigins(query.data, findings.get(scopeTenantId) ?? [], new Date()));
    }),
    http.get(`${API_URL}/v1/web-logs/traffic`, async ({ request }) => {
      if (!state.me) return problem(401, 'Não autenticado');
      const mode = state.traffic ?? storedMode() ?? 'ok';
      if (mode === 'off' || !demoWebLogsEnabled(state))
        return problem(404, 'Os ataques web não estão ligados.', WEB_LOGS_DISABLED_CODE);
      const { scopeTenantId } = state.me;
      if (!scopeTenantId) return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
      const query = webTrafficQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!query.success) return problem(400, 'Período inválido');
      if (mode === 'error') return problem(503, 'Fora do ar');
      // Devagar: o esqueleto à vista.
      if (mode === 'slow') await delay(4_000);
      const own = scopeTenantId !== DEMO_TENANTS[0]?.id ? 'no_source' : mode === 'slow' ? 'ok' : mode;
      return HttpResponse.json(demoWebTraffic(own, query.data.window, new Date()));
    }),
  ];
}
