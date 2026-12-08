import {
  analyzeAddresses,
  DEFAULT_EXECUTIVE_PERIOD_KIND,
  executiveAlb,
  executiveReportQuerySchema,
  executiveWindow,
  type FindingDetail,
  isFuturePeriod,
  lastClosedPeriodStart,
  type IpNetworkType,
  type IpReputation,
  quietHours,
  WEB_ADDRESS_HISTORY_DAYS,
  WEB_ADDRESS_LIST_LIMIT,
  WEB_ADDRESSES_PER_HOUR,
  WEB_LOGS_DISABLED_CODE,
  WEB_REPORT_BUCKET_HOURS,
  WEB_TRAFFIC_WINDOW_HOURS,
  type WebAddress,
  type WebAddressCounts,
  type WebAddressDetail,
  webAddressDetailQuerySchema,
  webAddressDetailSchema,
  type WebAddresses,
  webAddressesQuerySchema,
  webAddressesSchema,
  type WebAddressInput,
  type WebAddressWindow,
  type WebAlbPeriodSummary,
  type WebReport,
  webReportSchema,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';
import { demoWebLogsEnabled } from './web-logs';

/**
 * Os relatórios padrão do balanceador na demonstração (`dev:mock`): dois balanceadores da Alfa com uns 30 endereços, só de
 * faixas de documentação (203.0.113.0/24, 198.51.100.0/24 e 2001:db8::/32). Entre eles, uma varredura, uma rajada, uma
 * tentativa de senha, um robô de hospedagem, uma ferramenta de ataque, um monitor marcado como fonte confiável e o tráfego
 * de uma CDN (na linha "CDN ou proxy"). A análise sai da mesma função pura da API (`analyzeAddresses`), nunca à mão.
 */

const HOUR_MS = 3_600_000;

export const DEMO_ALB_SOURCES = [
  { id: '018f2c1e-0000-7000-8000-00000000a1b1', name: 'api-alb', region: 'sa-east-1', share: 0.7 },
  { id: '018f2c1e-0000-7000-8000-00000000a1b2', name: 'loja-alb', region: 'sa-east-1', share: 0.3 },
] as const;

interface DemoAddress {
  address: string;
  country: string;
  /** Requisições por dia. */
  perDay: number;
  /** Horas do dia com requisição (no 24 h). */
  hours: number;
  /** O pico em 5 minutos, como fração das requisições do dia. */
  peakShare?: number;
  s3xx?: number;
  s4xx?: number;
  s404?: number;
  s5xx?: number;
  blocked?: number;
  loginFailures?: number;
  probes?: number;
  tools?: number;
  toolNames?: string[];
  noAgent?: number;
  routesDistinct?: number;
  agentsDistinct?: number;
  methods?: [string, number][];
  routes?: [string, number][];
  agents?: [string, number][];
  network?: IpNetworkType;
  lists?: IpReputation['lists'];
  trusted?: boolean;
  /** Requisições por dia nos 7 dias antes (null: sem histórico). */
  historyPerDay?: number | null;
  /** Concentrado nas horas de pouco movimento. */
  night?: boolean;
}

const BROWSING_ROUTES: [string, number][] = [
  ['/', 0.3],
  ['/produtos/{num}', 0.25],
  ['/api/carrinho', 0.15],
  ['/assets/{hash}.js', 0.15],
  ['/busca', 0.1],
];

const DEMO_ADDRESSES: readonly DemoAddress[] = [
  {
    // Varredura: quase tudo 404, em centenas de rotas.
    address: '203.0.113.50',
    country: 'NL',
    perDay: 2_400,
    hours: 2,
    peakShare: 0.12,
    s4xx: 2_210,
    s404: 2_190,
    blocked: 120,
    probes: 3,
    routesDistinct: 640,
    agentsDistinct: 2,
    methods: [
      ['GET', 2_300],
      ['HEAD', 100],
    ],
    routes: [
      ['/admin/{num}', 90],
      ['/backup.zip', 60],
      ['/old/', 44],
      ['/test.php', 40],
      ['/api/v1/{num}', 38],
    ],
    agents: [
      ['go', 2_380],
      ['empty', 20],
    ],
    network: 'hosting',
    historyPerDay: null,
  },
  {
    // Rajada: muito volume em poucos minutos.
    address: '198.51.100.77',
    country: 'BR',
    perDay: 9_000,
    hours: 6,
    peakShare: 0.29,
    s4xx: 120,
    s404: 40,
    routesDistinct: 12,
    methods: [
      ['GET', 8_700],
      ['POST', 300],
    ],
    routes: [
      ['/api/produtos', 6_100],
      ['/api/estoque/{num}', 2_300],
      ['/', 400],
      ['/busca', 120],
      ['/api/carrinho', 80],
    ],
    agents: [['python', 9_000]],
    network: 'residential',
    historyPerDay: 600,
  },
  {
    // Tentativa de senha em massa.
    address: '203.0.113.61',
    country: 'US',
    perDay: 520,
    hours: 3,
    peakShare: 0.2,
    s4xx: 490,
    s404: 0,
    loginFailures: 480,
    routesDistinct: 2,
    methods: [
      ['POST', 500],
      ['GET', 20],
    ],
    routes: [
      ['/api/login', 500],
      ['/login', 20],
    ],
    agents: [['python', 520]],
    network: 'hosting',
    historyPerDay: null,
  },
  {
    // Robô de hospedagem que se diz navegador.
    address: '198.51.100.140',
    country: 'DE',
    perDay: 6_200,
    hours: 24,
    peakShare: 0.008,
    s3xx: 300,
    s4xx: 60,
    s404: 60,
    routesDistinct: 210,
    agentsDistinct: 4,
    methods: [['GET', 6_200]],
    routes: [
      ['/produtos/{num}', 4_100],
      ['/', 900],
      ['/busca', 700],
      ['/categorias/{slug}', 400],
      ['/sitemap.xml', 100],
    ],
    agents: [['chrome', 6_200]],
    network: 'hosting',
    historyPerDay: 5_900,
  },
  {
    // Ferramenta de ataque (também na lista de origens do mapa).
    address: '203.0.113.12',
    country: 'RU',
    perDay: 820,
    hours: 4,
    peakShare: 0.1,
    s4xx: 700,
    s404: 520,
    blocked: 640,
    probes: 412,
    tools: 380,
    toolNames: ['nuclei'],
    routesDistinct: 180,
    agentsDistinct: 3,
    methods: [
      ['GET', 790],
      ['POST', 30],
    ],
    routes: [
      ['/.env', 160],
      ['/.git/config', 120],
      ['/wp-login.php', 80],
      ['/admin/{num}', 52],
      ['/phpinfo.php', 30],
    ],
    agents: [
      ['nuclei', 380],
      ['chrome', 300],
      ['curl', 140],
    ],
    network: 'hosting',
    lists: ['spamhaus_drop'],
    historyPerDay: null,
  },
  {
    // O monitor do cliente, marcado como fonte confiável (também "esperado" na lista do mapa).
    address: '198.51.100.24',
    country: 'BR',
    perDay: 2_880,
    hours: 24,
    peakShare: 0.0036,
    routesDistinct: 1,
    methods: [['GET', 2_880]],
    routes: [['/health', 2_880]],
    agents: [['other_bot', 2_880]],
    network: 'hosting',
    trusted: true,
    historyPerDay: 2_880,
  },
  {
    // Saída do Tor, navegação comum: só soma.
    address: '203.0.113.99',
    country: 'ZZ',
    perDay: 160,
    hours: 2,
    lists: ['tor_exit'],
    network: 'unknown',
    agents: [['firefox', 160]],
    historyPerDay: null,
  },
  {
    // A madrugada: volume comum, nas horas de pouco movimento.
    address: '198.51.100.201',
    country: 'BR',
    perDay: 900,
    hours: 4,
    night: true,
    agents: [['safari', 900]],
    historyPerDay: 700,
  },
  {
    address: '2001:db8:4a:1::/64',
    country: 'BR',
    perDay: 640,
    hours: 9,
    agents: [['safari', 640]],
    network: 'mobile',
    historyPerDay: 500,
  },
];

/** A navegação comum: o resto dos 30. */
const BROWSERS = ['chrome', 'safari', 'firefox', 'edge'] as const;
const COUNTRIES = ['BR', 'BR', 'BR', 'PT', 'US', 'AR'] as const;
const COMMON: readonly DemoAddress[] = Array.from({ length: 21 }, (_, index) => {
  const octet = 10 + index * 7;
  const perDay = 120 + ((index * 137) % 480);
  return {
    address: index % 2 === 0 ? `203.0.113.${octet}` : `198.51.100.${octet}`,
    country: COUNTRIES[index % COUNTRIES.length] ?? 'BR',
    perDay,
    hours: 3 + (index % 9),
    s3xx: Math.round(perDay * 0.05),
    s4xx: Math.round(perDay * 0.02),
    s404: Math.round(perDay * 0.02),
    agents: [[BROWSERS[index % BROWSERS.length] ?? 'chrome', perDay]],
    network: index % 3 === 0 ? 'mobile' : 'residential',
    historyPerDay: index % 4 === 0 ? null : Math.round(perDay * 0.9),
  };
});

const ALL_ADDRESSES: readonly DemoAddress[] = [...DEMO_ADDRESSES, ...COMMON];

/** O tráfego por CDN por dia. */
const PROXY_PER_DAY = 120_000;

/** O perfil do cliente por hora do dia (UTC): pouco movimento das 4h às 9h UTC (madrugada em Brasília). */
const PROFILE = Array.from({ length: 24 }, (_, hour) => (hour >= 4 && hour <= 9 ? 2 : 100));
const QUIET = quietHours(PROFILE);

const round = (value: number): number => Math.max(0, Math.round(value));

function scaleOf(window: WebAddressWindow, source: string | undefined): number {
  const days = WEB_TRAFFIC_WINDOW_HOURS[window] / 24;
  const share = DEMO_ALB_SOURCES.find((item) => item.id === source)?.share ?? 1;
  return days * share;
}

/** As horas ativas de um endereço, das mais recentes para trás (a da madrugada nas horas de pouco movimento). */
function activeHoursOf(item: DemoAddress, window: WebAddressWindow, now: Date): Date[] {
  const top = Math.floor(now.getTime() / HOUR_MS) * HOUR_MS - HOUR_MS;
  const days = WEB_TRAFFIC_WINDOW_HOURS[window] / 24;
  const out: Date[] = [];
  for (let day = 0; day < days; day += 1) {
    const candidates: Date[] = [];
    for (let back = 0; back < 24; back += 1) {
      const at = new Date(top - (day * 24 + back) * HOUR_MS);
      if (
        item.night === true ? QUIET.has(at.getUTCHours()) : !QUIET.has(at.getUTCHours()) || item.hours >= 20
      )
        candidates.push(at);
    }
    out.push(...candidates.slice(0, Math.min(item.hours, candidates.length)));
  }
  return out.sort((a, b) => a.getTime() - b.getTime());
}

function countsOf(item: DemoAddress, scale: number, window: WebAddressWindow, now: Date): WebAddressCounts {
  // A parte do balanceador escolhido (a escala sem os dias): o pico em 5 minutos não cresce com a janela.
  const sourceShare = scale / (WEB_TRAFFIC_WINDOW_HOURS[window] / 24);
  const requests = Math.max(1, round(item.perDay * scale));
  const part = (value: number | undefined) => Math.min(requests, round((value ?? 0) * scale));
  const s4xx = part(item.s4xx);
  const s404 = Math.min(s4xx, part(item.s404));
  const s5xx = part(item.s5xx);
  const s3xx = Math.min(requests - s4xx - s5xx, part(item.s3xx));
  const hours = activeHoursOf(item, window, now);
  const first = hours[0] ?? now;
  const last = hours.at(-1) ?? now;
  const top = (pairs: [string, number][] | undefined, fallback: [string, number][]) =>
    (pairs ?? fallback).map(([name, value]) => [name, Math.min(requests, round(value * scale))] as const);
  return {
    requests,
    status: { s2xx: requests - s3xx - s4xx - s5xx, s3xx, s4xx, s404, s5xx },
    blocked: part(item.blocked),
    ambiguous: 0,
    loginFailures: part(item.loginFailures),
    probes: part(item.probes),
    tools: part(item.tools),
    noAgent: part(item.noAgent),
    routesDistinct: Math.round((item.routesDistinct ?? 6) * Math.min(1.6, Math.max(1, scale))),
    agentsDistinct: item.agentsDistinct ?? 1,
    // A rajada não cresce com a janela: é um momento só.
    peak5m: Math.min(
      requests,
      Math.max(1, round(item.perDay * sourceShare * (item.peakShare ?? 1 / (item.hours * 12)))),
    ),
    activeHours: hours.length,
    firstSeenAt: new Date(first.getTime() + 7 * 60_000).toISOString(),
    lastSeenAt: new Date(last.getTime() + 52 * 60_000).toISOString(),
    methods: top(item.methods, [['GET', item.perDay]])
      .map(([method, count]) => ({ method, count }))
      .slice(0, 10),
    routes: top(
      item.routes,
      BROWSING_ROUTES.map(([path, share]) => [path, item.perDay * share]),
    )
      .map(([path, count]) => ({ path, count }))
      .slice(0, 5),
    agents: top(item.agents, [['chrome', item.perDay]])
      .map(([family, count]) => ({ family, count }))
      .slice(0, 3),
    toolNames: item.toolNames ?? [],
  };
}

function reputationOf(item: DemoAddress): IpReputation {
  const network = item.network ?? 'residential';
  const asn =
    network === 'hosting'
      ? 64_500
      : network === 'mobile'
        ? 64_502
        : network === 'residential'
          ? 64_501
          : null;
  return {
    lists: [...(item.lists ?? [])],
    asn,
    org:
      asn === null
        ? null
        : network === 'hosting'
          ? 'Nuvem Exemplo'
          : network === 'mobile'
            ? 'Operadora Exemplo'
            : 'Provedor Exemplo',
    network,
    sharedIpPossible: network === 'mobile' || network === 'residential',
    asOf: '2026-12-01T00:00:00.000Z',
  };
}

interface Built {
  data: WebAddresses;
  inputs: Map<string, { item: DemoAddress; address: WebAddress }>;
}

function inputOf(
  item: DemoAddress,
  counts: WebAddressCounts,
  scale: number,
  window: WebAddressWindow,
  now: Date,
): WebAddressInput {
  const hours = activeHoursOf(item, window, now);
  const offHours = hours.filter((hour) => QUIET.has(hour.getUTCHours())).length;
  const historyPerDay = item.historyPerDay ?? null;
  const share = scale / (WEB_TRAFFIC_WINDOW_HOURS[window] / 24);
  return {
    ...counts,
    address: item.address,
    clientClass: 'direct',
    trusted: item.trusted === true,
    reputation: { lists: item.lists ?? [], network: item.network ?? 'residential' },
    history:
      historyPerDay === null
        ? null
        : {
            requests: round(historyPerDay * WEB_ADDRESS_HISTORY_DAYS * share),
            activeHours: Math.min(24, item.hours) * WEB_ADDRESS_HISTORY_DAYS,
          },
    offHoursRequests: hours.length === 0 ? 0 : round((counts.requests * offHours) / hours.length),
  };
}

function alertsOf(address: string, findings: readonly FindingDetail[], from: number): FindingDetail[] {
  return findings
    .filter((finding) => finding.actor.ip === address && Date.parse(finding.occurredAt) >= from)
    .sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt));
}

function build(
  window: WebAddressWindow,
  source: string | undefined,
  findings: readonly FindingDetail[],
  now: Date,
): Built {
  const scale = scaleOf(window, source);
  const hours = WEB_TRAFFIC_WINDOW_HOURS[window];
  const from = now.getTime() - hours * HOUR_MS;
  const counted = ALL_ADDRESSES.map((item) => ({ item, counts: countsOf(item, scale, window, now) }));
  const inputs = counted.map(({ item, counts }) => inputOf(item, counts, scale, window, now));
  const proxyRequests = round(PROXY_PER_DAY * scale);
  const total = inputs.reduce((sum, input) => sum + input.requests, 0) + proxyRequests;
  const analyses = analyzeAddresses(inputs, total);
  const addresses: WebAddress[] = counted.map(({ item, counts }, index) => {
    const own = item.address.includes(':') ? [] : alertsOf(item.address, findings, from);
    return {
      ...counts,
      address: item.address,
      kind: item.address.includes(':') ? 'ipv6_64' : 'ipv4',
      clientClass: 'direct',
      country: item.country,
      trusted: item.trusted === true,
      reputation: { lists: [...(item.lists ?? [])], network: item.network ?? 'residential' },
      analysis: analyses[index] ?? { state: 'normal', score: 0, reasons: [], skip: null },
      alerts: own.length,
      latestAlertId: own.find((finding) => finding.source === 'alb')?.id ?? null,
    };
  });
  addresses.sort((a, b) => b.requests - a.requests || (a.address < b.address ? -1 : 1));
  const listed = addresses.slice(0, WEB_ADDRESS_LIST_LIMIT);
  const sum = (pick: (address: WebAddress) => number) => addresses.reduce((acc, item) => acc + pick(item), 0);
  const proxyCounts = countsOf(
    {
      address: '0.0.0.0',
      country: 'ZZ',
      perDay: PROXY_PER_DAY,
      hours: 24,
      s3xx: 6_000,
      s4xx: 2_400,
      s404: 1_900,
      s5xx: 180,
      routesDistinct: 380,
      agentsDistinct: 60,
    },
    scale,
    window,
    now,
  );
  const data = webAddressesSchema.parse({
    window,
    windowHours: hours,
    generatedAt: now.toISOString(),
    source: source ?? null,
    sources: DEMO_ALB_SOURCES.map(({ id, name, region }) => ({ id, name, region })),
    since: new Date(now.getTime() - 40 * 24 * HOUR_MS).toISOString(),
    totals: {
      requests: total,
      blocked: sum((item) => item.blocked) + proxyCounts.blocked,
      status: {
        s2xx: sum((item) => item.status.s2xx) + proxyCounts.status.s2xx,
        s3xx: sum((item) => item.status.s3xx) + proxyCounts.status.s3xx,
        s4xx: sum((item) => item.status.s4xx) + proxyCounts.status.s4xx,
        s404: sum((item) => item.status.s404) + proxyCounts.status.s404,
        s5xx: sum((item) => item.status.s5xx) + proxyCounts.status.s5xx,
      },
      addresses: addresses.length,
      outliers: listed.filter((item) => item.analysis.state === 'outlier').length,
    },
    addresses: listed,
    throughProxy: proxyCounts,
    limit: WEB_ADDRESS_LIST_LIMIT,
    perHour: WEB_ADDRESSES_PER_HOUR,
  });
  const byAddress = new Map(addresses.map((address) => [address.address, address]));
  const inputsByAddress = new Map<string, { item: DemoAddress; address: WebAddress }>();
  for (const { item } of counted) {
    const address = byAddress.get(item.address);
    if (address !== undefined) inputsByAddress.set(item.address, { item, address });
  }
  return { data, inputs: inputsByAddress };
}

export function demoAlbAddresses(
  window: WebAddressWindow,
  source: string | undefined,
  findings: readonly FindingDetail[],
  now: Date,
): WebAddresses {
  return build(window, source, findings, now).data;
}

export function demoAlbAddressDetail(
  query: { window: WebAddressWindow; source?: string; address: string },
  findings: readonly FindingDetail[],
  now: Date,
): WebAddressDetail {
  const { data, inputs } = build(query.window, query.source, findings, now);
  const held = inputs.get(query.address);
  const hours = WEB_TRAFFIC_WINDOW_HOURS[query.window];
  const from = now.getTime() - hours * HOUR_MS;
  const own = query.address.includes(':') ? [] : alertsOf(query.address, findings, from);
  const summary = held?.address ?? null;
  const timeline =
    held === undefined || summary === null
      ? []
      : activeHoursOf(held.item, query.window, now).map((hour, index, all) => {
          const each = Math.floor(summary.requests / all.length);
          const requests = index === all.length - 1 ? summary.requests - each * (all.length - 1) : each;
          const ratio = summary.requests === 0 ? 0 : requests / summary.requests;
          return {
            hourStart: hour.toISOString(),
            requests,
            status: {
              s2xx: round(summary.status.s2xx * ratio),
              s3xx: round(summary.status.s3xx * ratio),
              s4xx: round(summary.status.s4xx * ratio),
              s404: round(summary.status.s404 * ratio),
              s5xx: round(summary.status.s5xx * ratio),
            },
            blocked: round(summary.blocked * ratio),
            peak5m: Math.min(requests, summary.peak5m),
          };
        });
  const historyPerDay = held?.item.historyPerDay ?? null;
  return webAddressDetailSchema.parse({
    window: data.window,
    windowHours: data.windowHours,
    generatedAt: data.generatedAt,
    source: data.source,
    sources: data.sources,
    since: data.since,
    address: query.address,
    summary,
    timeline,
    history: {
      requests:
        historyPerDay === null
          ? 0
          : round(historyPerDay * WEB_ADDRESS_HISTORY_DAYS * scaleOf('24h', query.source)),
      activeHours:
        historyPerDay === null || held === undefined
          ? 0
          : Math.min(24, held.item.hours) * WEB_ADDRESS_HISTORY_DAYS,
      days: WEB_ADDRESS_HISTORY_DAYS,
    },
    reputation: held === undefined ? null : reputationOf(held.item),
    alerts: own.slice(0, 20).map((finding) => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      status: finding.status,
      occurredAt: finding.occurredAt,
      caseId: null,
    })),
    alertsTotal: own.length,
    cases: [],
  });
}

export function demoAlbReport(window: WebAddressWindow, source: string | undefined, now: Date): WebReport {
  const scale = scaleOf(window, source);
  const bucketHours = WEB_REPORT_BUCKET_HOURS[window];
  const hours = WEB_TRAFFIC_WINDOW_HOURS[window];
  const end = Math.floor(now.getTime() / (bucketHours * HOUR_MS)) * bucketHours * HOUR_MS;
  const buckets = Math.ceil(hours / bucketHours);
  const perHour = (PROXY_PER_DAY + ALL_ADDRESSES.reduce((sum, item) => sum + item.perDay, 0)) / 24;
  const share = scale / (hours / 24);
  const timeline = Array.from({ length: buckets }, (_, index) => {
    const at = new Date(end - (buckets - index) * bucketHours * HOUR_MS);
    const quiet = bucketHours === 1 && QUIET.has(at.getUTCHours());
    const requests = round(
      perHour * bucketHours * share * (quiet ? 0.15 : 1) * (0.85 + ((index * 37) % 30) / 100),
    );
    const spike = index === buckets - 3;
    return {
      at: at.toISOString(),
      requests,
      clientErrors: round(requests * (spike ? 0.18 : 0.04)),
      serverErrors: round(requests * (spike ? 0.03 : 0.002)),
      blocked: round(requests * 0.006),
    };
  });
  const route = (path: string, perDay: number, e4: number, e5: number, blocked = 0) => ({
    path,
    requests: round(perDay * scale),
    clientErrors: round(perDay * e4 * scale),
    serverErrors: round(perDay * e5 * scale),
    blocked: round(perDay * blocked * scale),
  });
  const routes = [
    route('/', 38_000, 0.001, 0.0005),
    route('/produtos/{num}', 31_000, 0.01, 0.002),
    route('/api/carrinho', 18_000, 0.02, 0.011),
    route('/assets/{hash}.js', 16_000, 0.001, 0),
    route('/api/produtos', 9_200, 0.01, 0.004),
    route('/busca', 8_400, 0.004, 0.001),
    route('/api/login', 3_100, 0.18, 0.002, 0.01),
    route('/health', 2_880, 0, 0),
    route('/api/pagamento', 1_900, 0.03, 0.06),
    route('/.env', 160, 1, 0, 0.9),
  ];
  const serverErrorRoutes = [...routes]
    .filter((item) => item.serverErrors > 0)
    .sort((a, b) => b.serverErrors - a.serverErrors);
  const agent = (family: string, perDay: number, e4 = 0.02, e5 = 0.002, blocked = 0) => ({
    family,
    requests: round(perDay * scale),
    clientErrors: round(perDay * e4 * scale),
    serverErrors: round(perDay * e5 * scale),
    blocked: round(perDay * blocked * scale),
  });
  const agents = [
    agent('chrome', 72_000),
    agent('safari', 34_000),
    agent('firefox', 9_000),
    agent('edge', 6_500),
    agent('python', 9_500, 0.06),
    agent('go', 2_400, 0.92),
    agent('other_bot', 2_880, 0, 0),
    agent('nuclei', 380, 0.8, 0, 0.9),
    agent('empty', 300, 0.3),
  ].sort((a, b) => b.requests - a.requests);
  return webReportSchema.parse({
    window,
    windowHours: hours,
    generatedAt: now.toISOString(),
    source: source ?? null,
    sources: DEMO_ALB_SOURCES.map(({ id, name, region }) => ({ id, name, region })),
    since: new Date(now.getTime() - 40 * 24 * HOUR_MS).toISOString(),
    bucketHours,
    timeline,
    routes,
    serverErrorRoutes,
    agents,
  });
}

const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code !== undefined && { code }) }, { status });

/** Sem balanceador (a Beta e as demais): a resposta vazia, com a lista dos balanceadores vazia. */
function withoutSources<T extends { sources: unknown[] }>(value: T): T {
  return { ...value, sources: [] };
}

/**
 * O load balancer no relatório executivo da demonstração: o período da semana ou do mês sobre os mesmos endereços, pela
 * mesma função pura da API (`executiveAlb`). Sem balanceador cadastrado, nenhuma requisição.
 */
export function demoExecutiveAlbSummary(
  period: { from: string; to: string },
  withSources: boolean,
  findings: readonly FindingDetail[],
): WebAlbPeriodSummary {
  const to = new Date(period.to);
  const days = (to.getTime() - Date.parse(period.from)) / (24 * HOUR_MS);
  const window: WebAddressWindow = days <= 1 ? '24h' : days <= 7 ? '7d' : '30d';
  const data = demoAlbAddresses(window, undefined, findings, to);
  if (!withSources) {
    return {
      ...period,
      totals: { ...data.totals, requests: 0, blocked: 0, addresses: 0, outliers: 0 },
      top: [],
      outliers: [],
      throughProxy: null,
      routes: [],
      blockedRoutes: [],
    };
  }
  // As rotas da mesma janela dos relatórios do ALB: as mais pedidas e as mais barradas pelo WAF.
  const { routes } = demoAlbReport(window, undefined, to);
  return {
    ...period,
    totals: data.totals,
    top: data.addresses.slice(0, 10),
    outliers: data.addresses
      .filter((item) => item.analysis.state === 'outlier')
      .sort((a, b) => b.analysis.score - a.analysis.score || b.requests - a.requests)
      .slice(0, 10),
    throughProxy: data.throughProxy,
    routes: routes.slice(0, 10),
    blockedRoutes: routes
      .filter((item) => item.blocked > 0)
      .sort((a, b) => b.blocked - a.blocked || b.requests - a.requests)
      .slice(0, 10),
  };
}

export function createAlbAddressHandlers(state: MockState, findings: ReadonlyMap<string, FindingDetail[]>) {
  const gate = () => {
    if (!state.me) return problem(401, 'Não autenticado');
    if (state.traffic === 'off' || !demoWebLogsEnabled(state))
      return problem(404, 'Os ataques web não estão ligados.', WEB_LOGS_DISABLED_CODE);
    if (!state.me.scopeTenantId)
      return problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED');
    return null;
  };
  const hasSources = () => state.me?.scopeTenantId === DEMO_TENANTS[0]?.id && state.traffic !== 'no_source';
  const params = (request: Request) => Object.fromEntries(new URL(request.url).searchParams);
  return [
    http.get(`${API_URL}/v1/web-logs/addresses/detail`, ({ request }) => {
      const refused = gate();
      if (refused) return refused;
      const query = webAddressDetailQuerySchema.safeParse(params(request));
      if (!query.success) return problem(400, 'Pedido inválido');
      const own = findings.get(state.me?.scopeTenantId ?? '') ?? [];
      const detail = demoAlbAddressDetail(query.data, own, new Date());
      return HttpResponse.json(
        hasSources() ? detail : { ...withoutSources(detail), summary: null, timeline: [] },
      );
    }),
    http.get(`${API_URL}/v1/web-logs/addresses`, ({ request }) => {
      const refused = gate();
      if (refused) return refused;
      const query = webAddressesQuerySchema.safeParse(params(request));
      if (!query.success) return problem(400, 'Pedido inválido');
      const own = findings.get(state.me?.scopeTenantId ?? '') ?? [];
      const data = demoAlbAddresses(query.data.window, query.data.source, own, new Date());
      return HttpResponse.json(hasSources() ? data : withoutSources(data));
    }),
    // O load balancer no relatório executivo (dois segmentos depois de `reports`: não cai no `:kind`).
    http.get(`${API_URL}/v1/reports/executive/alb`, ({ request }) => {
      const refused = gate();
      if (refused) return refused;
      const query = executiveReportQuerySchema.safeParse(params(request));
      if (!query.success) return problem(400, 'Período inválido');
      const now = new Date();
      const kind = query.data.kind ?? DEFAULT_EXECUTIVE_PERIOD_KIND;
      const start = query.data.start ?? lastClosedPeriodStart(kind, now);
      if (isFuturePeriod(kind, start, now)) return problem(400, 'O período do relatório ainda não começou');
      const { from, to } = executiveWindow(kind, start, now);
      const own = findings.get(state.me?.scopeTenantId ?? '') ?? [];
      return HttpResponse.json(executiveAlb(demoExecutiveAlbSummary({ from, to }, hasSources(), own), now));
    }),
    http.get(`${API_URL}/v1/web-logs/report`, ({ request }) => {
      const refused = gate();
      if (refused) return refused;
      const query = webAddressesQuerySchema.safeParse(params(request));
      if (!query.success) return problem(400, 'Pedido inválido');
      const data = demoAlbReport(query.data.window, query.data.source, new Date());
      return HttpResponse.json(hasSources() ? data : withoutSources(data));
    }),
  ];
}
