import {
  type ApiHistory,
  adminDigest,
  CONCENTRATED_FAILURES,
  dayOf,
  type Expected,
  expectedOf,
  HOUR_MS,
  hourOf,
  KNOWN_DAYS,
  LEARN_DAYS,
  loginKey,
  median,
  spreadFailures,
  templateKey,
} from './api-history.js';
import {
  AUTOMATION_FAMILIES,
  type ApiClientCount,
  type ApiRoute,
  isAdminPath,
  isStaticAsset,
  type OkCount,
  SCRIPT_FAMILIES,
} from './api-watch.js';
import type { EvidenceNote, WebEvidence } from './evidence.js';
import { MAX_EVIDENCE_CLIENTS, MAX_EVIDENCE_ROUTES, MAX_EVIDENCE_SAMPLES } from './evidence.js';
import type { IntSet } from './hash.js';
import { formatIpv4, parseIp } from './ip.js';
import { SLOT_MS } from './limits.js';
import type { RuleContext, Semantics, WebHit, WindowView } from './rules.js';
import { type ClientRef, OVERFLOW_HOST, type RawSample, type Slot } from './tally.js';
import { UA_FAMILIES, type UaFamily } from './user-agent.js';

/**
 * Abuso de API pelos logs do ALB (04/12/2026): as regras 990408 a 990412, sobre a contagem por rota (`api-watch.ts`) e a
 * linha de base (`api-history.ts`). O que faltou num ataque real a um cliente piloto: um IP por requisição, ritmo lento,
 * clientes de script com credencial válida, leitura em série de identificadores e as rotas de dinheiro.
 *
 * Todas somam **todos os endereços** (a chave é a rota ou o host, nunca o IP): o achado sai sem `sourceIp`, com os maiores
 * na evidência. Nenhuma é calada por fonte confiável (a fonte confiável já fica fora da contagem, em `api-watch.ts`, menos
 * nas falhas de login, que contam como na 990407). Nada que o atacante escolhe entra em título ou evento: só contagens,
 * nomes de família de User-Agent e códigos de país das tabelas do nó. Na 990408, as falhas do endereço que passou de 20 num
 * slot ficam fora da soma (`spreadFailures`): esse já é da força bruta por endereço (990405), e não vira dois achados.
 *
 * **Falso positivo** (abertura de vendas, aplicativo, PDV atrás de NAT): cada regra compara com o normal da própria rota
 * (`api-history.ts`), e nenhuma alerta antes de 7 dias de história. Até lá, o que passaria dos limites vai para a observação
 * do balanceador (`learning`), que conta e não alerta. A abertura de vendas não vira enumeração: o público pede os mesmos
 * identificadores (a regra exige que a maioria das leituras seja de identificadores diferentes) e muitas rotas por pessoa.
 *
 * | Regra    | O que soma                                                     | Dispara                                                        |
 * | -------- | -------------------------------------------------------------- | -------------------------------------------------------------- |
 * | `990408` | falhas espalhadas de login por rota, em 1 h, 6 h e 24 h        | 30 em 1 h e 5× o normal; 60 em 6 h ou 120 em 24 h e 3× o normal |
 * | `990409` | 2xx a família de script nova numa rota que recusa anônimo      | 3 em 15 min (a família de 3 rotas do host não é nova)          |
 * | `990410` | rotas administrativas novas respondidas (2xx, 401, 403)        | 5 em 60 min; uma com 2xx a script já é alta                    |
 * | `990411` | identificadores distintos lidos com 2xx numa rota              | 30 em 60 min de 10 endereços, até 3 cada, e 5× o pico normal    |
 * | `990412` | rota sensível declarada: família, país e volume                | família de automação ou país novos com 2xx; ou 5× o normal     |
 */

export const API_RULES = {
  '990408': {
    title: 'Força bruta lenta numa rota de login, somando todos os endereços',
    tactics: ['Credential Access'],
    techniques: ['T1110'],
  },
  '990409': {
    title: 'Cliente de script com sucesso numa rota que exige credencial',
    tactics: ['Initial Access', 'Collection'],
    techniques: ['T1078', 'T1119'],
  },
  '990410': {
    title: 'Sondagem de rotas administrativas respondidas (sem 404)',
    tactics: ['Reconnaissance'],
    techniques: ['T1595.003'],
  },
  '990411': {
    title: 'Enumeração distribuída de identificadores numa rota',
    tactics: ['Collection'],
    techniques: ['T1119'],
  },
  '990412': {
    title: 'Rota sensível acessada fora do padrão',
    tactics: ['Collection'],
    techniques: ['T1213'],
  },
} as const;
export type ApiRuleId = keyof typeof API_RULES;
export const API_RULE_IDS: ReadonlySet<string> = new Set(Object.keys(API_RULES));

export const API_THRESHOLDS = {
  /** 990408: as janelas, o piso de falhas e o fator sobre o normal da mesma hora. */
  slow: [
    { hours: 1, failures: 30, factor: 5 },
    { hours: 6, failures: 60, factor: 3 },
    { hours: 24, failures: 120, factor: 3 },
  ],
  /** 990408 alta: 4 vezes o piso e 10 vezes o normal. */
  slowHighFloor: 4,
  slowHighFactor: 10,
  /** 990409: respostas 2xx a famílias de script novas, em 15 min. */
  scriptOk: 3,
  /**
   * 990409: a família de script atendida com 2xx em tantas rotas do host (nos últimos 30 dias) é cliente de sempre da API
   * (o aplicativo móvel, a integração), e não é nova numa rota que ela ainda não usava.
   */
  scriptHostRoutes: 3,
  /** 990410: rotas administrativas novas respondidas, em 60 min. */
  adminPaths: 5,
  /** 990411. */
  enumIds: 30,
  enumClients: 10,
  /** A maioria das leituras é de identificador diferente (o público de uma venda pede os mesmos). */
  enumDistinctShare: 0.5,
  /** Até 3 leituras por endereço, na média. */
  enumPerClient: 3,
  enumFactor: 5,
  /** 990412: as horas do volume, o piso de 2xx nelas e o fator sobre o normal. */
  sensitiveHours: 2,
  sensitiveFloor: 30,
  sensitiveFactor: 5,
} as const;

/** O que as regras de abuso de API leem além da janela: a linha de base e os slots vivos do motor. */
export interface ApiContext {
  history: ApiHistory;
  /** Os slots na memória (não os atrasados), em qualquer ordem. */
  slots: () => Iterable<Slot>;
  /** O código do país de um índice da tabela; null sem a tabela. */
  countryCode: (index: number) => string | null;
}

const scaled = (base: number, ...factors: number[]): number =>
  Math.ceil(factors.reduce((value, factor) => value * factor, base) - 1e-9);
const plural = (value: number, one: string, many: string): string => `${value} ${value === 1 ? one : many}`;

const emptyCounters = (): WebEvidence['counters'] => ({
  requests: 0,
  blocked: 0,
  errors: 0,
  toolRequests: 0,
  probes: 0,
  distinctPaths: 0,
  attempts: 0,
  failures: 0,
  successes: 0,
  clients: 0,
  answered: 0,
});

interface HitParts {
  rule: ApiRuleId;
  level: number;
  learning: boolean;
  host: string | null;
  route: WebHit['route'];
  techniques?: readonly string[];
  eventName: string;
  weight: number;
  firstMs: number;
  lastMs: number;
  fromMs: number;
  toMs: number;
  counters: Partial<WebEvidence['counters']>;
  participants?: WebHit['participants'];
  samples?: RawSample[];
  notes?: readonly EvidenceNote[];
  truncated?: boolean;
  families?: readonly UaFamily[];
  uaSample?: string | null;
  routes?: { path: string; count: number }[];
}

function apiHit(parts: HitParts): WebHit {
  return {
    rule: parts.rule,
    level: parts.level,
    client: null,
    clientClass: null,
    host: parts.host === OVERFLOW_HOST ? null : parts.host,
    route: parts.route,
    techniques: parts.techniques ?? API_RULES[parts.rule].techniques,
    eventName: parts.eventName,
    weight: parts.weight,
    firstMs: parts.firstMs,
    lastMs: parts.lastMs,
    counters: { ...emptyCounters(), ...parts.counters },
    entries: [],
    participants: parts.participants ?? [],
    families: 0,
    samples: (parts.samples ?? []).slice(0, MAX_EVIDENCE_SAMPLES),
    notes: new Set(parts.notes ?? []),
    truncated: parts.truncated ?? false,
    fromMs: parts.fromMs,
    toMs: parts.toMs,
    load: null,
    learning: parts.learning,
    agents: { families: [...(parts.families ?? [])], sample: parts.uaSample ?? null },
    ...(parts.routes !== undefined && { routes: parts.routes.slice(0, MAX_EVIDENCE_ROUTES) }),
  };
}

/** Os maiores clientes diretos de várias contagens (para a evidência). */
function participantsOf(tops: Iterable<ReadonlyMap<string, ApiClientCount>>): WebHit['participants'] {
  const sums = new Map<string, { client: ClientRef; requests: number; count: number }>();
  for (const top of tops) {
    for (const [key, item] of top) {
      if (item.ref.cls !== 'direct') continue;
      const held = sums.get(key);
      if (held === undefined) sums.set(key, { client: item.ref, requests: item.requests, count: item.ok });
      else {
        held.requests += item.requests;
        held.count += item.ok;
      }
    }
  }
  return [...sums.values()]
    .sort((a, b) => b.requests - a.requests || (a.client.key < b.client.key ? -1 : 1))
    .slice(0, MAX_EVIDENCE_CLIENTS);
}

/** As famílias de User-Agent na ordem do dicionário. */
const ordered = (families: Iterable<UaFamily>): UaFamily[] => {
  const set = new Set(families);
  return UA_FAMILIES.filter((family) => set.has(family));
};

const windowOf = (view: WindowView, slots: readonly Slot[]): { fromMs: number; toMs: number } => ({
  fromMs: (view.endIndex - (slots === view.long ? view.long.length : view.short.length)) * SLOT_MS,
  toMs: view.endIndex * SLOT_MS,
});

// ---------------------------------------------------------------------------------------------------------------------
// As rotas da janela, somados os slots
// ---------------------------------------------------------------------------------------------------------------------

interface RouteSum {
  key: string;
  host: string | null;
  label: string;
  sensitive: boolean;
  declaredId: string | null;
  multiplier: number;
  requests: number;
  blocked: number;
  ok: number;
  denied: number;
  families: Map<UaFamily, OkCount>;
  countries: Map<number, OkCount>;
  /** Somados os distintos de cada slot (o que a linha de base guarda; e o teto da união). */
  idsBySlot: number;
  idRequests: number;
  /** As leituras com o conjunto de identificadores ainda aberto (`ApiRoute.idMeasured`). */
  idMeasured: number;
  /** As rotas de cada slot: as uniões dos distintos (`distinctIds`, `distinctClients`) só são feitas quando a regra pede. */
  parts: ApiRoute[];
  tops: Map<string, ApiClientCount>[];
  samples: RawSample[];
  uaSample: string | null;
  truncated: boolean;
  firstMs: number;
  lastMs: number;
}

function addCounts<K>(target: Map<K, OkCount>, source: ReadonlyMap<K, OkCount>): void {
  for (const [key, counts] of source) {
    const held = target.get(key);
    if (held === undefined) target.set(key, { ...counts });
    else {
      held.ok += counts.ok;
      held.writes += counts.writes;
    }
  }
}

function routeSums(slots: readonly Slot[]): Map<string, RouteSum> {
  const sums = new Map<string, RouteSum>();
  for (const slot of slots) {
    const data = slot.api;
    if (data === null) continue;
    for (const route of data.routes.values()) {
      let sum = sums.get(route.key);
      if (sum === undefined) {
        sum = newSum(route);
        sums.set(route.key, sum);
      }
      addRoute(sum, slot, route, data.truncated || slot.truncated);
    }
  }
  return sums;
}

function newSum(route: ApiRoute): RouteSum {
  return {
    key: route.key,
    host: route.host,
    label: route.label,
    sensitive: route.sensitive,
    declaredId: route.declaredId,
    multiplier: route.multiplier,
    requests: 0,
    blocked: 0,
    ok: 0,
    denied: 0,
    families: new Map(),
    countries: new Map(),
    idsBySlot: 0,
    idRequests: 0,
    idMeasured: 0,
    parts: [],
    tops: [],
    samples: [],
    uaSample: null,
    truncated: false,
    firstMs: Infinity,
    lastMs: 0,
  };
}

function addRoute(sum: RouteSum, slot: Slot, route: ApiRoute, truncated: boolean): void {
  sum.requests += route.requests;
  sum.blocked += route.blocked;
  sum.ok += route.ok;
  sum.denied += route.denied;
  addCounts(sum.families, route.families);
  addCounts(sum.countries, route.countries);
  sum.idsBySlot += route.ids?.size ?? 0;
  sum.idRequests += route.idRequests;
  sum.idMeasured += route.idMeasured;
  sum.parts.push(route);
  sum.tops.push(route.top);
  for (const sample of route.samples) if (sum.samples.length < MAX_EVIDENCE_SAMPLES) sum.samples.push(sample);
  sum.uaSample ??= route.uaSample;
  sum.truncated ||= truncated || (route.ids?.full ?? false) || (route.clients?.full ?? false);
  if (route.requests > 0) {
    sum.firstMs = Math.min(sum.firstMs, slot.startMs + route.first);
    sum.lastMs = Math.max(sum.lastMs, slot.startMs + route.last);
  }
}

/** O tamanho da união de conjuntos de hash (os de cada slot). */
function unionSize(sets: readonly (IntSet | null)[]): number {
  if (sets.length === 1) return sets[0]?.size ?? 0;
  const union = new Set<number>();
  for (const set of sets) set?.addTo(union);
  return union.size;
}

/** Os identificadores distintos da janela: só para a rota que já passou do teto possível. */
const distinctIds = (sum: RouteSum): number => unionSize(sum.parts.map((route) => route.ids));

/** Os endereços distintos da janela. */
const distinctClients = (sum: RouteSum): number => unionSize(sum.parts.map((route) => route.clients));

/**
 * A rota do achado. A mascarada não tem tipo nem semântica: pode ser de login, de cadastro ou de leitura, e o motor não sabe
 * (dizer "não é login" seria inventar).
 */
const routeOf = (sum: RouteSum): NonNullable<WebHit['route']> => ({
  id: sum.key,
  label: sum.label,
  kind: sum.sensitive ? 'sensitive' : null,
  semantics: sum.sensitive ? ('declared' satisfies Semantics) : null,
});

// ---------------------------------------------------------------------------------------------------------------------
// 990408: força bruta lenta numa rota de login
// ---------------------------------------------------------------------------------------------------------------------

interface LoginLive {
  routeId: string;
  label: string;
  kind: NonNullable<WebHit['route']>['kind'];
  multiplier: number;
  /** Hora → [falhas, tentativas], só dos slots vivos ainda não assentados. */
  hours: Map<number, [number, number]>;
  firstHour: number;
}

/** O prefixo /24 (IPv4) ou /48 (IPv6) de um cliente: a rede vizinha, para a evidência da 990408. */
export function prefixOf(ref: ClientRef): string | null {
  const ip = parseIp(ref.key.endsWith('/64') ? ref.key.slice(0, -3) : ref.key);
  if (ip === null) return null;
  if (ip.version === 4) return `${formatIpv4((ip.words[0] ?? 0) & 0xffffff00)}/24`;
  const [high = 0, low = 0] = ip.words;
  const groups = [high >>> 16, high & 0xffff, low >>> 16].map((group) => group.toString(16));
  return `${groups.join(':')}::/48`;
}

function slowBruteForceHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  live: readonly Slot[],
  hits: WebHit[],
): void {
  const { history } = api;
  const lastHour = hourOf(view.endIndex * SLOT_MS - 1);
  const routes = new Map<string, LoginLive>();
  for (const slot of live) {
    const hour = hourOf(slot.startMs);
    for (const route of slot.login.values()) {
      if (route.host === OVERFLOW_HOST || route.routeId === 'h:*') continue;
      let item = routes.get(route.routeId);
      if (item === undefined) {
        item = {
          routeId: route.routeId,
          label: route.label,
          kind: route.kind,
          multiplier: route.multiplier,
          hours: new Map(),
          firstHour: hour,
        };
        routes.set(route.routeId, item);
      }
      item.firstHour = Math.min(item.firstHour, hour);
      const held = item.hours.get(hour) ?? [0, 0];
      item.hours.set(hour, [held[0] + spreadFailures(route), held[1] + route.attempts]);
    }
  }
  const records = new Map<string, { firstHour: number; hours: Map<number, [number, number]>[] }>();
  for (const record of history.login.values()) {
    const held = records.get(record.routeId);
    if (held === undefined) {
      records.set(record.routeId, { firstHour: record.firstHour, hours: [record.hours] });
      if (!routes.has(record.routeId)) {
        routes.set(record.routeId, {
          routeId: record.routeId,
          label: record.label,
          kind: record.kind,
          multiplier: 1,
          hours: new Map(),
          firstHour: record.firstHour,
        });
      }
    } else {
      held.firstHour = Math.min(held.firstHour, record.firstHour);
      held.hours.push(record.hours);
    }
  }
  for (const route of routes.values()) {
    const record = records.get(route.routeId);
    const firstHour = Math.min(record?.firstHour ?? Infinity, route.firstHour);
    const past = (hour: number): [number, number] => {
      let failures = 0;
      let attempts = 0;
      for (const hours of record?.hours ?? []) {
        const held = hours.get(hour);
        if (held === undefined) continue;
        failures += held[0];
        attempts += held[1];
      }
      return [failures, attempts];
    };
    // Só a rota com falha agora (nos slots que ainda não entraram na linha de base): o ataque que parou fica no achado que
    // já existe, e não volta a alertar a cada avaliação enquanto a janela longa ainda o soma.
    let liveFailures = 0;
    for (const [failures] of route.hours.values()) liveFailures += failures;
    if (liveFailures === 0) continue;
    let best: {
      score: number;
      hours: number;
      failures: number;
      attempts: number;
      expected: Expected;
      level: number;
      learned: boolean;
      active: { first: number; last: number };
    } | null = null;
    for (const window of API_THRESHOLDS.slow) {
      let failures = 0;
      let attempts = 0;
      let firstActive: number | null = null;
      let lastActive: number | null = null;
      for (let hour = lastHour - window.hours + 1; hour <= lastHour; hour += 1) {
        const [pastFailures, pastAttempts] = past(hour);
        const [nowFailures, nowAttempts] = route.hours.get(hour) ?? [0, 0];
        failures += pastFailures + nowFailures;
        attempts += pastAttempts + nowAttempts;
        if (pastFailures + nowFailures > 0) {
          firstActive ??= hour;
          lastActive = hour;
        }
      }
      const floor = scaled(window.failures, context.multiplier, route.multiplier);
      if (failures < floor) continue;
      const expected = expectedOf((hour) => past(hour)[0], firstHour, lastHour, window.hours);
      if (failures < window.factor * expected.value) continue;
      const learned = expected.days >= LEARN_DAYS;
      const high =
        learned &&
        failures >= API_THRESHOLDS.slowHighFloor * floor &&
        failures >= API_THRESHOLDS.slowHighFactor * expected.value;
      const level = high ? 10 : 7;
      const score = level * 1e9 + failures;
      if (best !== null && best.score >= score) continue;
      const active = { first: firstActive ?? lastHour, last: lastActive ?? lastHour };
      best = { score, hours: window.hours, failures, attempts, expected, level, learned, active };
    }
    // A evidência (a parte cara) só da janela escolhida.
    if (best !== null) {
      const { hours, failures, attempts, expected, level, learned, active } = best;
      hits.push(slowHit(view, route, hours, failures, attempts, expected, level, !learned, lastHour, active));
    }
  }
}

function slowHit(
  view: WindowView,
  route: LoginLive,
  hours: number,
  failures: number,
  attempts: number,
  expected: Expected,
  level: number,
  learning: boolean,
  lastHour: number,
  active: { first: number; last: number },
): WebHit {
  // Os maiores, agrupados pela rede vizinha (/24 ou /48), na última hora: quem está espalhado aparece junto.
  const prefixes = new Map<string, { requests: number; count: number }>();
  const clients = new Set<string>();
  let truncated = false;
  let lastMs = 0;
  for (const slot of view.long) {
    truncated ||= slot.truncated;
    for (const login of slot.login.values()) {
      if (login.routeId !== route.routeId) continue;
      for (const { client, cell } of login.cells.values()) {
        // O concentrado é da 990405 e ficou fora da soma: fica fora da evidência também.
        if (cell.failures === 0 || cell.failures > CONCENTRATED_FAILURES) continue;
        clients.add(client.key);
        lastMs = Math.max(lastMs, slot.startMs + cell.last);
        if (client.cls !== 'direct') continue;
        const prefix = prefixOf(client);
        if (prefix === null) continue;
        const held = prefixes.get(prefix) ?? { requests: 0, count: 0 };
        held.requests += cell.attempts;
        held.count += cell.failures;
        prefixes.set(prefix, held);
      }
    }
  }
  const participants = [...prefixes]
    .sort(([a, x], [b, y]) => y.count - x.count || (a < b ? -1 : 1))
    .slice(0, MAX_EVIDENCE_CLIENTS)
    .map(([prefix, item]) => ({
      client: {
        key: prefix,
        ip: prefix.slice(0, prefix.indexOf('/')),
        cls: 'direct' as const,
        tag: null,
        country: 0,
      },
      requests: item.requests,
      count: item.count,
    }));
  const fromMs = (lastHour - hours + 1) * HOUR_MS;
  const toMs = (lastHour + 1) * HOUR_MS;
  const span = hours === 1 ? 'da hora' : `destas ${hours} h`;
  const normal =
    expected.days === 0 ? 'sem histórico da rota' : `o normal ${span}: ${Math.round(expected.value)}`;
  const notes: EvidenceNote[] = [];
  if (expected.days >= LEARN_DAYS) notes.push('above_baseline');
  return apiHit({
    rule: '990408',
    level,
    learning,
    host: null,
    route: {
      id: route.routeId,
      label: route.label,
      kind: route.kind,
      semantics: route.routeId.startsWith('d:') ? 'declared' : 'observed',
    },
    eventName: `${plural(failures, 'falha', 'falhas')} de login em ${hours} h nesta rota, somando todos os endereços, fora os que a força bruta por endereço já aponta (${normal})`,
    weight: failures,
    // O começo e o fim são os da atividade (a primeira e a última hora com falha), não os da janela.
    firstMs: active.first * HOUR_MS,
    lastMs: lastMs > 0 ? lastMs : Math.min(view.endIndex * SLOT_MS, (active.last + 1) * HOUR_MS) - 1,
    fromMs,
    toMs,
    counters: { failures, attempts, clients: clients.size },
    participants,
    notes,
    truncated,
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// 990409: cliente de script com 2xx numa rota que exige credencial
// ---------------------------------------------------------------------------------------------------------------------

const knownSince = (day: number): number => day - KNOWN_DAYS;

/** As famílias de script de cada host conhecidas em pelo menos `scriptHostRoutes` rotas dele. */
function hostFamilies(api: ApiContext, day: number): Map<string, Set<UaFamily>> {
  const counts = new Map<string, Map<UaFamily, number>>();
  for (const record of api.history.templates.values()) {
    const host = record.host ?? '';
    let held = counts.get(host);
    if (held === undefined) {
      held = new Map();
      counts.set(host, held);
    }
    for (const [family, lastDay] of record.families) {
      if (lastDay >= knownSince(day)) held.set(family, (held.get(family) ?? 0) + 1);
    }
  }
  const out = new Map<string, Set<UaFamily>>();
  for (const [host, families] of counts) {
    const known = [...families].filter(([, routes]) => routes >= API_THRESHOLDS.scriptHostRoutes);
    if (known.length > 0) out.set(host, new Set(known.map(([family]) => family)));
  }
  return out;
}

function scriptHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  short: ReadonlyMap<string, RouteSum>,
  long: ReadonlyMap<string, RouteSum>,
  learned: boolean,
  hits: WebHit[],
): void {
  const day = dayOf(view.endIndex * SLOT_MS - 1);
  let regulars: Map<string, Set<UaFamily>> | null = null;
  for (const sum of short.values()) {
    // A rota sensível declarada é da 990412.
    if (sum.sensitive || sum.ok === 0) continue;
    const record = api.history.templates.get(templateKey(sum.host, sum.label));
    const deniedNow = long.get(sum.key)?.denied ?? 0;
    const segments = sum.label.slice(1).split('/');
    // O arquivo estático de um painel não exige credencial.
    const admin = isAdminPath(segments) && !isStaticAsset(segments);
    const protectedRoute = deniedNow > 0 || (record?.protectedDay ?? -1) >= day - LEARN_DAYS || admin;
    if (!protectedRoute) continue;
    let ok = 0;
    let writes = 0;
    const fresh: UaFamily[] = [];
    for (const [family, counts] of sum.families) {
      if (!SCRIPT_FAMILIES.has(family) || counts.ok === 0) continue;
      if ((record?.families.get(family) ?? -1) >= knownSince(day)) continue;
      regulars ??= hostFamilies(api, day);
      if (regulars.get(sum.host ?? '')?.has(family) === true) continue;
      fresh.push(family);
      ok += counts.ok;
      writes += counts.writes;
    }
    if (ok < scaled(API_THRESHOLDS.scriptOk, context.multiplier)) continue;
    const notes: EvidenceNote[] = ['new_agent', 'protected_route', 'valid_account_possible'];
    if (writes > 0) notes.push('write_success');
    const names = ordered(fresh);
    hits.push(
      apiHit({
        rule: '990409',
        level: writes > 0 || admin ? 10 : 7,
        learning: !learned,
        host: sum.host,
        route: routeOf(sum),
        eventName: `${plural(ok, 'resposta 2xx', 'respostas 2xx')} a cliente de script sem histórico nesta rota (${names.join(', ')}) em 15 min; a rota recusa quem não tem credencial`,
        weight: ok,
        firstMs: sum.firstMs,
        lastMs: sum.lastMs,
        ...windowOf(view, view.short),
        counters: {
          requests: sum.requests,
          blocked: sum.blocked,
          answered: ok,
          clients: distinctClients(sum),
        },
        participants: participantsOf(sum.tops),
        samples: sum.samples,
        notes,
        truncated: sum.truncated,
        families: names,
        uaSample: sum.uaSample,
      }),
    );
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// 990410: sondagem de rotas administrativas respondidas
// ---------------------------------------------------------------------------------------------------------------------

function adminHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  learned: boolean,
  hits: WebHit[],
): void {
  const day = dayOf(view.endIndex * SLOT_MS - 1);
  interface HostSum {
    host: string | null;
    paths: Map<string, { ok: number; denied: number; scriptOk: number; first: RawSample }>;
    requests: number;
    /** Os conjuntos de endereços de cada slot: a união só no achado. */
    clients: (IntSet | null)[];
    tops: Map<string, ApiClientCount>[];
    families: Set<UaFamily>;
    truncated: boolean;
  }
  const hosts = new Map<string, HostSum>();
  for (const slot of view.long) {
    const data = slot.api;
    if (data === null) continue;
    for (const [key, entry] of data.admin) {
      let sum = hosts.get(key);
      if (sum === undefined) {
        sum = {
          host: entry.host,
          paths: new Map(),
          requests: 0,
          clients: [],
          tops: [],
          families: new Set(),
          truncated: false,
        };
        hosts.set(key, sum);
      }
      sum.requests += entry.requests;
      sum.clients.push(entry.clients);
      sum.tops.push(entry.top);
      for (const family of entry.families.keys()) sum.families.add(family);
      sum.truncated ||= data.truncated || slot.truncated;
      for (const [path, counts] of entry.paths) {
        const held = sum.paths.get(path);
        if (held === undefined) sum.paths.set(path, { ...counts });
        else {
          held.ok += counts.ok;
          held.denied += counts.denied;
          held.scriptOk += counts.scriptOk;
          if (counts.first.atMs < held.first.atMs) held.first = counts.first;
        }
      }
    }
  }
  for (const [key, sum] of hosts) {
    const known = api.history.admin.get(key)?.paths;
    const fresh = [...sum.paths]
      .filter(([path, counts]) => {
        if (counts.ok + counts.denied === 0) return false;
        return (known?.get(adminDigest(path)) ?? -1) < knownSince(day);
      })
      .sort(([a, x], [b, y]) => y.ok + y.denied - (x.ok + x.denied) || (a < b ? -1 : 1));
    const scripted = fresh.some(([, counts]) => counts.scriptOk > 0);
    if (fresh.length < scaled(API_THRESHOLDS.adminPaths, context.multiplier) && !scripted) continue;
    const ok = fresh.reduce((total, [, counts]) => total + counts.ok, 0);
    const denied = fresh.reduce((total, [, counts]) => total + counts.denied, 0);
    const samples = fresh.map(([, counts]) => counts.first).sort((a, b) => a.atMs - b.atMs);
    hits.push(
      apiHit({
        rule: '990410',
        level: scripted ? 10 : 7,
        learning: !learned,
        host: sum.host,
        route: null,
        eventName: `${plural(fresh.length, 'rota administrativa nova respondida', 'rotas administrativas novas respondidas')} (${ok} com 2xx, ${denied} com 401 ou 403) em 60 min`,
        weight: fresh.length,
        firstMs: samples[0]?.atMs ?? view.endIndex * SLOT_MS - 1,
        lastMs: Math.max(...samples.map((sample) => sample.atMs), 0),
        ...windowOf(view, view.long),
        counters: {
          requests: sum.requests,
          answered: ok,
          distinctPaths: fresh.length,
          clients: unionSize(sum.clients),
        },
        participants: participantsOf(sum.tops),
        samples,
        notes: scripted ? ['new_agent'] : [],
        truncated: sum.truncated,
        families: ordered(sum.families),
        routes: fresh.map(([path, counts]) => ({ path, count: counts.ok + counts.denied })),
      }),
    );
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// 990411: enumeração distribuída de identificadores
// ---------------------------------------------------------------------------------------------------------------------

function enumerationHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  long: ReadonlyMap<string, RouteSum>,
  hits: WebHit[],
): void {
  const day = dayOf(view.endIndex * SLOT_MS - 1);
  for (const sum of long.values()) {
    // A soma dos distintos de cada slot é o teto da união: abaixo do limite, a união nem é feita.
    if (sum.idsBySlot < scaled(API_THRESHOLDS.enumIds, context.multiplier, sum.multiplier)) continue;
    const ids = distinctIds(sum);
    const clients = distinctClients(sum);
    // As proporções saem das leituras medidas: quem inunda a rota até o teto do conjunto não as tira do lugar.
    const reads = sum.idMeasured;
    if (ids < scaled(API_THRESHOLDS.enumIds, context.multiplier, sum.multiplier)) continue;
    if (clients < API_THRESHOLDS.enumClients) continue;
    if (ids < API_THRESHOLDS.enumDistinctShare * reads || reads > API_THRESHOLDS.enumPerClient * clients)
      continue;
    const record = sum.sensitive ? undefined : api.history.templates.get(templateKey(sum.host, sum.label));
    // A linha de base é o pico de identificadores por hora de cada dia; da rota sensível, não há (a regra dela é a 990412).
    const prior: number[] = [];
    if (record !== undefined) {
      for (let back = 1; back <= LEARN_DAYS; back += 1) {
        if (day - back >= record.firstDay) prior.push(record.peaks.get(day - back) ?? 0);
      }
    }
    const normal = median(prior);
    if (sum.idsBySlot < API_THRESHOLDS.enumFactor * normal) continue;
    const learned = prior.length >= LEARN_DAYS;
    const protectedRoute =
      sum.sensitive || sum.denied > 0 || (record?.protectedDay ?? -1) >= day - LEARN_DAYS;
    const notes: EvidenceNote[] = [];
    if (learned) notes.push('above_baseline');
    if (protectedRoute) notes.push('protected_route');
    hits.push(
      apiHit({
        rule: '990411',
        level: protectedRoute ? 10 : 7,
        learning: !learned,
        host: sum.host,
        route: routeOf(sum),
        eventName: `${ids} identificadores distintos lidos com sucesso nesta rota em 60 min, por ${clients} endereços (${(reads / clients).toFixed(1)} leituras cada, em média)`,
        weight: ids,
        firstMs: sum.firstMs,
        lastMs: sum.lastMs,
        ...windowOf(view, view.long),
        counters: {
          requests: sum.requests,
          blocked: sum.blocked,
          answered: sum.idRequests,
          distinctPaths: ids,
          clients,
        },
        participants: participantsOf(sum.tops),
        samples: sum.samples,
        notes,
        truncated: sum.truncated,
        families: ordered(sum.families.keys()),
        uaSample: sum.uaSample,
      }),
    );
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// 990412: rota sensível fora do padrão
// ---------------------------------------------------------------------------------------------------------------------

function sensitiveHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  short: ReadonlyMap<string, RouteSum>,
  live: readonly Slot[],
  hits: WebHit[],
): void {
  const lastHour = hourOf(view.endIndex * SLOT_MS - 1);
  const day = dayOf(view.endIndex * SLOT_MS - 1);
  for (const sum of short.values()) {
    if (!sum.sensitive || sum.declaredId === null) continue;
    const record = api.history.sensitive.get(sum.declaredId);
    const firstHour = record?.firstHour ?? lastHour;
    const learned = firstHour <= lastHour - LEARN_DAYS * 24;
    const reasons: EvidenceNote[] = [];
    let writes = 0;
    const freshAgents: UaFamily[] = [];
    for (const [family, counts] of sum.families) {
      if (!AUTOMATION_FAMILIES.has(family) || counts.ok === 0) continue;
      if ((record?.families.get(family) ?? -1) >= knownSince(day)) continue;
      freshAgents.push(family);
      writes += counts.writes;
    }
    if (freshAgents.length > 0) reasons.push('new_agent');
    const freshCountries: string[] = [];
    for (const [index, counts] of sum.countries) {
      const code = api.countryCode(index);
      if (code === null || counts.ok === 0) continue;
      if ((record?.countries.get(code) ?? -1) >= knownSince(day)) continue;
      freshCountries.push(code);
      writes += counts.writes;
    }
    if (freshCountries.length > 0) reasons.push('new_country');
    // O volume: as 2 horas que terminam agora, contra a mesma hora dos 7 dias anteriores.
    let volume = 0;
    for (let hour = lastHour - API_THRESHOLDS.sensitiveHours + 1; hour <= lastHour; hour += 1) {
      volume += record?.hours.get(hour) ?? 0;
    }
    for (const slot of live) {
      if (hourOf(slot.startMs) <= lastHour - API_THRESHOLDS.sensitiveHours) continue;
      for (const route of slot.api?.routes.values() ?? []) {
        if (route.sensitive && route.declaredId === sum.declaredId) volume += route.ok;
      }
    }
    const expected = expectedOf(
      (hour) => record?.hours.get(hour) ?? 0,
      firstHour,
      lastHour,
      API_THRESHOLDS.sensitiveHours,
    );
    const floor = scaled(API_THRESHOLDS.sensitiveFloor, context.multiplier, sum.multiplier);
    if (volume >= floor && volume >= API_THRESHOLDS.sensitiveFactor * expected.value)
      reasons.push('above_baseline');
    if (reasons.length === 0) continue;
    const notes: EvidenceNote[] = [...reasons];
    if (writes > 0) notes.push('write_success');
    const parts: string[] = [];
    const agents = ordered(freshAgents);
    if (agents.length > 0) parts.push(`2xx a cliente sem histórico na rota (${agents.join(', ')})`);
    if (freshCountries.length > 0)
      parts.push(`2xx a país sem histórico na rota (${[...freshCountries].sort().join(', ')})`);
    if (reasons.includes('above_baseline')) {
      parts.push(
        `${volume} respostas 2xx em ${API_THRESHOLDS.sensitiveHours} h (o normal: ${Math.round(expected.value)})`,
      );
    }
    hits.push(
      apiHit({
        rule: '990412',
        level: writes > 0 || reasons.length >= 2 ? 10 : 7,
        learning: !learned,
        host: sum.host,
        route: routeOf(sum),
        eventName: `Rota sensível: ${parts.join('; ')}`,
        weight: sum.ok,
        firstMs: sum.firstMs,
        lastMs: sum.lastMs,
        ...windowOf(view, view.short),
        counters: {
          requests: sum.requests,
          blocked: sum.blocked,
          answered: sum.ok,
          clients: distinctClients(sum),
        },
        participants: participantsOf(sum.tops),
        samples: sum.samples,
        notes,
        truncated: sum.truncated,
        families: ordered(sum.families.keys()),
        uaSample: sum.uaSample,
      }),
    );
  }
}

// ---------------------------------------------------------------------------------------------------------------------

/**
 * As regras de abuso de API sobre uma janela (o objeto atrasado, sozinho, fica de fora: ele só entra na linha de base). Um
 * passo por regra: a avaliação devolve a vez ao laço de eventos entre elas.
 */
export function* apiHits(view: WindowView, context: RuleContext, hits: WebHit[]): Generator<void, void> {
  const api = context.api;
  if (api === null || view.late) return;
  const live = [...api.slots()].filter(
    (slot) => !slot.late && slot.index <= view.endIndex && !api.history.isSettled(slot),
  );
  const learned = api.history.learned(view.endIndex * SLOT_MS);
  slowBruteForceHits(view, context, api, live, hits);
  yield;
  const short = routeSums(view.short);
  const long = routeSums(view.long);
  yield;
  scriptHits(view, context, api, short, long, learned, hits);
  yield;
  adminHits(view, context, api, learned, hits);
  yield;
  enumerationHits(view, context, api, long, hits);
  yield;
  sensitiveHits(view, context, api, short, live, hits);
}

/**
 * O normal da 990407 (`RuleContext.baselines`): a mediana das falhas por 15 min na mesma hora dos 7 dias anteriores, por
 * host e rota, só das rotas com os 7 dias de história.
 */
export function loginBaselines(history: ApiHistory, nowMs: number): Map<string, number> {
  const hour = hourOf(nowMs);
  const out = new Map<string, number>();
  for (const record of history.login.values()) {
    const expected = expectedOf((at) => record.hours.get(at)?.[0] ?? 0, record.firstHour, hour, 1);
    if (expected.days < LEARN_DAYS) continue;
    out.set(loginKey(record.host, record.routeId), expected.value / 4);
  }
  return out;
}
