import {
  type ApiHistory,
  adminDigest,
  dayOf,
  type Expected,
  expectedOf,
  HOUR_MS,
  hourOf,
  KNOWN_DAYS,
  LEARN_DAYS,
  loginKey,
  median,
  spreadOf,
  templateKey,
} from './api-history.js';
import {
  AUTOMATION_FAMILIES,
  type AdminPath,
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
import { catchAllGuard, type ClientRef, OVERFLOW_HOST, type RawSample, type Slot } from './tally.js';
import { UA_FAMILIES, type UaFamily } from './user-agent.js';

/**
 * Abuso de API pelos logs do ALB: as regras 990408 a 990412, sobre a contagem por rota (`api-watch.ts`) e a linha de base
 * (`api-history.ts`). O que as regras por endereço não pegam: um IP por requisição, ritmo lento, clientes de script com
 * credencial válida, leitura em série de identificadores e as rotas de dinheiro e de gestão.
 *
 * Todas somam **todos os endereços** (a chave é a rota ou o balanceador, nunca o IP nem o SNI): o achado sai sem `sourceIp`,
 * com os maiores na evidência. Nenhuma é calada por fonte confiável (a fonte confiável já fica fora da contagem, em
 * `api-watch.ts`, menos nas falhas de login, que contam como na 990407). Nada que o atacante escolhe entra em título ou
 * evento: só contagens, nomes de família de User-Agent e códigos de país das tabelas do nó. Na 990408, as falhas dos clientes
 * que a 990405 apontou ficam fora da soma (`spreadOf`): esses já estão num achado, e não viram dois.
 *
 * **Falso positivo** (pico de acesso, aplicativo, loja ou escritório atrás de NAT): cada regra compara com o normal da própria
 * rota (`api-history.ts`), e nenhuma alerta antes de 7 dias de história. Até lá, o que passaria dos limites vai para a
 * observação do balanceador (`learning`), que conta e não alerta. No pico de acesso, as tentativas de login sobem junto com
 * as falhas (a 990408 exige que a taxa de falha suba), e o público pede os mesmos identificadores (a 990411 exige que a
 * maioria das leituras seja de identificadores diferentes).
 *
 * | Regra    | O que soma                                                     | Dispara                                                          |
 * | -------- | -------------------------------------------------------------- | ---------------------------------------------------------------- |
 * | `990408` | falhas espalhadas de login por rota, em 1 h, 6 h e 24 h        | 30 em 1 h e 5× o normal; 60 em 6 h ou 120 em 24 h e 3× o normal;  |
 * |          |                                                                | e a taxa de falha a 2× a normal (ou 50%)                         |
 * | `990409` | 2xx a família de script nova numa rota que recusa anônimo      | 3 em 15 min; abaixo disso, nível 5 (a família regular não é nova) |
 * | `990410` | rotas administrativas novas respondidas (2xx, 401, 403)        | 5 em 60 min, ou 1 com 2xx a script; 5 em 24 h, nível 5           |
 * | `990411` | identificadores distintos lidos com 2xx numa rota              | 30 em 60 min de 10 endereços (200 com menos) e 5× o pico normal  |
 * | `990412` | rota sensível declarada: família, país e volume                | família de automação ou país novos com 2xx; ou 5× o normal       |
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
  /**
   * 990408: a taxa de falha de agora, contra a normal da mesma hora: pelo menos 2 vezes ela, ou 50%. No pico de acesso as
   * tentativas e as falhas sobem juntas, e a taxa não muda.
   */
  slowRateFactor: 2,
  slowRateCeiling: 0.5,
  /** 990409: respostas 2xx a famílias de script novas, em 15 min (abaixo disso, uma basta para o nível 5). */
  scriptOk: 3,
  /**
   * 990409: a família de script atendida com 2xx em tantas rotas que recusam anônimo (nos últimos 30 dias) é cliente de
   * sempre da API (o aplicativo móvel), e não é nova numa rota que ela ainda não usava.
   */
  scriptHostRoutes: 3,
  /** 990410: rotas administrativas novas respondidas, em 60 min (ou em 24 h, no nível 5). */
  adminPaths: 5,
  /** 990410: rotas com 2xx a script para o nível 10 (ou uma escrita). */
  adminScriptedHigh: 2,
  /** 990411. */
  enumIds: 30,
  enumClients: 10,
  /** Com menos de 10 endereços, só com muitos identificadores distintos. */
  enumFewClientsIds: 200,
  /** A maioria das leituras é de identificador diferente (o público de um pico de acesso pede os mesmos). */
  enumDistinctShare: 0.5,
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
  /** Mais de um SNI na janela: o host não é mostrado. */
  mixedHosts: boolean;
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
    mixedHosts: route.mixedHosts,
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
  if (route.mixedHosts || route.host !== sum.host) sum.mixedHosts = true;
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

/** O host que se mostra: o declarado, ou o SNI quando foi um só. */
const shownHost = (sum: RouteSum): string | null => (sum.mixedHosts ? null : sum.host);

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
      const spread = spreadOf(route);
      const held = item.hours.get(hour) ?? [0, 0];
      item.hours.set(hour, [held[0] + spread.failures, held[1] + spread.attempts]);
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
      const normalAttempts = expectedOf((hour) => past(hour)[1], firstHour, lastHour, window.hours).value;
      if (!failureRateRises(failures, attempts, expected.value, normalAttempts)) continue;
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

/**
 * A taxa de falha de agora passou de 2 vezes a normal da mesma hora (ou de 50%). Sem tentativas no normal, não há taxa para
 * comparar, e vale só a contagem.
 */
function failureRateRises(
  failures: number,
  attempts: number,
  normalFailures: number,
  normalAttempts: number,
): boolean {
  if (normalAttempts <= 0 || attempts <= 0) return true;
  const normal = Math.min(1, normalFailures / normalAttempts);
  return (
    failures / attempts >= Math.min(API_THRESHOLDS.slowRateFactor * normal, API_THRESHOLDS.slowRateCeiling)
  );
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
        // O apontado pela 990405 ficou fora da soma: fica fora da evidência também.
        if (cell.failures === 0 || cell.pointed) continue;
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
    eventName: `${plural(failures, 'falha', 'falhas')} de login em ${hours} h nesta rota (${Math.round((100 * failures) / Math.max(1, attempts))}% das tentativas), somando todos os endereços, fora os que a força bruta por endereço já aponta (${normal})`,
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

/** A rota recusou anônimo (401 ou 403 da aplicação) nos últimos 7 dias. */
const recentlyProtected = (protectedDay: number | null | undefined, day: number): boolean =>
  (protectedDay ?? -1) >= day - LEARN_DAYS;

/**
 * As famílias de script regulares do balanceador: atendidas com 2xx em pelo menos `scriptHostRoutes` rotas que recusam
 * anônimo (o aplicativo móvel). Só as rotas protegidas contam: as públicas aprendem qualquer família sem avaliação, e quem
 * as visitasse com um script o tornaria "regular".
 */
function regularFamilies(api: ApiContext, day: number): Set<UaFamily> {
  const counts = new Map<UaFamily, number>();
  for (const record of api.history.templates.values()) {
    if (!recentlyProtected(record.protectedDay, day)) continue;
    for (const [family, lastDay] of record.families) {
      if (lastDay >= knownSince(day)) counts.set(family, (counts.get(family) ?? 0) + 1);
    }
  }
  const out = new Set<UaFamily>();
  for (const [family, routes] of counts) if (routes >= API_THRESHOLDS.scriptHostRoutes) out.add(family);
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
  let regulars: Set<UaFamily> | null = null;
  for (const sum of short.values()) {
    // A rota sensível declarada é da 990412.
    if (sum.sensitive || sum.ok === 0) continue;
    const record = api.history.templates.get(templateKey(sum.label));
    const deniedNow = long.get(sum.key)?.denied ?? 0;
    // A prova de que a rota exige credencial é a recusa da aplicação (o 403 do WAF não conta: `api-watch.ts`).
    if (deniedNow === 0 && !recentlyProtected(record?.protectedDay, day)) continue;
    const segments = sum.label.slice(1).split('/');
    const admin = isAdminPath(segments) && !isStaticAsset(segments);
    let ok = 0;
    let writes = 0;
    const fresh: UaFamily[] = [];
    for (const [family, counts] of sum.families) {
      if (!SCRIPT_FAMILIES.has(family) || counts.ok === 0) continue;
      if ((record?.families.get(family) ?? -1) >= knownSince(day)) continue;
      regulars ??= regularFamilies(api, day);
      if (regulars.has(family)) continue;
      fresh.push(family);
      ok += counts.ok;
      writes += counts.writes;
    }
    if (ok === 0) continue;
    // Abaixo do limite, o nível 5: o que passa por aqui vira conhecido da rota quando o slot sai da memória, e o ritmo
    // lento não pode chegar lá sem ter sido apontado.
    const many = ok >= scaled(API_THRESHOLDS.scriptOk, context.multiplier);
    const level = many ? (writes > 0 || admin ? 10 : 7) : writes > 0 ? 7 : 5;
    const notes: EvidenceNote[] = ['new_agent', 'protected_route', 'valid_account_possible'];
    if (writes > 0) notes.push('write_success');
    const names = ordered(fresh);
    hits.push(
      apiHit({
        rule: '990409',
        level,
        learning: !learned,
        host: shownHost(sum),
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

/** O mesmo tamanho, com 2% de folga (como na guarda do catch-all da 990403). */
const sameBytes = (a: number, b: number): boolean => Math.abs(a - b) <= 0.02 * Math.max(a, b);

/**
 * A resposta 2xx parece a página que o site dá a qualquer caminho: nenhuma resposta 404 da aplicação na janela, outra rota
 * administrativa nova com o mesmo tamanho, ou o tamanho da página inicial de algum host (ou o de 3 sondas diferentes, pela
 * guarda da 990403).
 */
function catchAllOf(
  slots: readonly Slot[],
  notFound: number,
  sizes: readonly number[],
): (bytes: number) => boolean {
  const hosts = new Set<string>();
  for (const slot of slots) {
    for (const key of slot.roots.keys()) hosts.add(key);
    for (const key of slot.probeSizes.keys()) hosts.add(key);
  }
  return (bytes) => {
    if (notFound === 0) return true;
    if (sizes.filter((size) => sameBytes(size, bytes)).length >= 2) return true;
    for (const key of hosts) {
      if (catchAllGuard(slots, { host: key === '' ? null : key, bytes })(null)) return true;
    }
    return false;
  };
}

function adminHits(
  view: WindowView,
  context: RuleContext,
  api: ApiContext,
  learned: boolean,
  hits: WebHit[],
): void {
  const day = dayOf(view.endIndex * SLOT_MS - 1);
  const lastHour = hourOf(view.endIndex * SLOT_MS - 1);
  const paths = new Map<string, AdminPath>();
  let host: string | null = null;
  let mixedHosts = false;
  let seen = false;
  let requests = 0;
  let blocked = 0;
  let notFound = 0;
  let truncated = false;
  const clients: (IntSet | null)[] = [];
  const tops: Map<string, ApiClientCount>[] = [];
  const families = new Set<UaFamily>();
  for (const slot of view.long) {
    const data = slot.api;
    if (data === null) continue;
    notFound += data.notFound;
    const bucket = data.admin;
    if (bucket === null) continue;
    if (!seen) {
      host = bucket.host;
      seen = true;
    }
    mixedHosts ||= bucket.mixedHosts || bucket.host !== host;
    requests += bucket.requests;
    blocked += bucket.blocked;
    clients.push(bucket.clients);
    tops.push(bucket.top);
    for (const family of bucket.families.keys()) families.add(family);
    truncated ||= data.truncated || slot.truncated;
    for (const [path, counts] of bucket.paths) {
      const held = paths.get(path);
      if (held === undefined) paths.set(path, { ...counts });
      else {
        held.ok += counts.ok;
        held.denied += counts.denied;
        held.scriptOk += counts.scriptOk;
        held.scriptWrites += counts.scriptWrites;
        if (held.okBytes < 0) held.okBytes = counts.okBytes;
        if (counts.first.atMs < held.first.atMs) held.first = counts.first;
      }
    }
  }
  if (paths.size === 0) return;
  const record = api.history.admin;
  const unknown = [...paths].filter(
    ([path]) => (record?.paths.get(adminDigest(path))?.lastDay ?? -1) < knownSince(day),
  );
  const catchAll = catchAllOf(
    view.long,
    notFound,
    unknown.flatMap(([, counts]) => (counts.ok > 0 && counts.okBytes >= 0 ? [counts.okBytes] : [])),
  );
  // Respondida: 401 ou 403 da aplicação, ou 2xx que não é a página de qualquer caminho.
  const realOk = (counts: AdminPath): boolean => counts.ok > 0 && !catchAll(counts.okBytes);
  const fresh = unknown
    .filter(([, counts]) => counts.denied > 0 || realOk(counts))
    .sort(([a, x], [b, y]) => y.ok + y.denied - (x.ok + x.denied) || (a < b ? -1 : 1));
  if (fresh.length === 0) return;
  const scripted = fresh.filter(([, counts]) => counts.scriptOk > 0 && realOk(counts));
  const scriptedWrite = scripted.some(([, counts]) => counts.scriptWrites > 0);
  const floor = scaled(API_THRESHOLDS.adminPaths, context.multiplier);
  // As novas das últimas 24 h que já estão na linha de base: quem sonda 4 por hora soma aqui.
  let recent = 0;
  for (const item of record?.paths.values() ?? []) if (item.firstHour >= lastHour - 23) recent += 1;
  let level: number;
  let span: string;
  if (scripted.length >= API_THRESHOLDS.adminScriptedHigh || scriptedWrite) [level, span] = [10, '60 min'];
  else if (fresh.length >= floor || scripted.length > 0) [level, span] = [7, '60 min'];
  else if (fresh.length + recent >= floor) [level, span] = [5, '24 h'];
  else return;
  const ok = fresh.reduce((total, [, counts]) => total + (realOk(counts) ? counts.ok : 0), 0);
  const denied = fresh.reduce((total, [, counts]) => total + counts.denied, 0);
  const samples = fresh.map(([, counts]) => counts.first).sort((a, b) => a.atMs - b.atMs);
  const total = span === '24 h' ? fresh.length + recent : fresh.length;
  hits.push(
    apiHit({
      rule: '990410',
      level,
      learning: !learned,
      host: mixedHosts ? null : host,
      route: null,
      eventName: `${plural(total, 'rota administrativa nova respondida', 'rotas administrativas novas respondidas')} em ${span} (nesta hora: ${ok} com 2xx, ${denied} com 401 ou 403)`,
      weight: total,
      firstMs: samples[0]?.atMs ?? view.endIndex * SLOT_MS - 1,
      lastMs: Math.max(...samples.map((sample) => sample.atMs), 0),
      ...windowOf(view, view.long),
      counters: {
        requests,
        blocked,
        answered: ok,
        distinctPaths: total,
        clients: unionSize(clients),
      },
      participants: participantsOf(tops),
      samples,
      notes: scripted.length > 0 ? ['new_agent'] : [],
      truncated,
      families: ordered(families),
      routes: fresh.map(([path, counts]) => ({ path, count: counts.ok + counts.denied })),
    }),
  );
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
    const floor = scaled(API_THRESHOLDS.enumIds, context.multiplier, sum.multiplier);
    // A soma dos distintos de cada slot é o teto da união: abaixo do limite, a união nem é feita.
    if (sum.idsBySlot < floor) continue;
    const ids = distinctIds(sum);
    if (ids < floor) continue;
    const clients = distinctClients(sum);
    // Poucos endereços lendo em série: só com muitos identificadores. Não há teto por endereço: um conjunto fixo de
    // endereços, cada um lendo dezenas, é o caso mais comum.
    const few = scaled(API_THRESHOLDS.enumFewClientsIds, context.multiplier, sum.multiplier);
    if (clients < API_THRESHOLDS.enumClients && ids < few) continue;
    // A proporção sai das leituras medidas: quem inunda a rota até o teto do conjunto não a tira do lugar.
    if (ids < API_THRESHOLDS.enumDistinctShare * sum.idMeasured) continue;
    const record = sum.sensitive ? undefined : api.history.templates.get(templateKey(sum.label));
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
    const protectedRoute = sum.sensitive || sum.denied > 0 || recentlyProtected(record?.protectedDay, day);
    const notes: EvidenceNote[] = [];
    if (learned) notes.push('above_baseline');
    if (protectedRoute) notes.push('protected_route');
    const average = clients > 0 ? `, ${(sum.idRequests / clients).toFixed(1)} leituras cada, em média` : '';
    hits.push(
      apiHit({
        rule: '990411',
        level: protectedRoute ? 10 : 7,
        learning: !learned,
        host: shownHost(sum),
        route: routeOf(sum),
        eventName: `${ids} identificadores distintos lidos com sucesso nesta rota em 60 min, por ${plural(clients, 'endereço', 'endereços')}${average}`,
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
        host: shownHost(sum),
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
