import { DETECTION_UA_GROUPS } from '@verax/shared';
import { isDigit } from './ascii.js';
import { methodOf } from './evidence.js';
import { IntSet, type KeyedHash } from './hash.js';
import { SLOT_MS, type WebLimits } from './limits.js';
import type { RouteTable } from './routes.js';
import {
  type ClientRef,
  detach,
  type LineObserver,
  type ObservedLine,
  type RawSample,
  type Slot,
} from './tally.js';
import { sampleUserAgent, TOOL_FAMILIES, type UaFamily } from './user-agent.js';

/**
 * Abuso de API pelos logs do ALB: a contagem **por rota, somando todos os endereços**, ao lado da contagem por cliente do
 * motor (`tally.ts`). É o que as regras 990409 a 990412 leem (`api-rules.ts`), e o que a linha de base (`api-history.ts`)
 * guarda quando o slot sai da memória.
 *
 * Um IP por requisição (proxies residenciais) não chega a nenhum limite por endereço: aqui a chave é a rota (o caminho
 * mascarado, `path.ts`, ou a rota declarada como `sensitive`) e o balanceador inteiro, para as rotas administrativas. Só entra o
 * que alguma regra usa:
 *
 * - **rota sensível declarada:** toda linha (as respostas 2xx por família de User-Agent, por país e as escritas);
 * - **rota que recusa** (401 ou 403 da aplicação): a prova de que a rota exige credencial;
 * - **2xx de cliente de script** (curl, wget, Python, Go, OkHttp, Java, Node, PHP, Postman, ou sem User-Agent);
 * - **2xx de GET num caminho com identificador** (`{num}`, `{uuid}`, `{hex}`, `{token}`, `{email}`): os identificadores
 *   distintos, só pelo hash com chave, que nunca é gravado;
 * - **rota administrativa respondida** (2xx, 401 ou 403 da aplicação, e não 404): o dicionário `ADMIN_WORDS`.
 *
 * **O SNI não é chave.** O host da linha é o SNI do TLS, que quem pede escolhe ou omite (o balanceador encaminha pelo
 * cabeçalho Host, que o log não traz). A rota mascarada soma todos os hosts, as rotas administrativas são do balanceador
 * inteiro e a rota sensível declarada casa pelo caminho em qualquer SNI. O host só é mostrado na evidência, quando é um só.
 *
 * **O que a aplicação respondeu.** 2xx, 401, 403 e 404 são os do alvo (`targetStatus`). A linha barrada pelo WAF, ou sem alvo
 * (resposta fixa do próprio balanceador), não prova que a rota existe nem que ela recusa anônimo: só conta como bloqueada.
 *
 * A fonte confiável do cliente (monitor, escritório, parceiro, pentest) não entra: a integração conhecida não vira "cliente de
 * script novo". O User-Agent nunca isenta ninguém.
 *
 * **Memória:** rotas por slot (`maxApiRoutes`) e posições de hash somadas (`maxApiHashCells`), com teto. No teto de rotas,
 * sai a metade com menos movimento (nunca a declarada). Um quarto das posições fica para os conjuntos pequenos (até 64
 * valores): uma rota movimentada para de crescer antes, e a rota quieta que começa a ser lida em série ainda é medida. Todo
 * corte marca o slot como piso (`truncated`); o do orçamento vira também a nota do motor `api_truncated`. Nada do que fica
 * guardado é a linha: contagens, o caminho mascarado, até 4 amostras mascaradas e o User-Agent limpo de até 120 caracteres.
 */

/** Scripts e bibliotecas HTTP (o grupo `script` das regras por cliente) e o pedido sem User-Agent. */
export const SCRIPT_FAMILIES: ReadonlySet<UaFamily> = new Set<UaFamily>([
  ...DETECTION_UA_GROUPS.script,
  'empty',
]);

/** O que não é navegador nem robô de busca: script, ferramenta de ataque, sem User-Agent ou fora do dicionário. */
export const AUTOMATION_FAMILIES: ReadonlySet<UaFamily> = new Set<UaFamily>([
  ...SCRIPT_FAMILIES,
  ...TOOL_FAMILIES,
  'other',
]);

/**
 * Rotas administrativas e de operação de dinheiro: painéis de administração e de filas, e as palavras de saque, repasse,
 * conciliação e estorno. Casa o segmento inteiro ou uma palavra dele separada por `-`, `_` ou `.` (`merchant-withdrawal`,
 * `admin.php`). Genérico: nenhuma rota de cliente aqui.
 */
export const ADMIN_WORDS: ReadonlySet<string> = new Set([
  'admin',
  'admins',
  'administrator',
  'administrators',
  'administration',
  'administrador',
  'administracao',
  'backoffice',
  'superadmin',
  'sysadmin',
  'internal',
  'interno',
  'console',
  'manage',
  'management',
  'gestao',
  'sidekiq',
  'resque',
  'hangfire',
  'horizon',
  'telescope',
  'flower',
  'bullboard',
  'payout',
  'payouts',
  'withdraw',
  'withdraws',
  'withdrawal',
  'withdrawals',
  'saque',
  'saques',
  'repasse',
  'repasses',
  'settlement',
  'settlements',
  'reconciliation',
  'conciliacao',
  'chargeback',
  'chargebacks',
  'refund',
  'refunds',
  'estorno',
  'estornos',
]);
const ADMIN_COMPOUNDS: ReadonlySet<string> = new Set(['back-office', 'bull-board', 'super-admin']);
const MAX_ADMIN_SEGMENTS = 8;

const isWordBreak = (code: number): boolean => code === 45 || code === 95 || code === 46;

/** O segmento (normalizado) é, ou tem como palavra, um termo administrativo. */
function isAdminSegment(segment: string): boolean {
  if (ADMIN_WORDS.has(segment) || ADMIN_COMPOUNDS.has(segment)) return true;
  let start = 0;
  for (let i = 0; i <= segment.length; i += 1) {
    if (i < segment.length && !isWordBreak(segment.charCodeAt(i))) continue;
    if (i > start && ADMIN_WORDS.has(segment.slice(start, i))) return true;
    start = i + 1;
  }
  return false;
}

/** O caminho normalizado passa por uma rota administrativa (nos 8 primeiros segmentos). */
export function isAdminPath(segments: readonly string[]): boolean {
  const count = Math.min(segments.length, MAX_ADMIN_SEGMENTS);
  for (let i = 0; i < count; i += 1) if (isAdminSegment(segments[i] ?? '')) return true;
  return false;
}

/** Arquivos estáticos do site (scripts, estilos, imagens, fontes): o nome com hash não é identificador de nada. */
const STATIC_EXTENSIONS: ReadonlySet<string> = new Set([
  'js',
  'mjs',
  'css',
  'map',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'ico',
  'webp',
  'avif',
  'woff',
  'woff2',
  'ttf',
  'eot',
]);

/** O último segmento é um arquivo estático (pela extensão). */
export function isStaticAsset(segments: readonly string[]): boolean {
  const last = segments.at(-1) ?? '';
  const dot = last.lastIndexOf('.');
  return dot > 0 && STATIC_EXTENSIONS.has(last.slice(dot + 1));
}

/** O caminho mascarado tem um marcador de identificador (o que muda de uma requisição para outra). */
export const hasIdMarker = (masked: string): boolean => masked.includes('{') && !masked.endsWith('{etc}');

/** O segmento pode ter identificador: tem algarismo e não é versão de API (`v1`, `v10`), que está em quase todo caminho. */
const maybeIdSegment = (segment: string): boolean => {
  if (segment.length <= 3 && segment.charCodeAt(0) === 118) {
    let digits = true;
    for (let i = 1; i < segment.length; i += 1) digits &&= isDigit(segment.charCodeAt(i));
    if (digits) return false;
  }
  for (let i = 0; i < segment.length; i += 1) if (isDigit(segment.charCodeAt(i))) return true;
  return false;
};

const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
export const isWrite = (method: string | null): boolean => method !== null && WRITE_METHODS.has(method);

/** Respostas 2xx (e as escritas) de uma família ou de um país, numa rota e num slot. */
export interface OkCount {
  ok: number;
  writes: number;
}

/** Os maiores de uma rota num slot: só para a evidência. */
export interface ApiClientCount {
  ref: ClientRef;
  requests: number;
  ok: number;
}

/** O host que se mostra: o declarado, ou o SNI quando foi um só. */
interface HostSeen {
  host: string | null;
  /** Mais de um SNI (ou um e nenhum): o host não é mostrado. */
  mixedHosts: boolean;
}

/** Uma rota num slot. */
export interface ApiRoute extends HostSeen {
  /** `d:<id da rota declarada>` ou `m:<caminho mascarado>` (todos os hosts somados). */
  key: string;
  /** O caminho declarado (com `*`) ou o mascarado. */
  label: string;
  /** Rota declarada pelo cliente como sensível. */
  sensitive: boolean;
  /** O id da rota declarada; null nas mascaradas. */
  declaredId: string | null;
  multiplier: number;
  requests: number;
  /** Barradas pelo WAF. */
  blocked: number;
  ok: number;
  writesOk: number;
  /** 401 ou 403 da aplicação: a rota exige credencial. */
  denied: number;
  /** 2xx por família de User-Agent: todas na sensível, só as de script nas outras. */
  families: Map<UaFamily, OkCount>;
  /** 2xx por país (índice da tabela; só cliente direto e país conhecido). Só na sensível. */
  countries: Map<number, OkCount>;
  /** Identificadores distintos com 2xx (hash do caminho normalizado); null sem nenhum. */
  ids: IntSet | null;
  /** GET com 2xx num caminho com identificador. */
  idRequests: number;
  /**
   * As dessas leituras feitas enquanto o conjunto de identificadores tinha lugar: a proporção da 990411 (identificadores
   * diferentes por leitura) sai só delas, para que o teto do conjunto não a distorça.
   */
  idMeasured: number;
  /** O conjunto de identificadores parou de crescer (o teto dele ou o da memória): os distintos são piso. */
  idsCapped: boolean;
  /** Clientes distintos (o hash com chave do endereço ou do /64). */
  clients: IntSet | null;
  /** Os primeiros clientes, para a evidência. */
  top: Map<string, ApiClientCount>;
  first: number;
  last: number;
  samples: RawSample[];
  /** O primeiro User-Agent de automação com 2xx, limpo (`sampleUserAgent`). */
  uaSample: string | null;
}

/** Uma rota administrativa respondida pela aplicação, num slot. */
export interface AdminPath {
  ok: number;
  denied: number;
  /** 2xx a cliente de script ou sem User-Agent. */
  scriptOk: number;
  /** Dessas, as escritas. */
  scriptWrites: number;
  /** O tamanho da primeira resposta 2xx (a página que o site dá a qualquer caminho tem sempre o mesmo); -1 sem 2xx. */
  okBytes: number;
  first: RawSample;
}

/** As rotas administrativas do balanceador num slot, somados os hosts (o SNI é de quem pede). */
export interface AdminBucket extends HostSeen {
  paths: Map<string, AdminPath>;
  requests: number;
  /** Sondas barradas pelo WAF: contam aqui, e nunca como rota respondida. */
  blocked: number;
  clients: IntSet | null;
  top: Map<string, ApiClientCount>;
  first: number;
  last: number;
  families: Map<UaFamily, OkCount>;
}

/** O que o abuso de API contou num slot (`Slot.api`). */
export class ApiSlot {
  readonly routes = new Map<string, ApiRoute>();
  admin: AdminBucket | null = null;
  /** Respostas 404 da aplicação: prova de que o balanceador não responde 2xx a qualquer caminho. */
  notFound = 0;
  /** Posições de hash deste slot (para devolver ao largar). */
  cells = 0;
  truncated = false;
  /** O orçamento de memória (e não o teto de um conjunto) cortou alguma contagem: a nota `api_truncated`. */
  squeezed = false;
}

const MAX_IDS_PER_ROUTE = 2_048;
const MAX_CLIENTS_PER_ROUTE = 2_048;
const MAX_TOP = 16;
const MAX_SAMPLES = 4;
const MAX_ADMIN_PATHS = 256;
const MAX_COUNTRIES = 64;
const MEMO_ENTRIES = 8_192;
/** As posições que só os conjuntos pequenos usam: a rota movimentada não cega a enumeração numa rota quieta. */
const RESERVED_SHARE = 0.25;
/** Até aqui (64 valores), o conjunto é pequeno e pode usar a reserva. */
const SMALL_SET_CELLS = 128;
const FIRST_SET_CELLS = 32;

const isOk = (status: number): boolean => status >= 200 && status <= 299;

export interface ApiWatchOptions {
  hash: KeyedHash;
  limits: WebLimits;
  /** O hash com chave do cliente (`WebTally.tagOf`): o mesmo endereço, o mesmo valor. */
  tagOf: (ref: ClientRef) => number;
}

/** A contagem por rota: o `WebTally` chama `see` a cada linha contada (antes do teto de clientes dele) e `release` ao largar. */
export class ApiWatch implements LineObserver {
  private readonly hash: KeyedHash;
  private readonly limits: WebLimits;
  /** O orçamento dos conjuntos grandes (o resto é a reserva dos pequenos). */
  private readonly sharedCells: number;
  private readonly tagOf: (ref: ClientRef) => number;
  private routes: RouteTable | null = null;
  /** null sem fonte confiável em vigor: nenhuma conta a fazer por endereço. */
  private trusted: ((ip: string) => boolean) | null = null;
  private readonly trustedMemo = new Map<string, boolean>();
  private hashCells = 0;
  private readonly slots = new Set<Slot>();

  constructor(options: ApiWatchOptions) {
    this.hash = options.hash;
    this.limits = options.limits;
    this.sharedCells = Math.floor(options.limits.maxApiHashCells * (1 - RESERVED_SHARE));
    this.tagOf = options.tagOf;
  }

  readonly active = true;

  /** A configuração de agora: as rotas declaradas e as fontes confiáveis valem para as linhas seguintes. */
  configure(routes: RouteTable, trusted: ((ip: string) => boolean) | null): void {
    this.routes = routes;
    this.trusted = trusted;
    this.trustedMemo.clear();
  }

  get usage(): { hashCells: number } {
    return { hashCells: this.hashCells };
  }

  private isTrusted(ref: ClientRef): boolean {
    if (this.trusted === null) return false;
    const known = this.trustedMemo.get(ref.ip);
    if (known !== undefined) return known;
    const value = this.trusted(ref.ip);
    if (this.trustedMemo.size >= MEMO_ENTRIES) this.trustedMemo.clear();
    this.trustedMemo.set(ref.ip, value);
    return value;
  }

  see(slot: Slot, input: ObservedLine): void {
    const { line, ref, segments } = input;
    if (segments === null || this.isTrusted(ref)) return;
    // O que a aplicação respondeu: a linha barrada pelo WAF, ou sem alvo, não diz nada da rota.
    const answered = !line.blocked && line.targetStatus > 0;
    const status = line.targetStatus;
    const ok = answered && isOk(status);
    const denied = answered && (status === 401 || status === 403);
    const offset = Math.min(SLOT_MS - 1, Math.max(0, line.timeMs - slot.startMs));
    const routes = this.routes;
    // A rota sensível casa pelo caminho, em qualquer SNI.
    const declared =
      routes === null || routes.empty
        ? null
        : routes.matchKindAnyHost('sensitive', line.method ?? '', segments);
    if (declared !== null) {
      const route = this.routeOf(slot, `d:${declared.route.id}`, {
        host: declared.route.host,
        label: declared.route.path,
        sensitive: true,
        declaredId: declared.route.id,
        multiplier: declared.route.multiplier,
      });
      if (route !== null) this.count(slot, route, input, offset, ok, denied);
      return;
    }
    if (answered && status === 404) this.dataOf(slot).notFound += 1;
    // A rota de login declarada é da contagem de login; as outras declaradas (e as não declaradas) seguem aqui.
    const { family } = input;
    const script = SCRIPT_FAMILIES.has(family);
    // Os arquivos estáticos de um painel administrativo mudam de nome a cada versão: não são rota nova.
    const admin = (ok || denied || line.blocked) && !isStaticAsset(segments) && isAdminPath(segments);
    const maybeId = ok && line.method === 'GET' && segments.some(maybeIdSegment) && !isStaticAsset(segments);
    if (!denied && !(ok && script) && !maybeId && !admin) return;
    const masked = input.masked();
    if (masked === null) return;
    const host = line.domainName === null ? null : detach(line.domainName);
    if (admin) this.countAdmin(slot, host, masked, input, offset, ok, denied, script);
    const withId = maybeId && hasIdMarker(masked);
    if (!denied && !(ok && script) && !withId) return;
    const route = this.routeOf(slot, `m:${masked}`, {
      host,
      label: masked,
      sensitive: false,
      declaredId: null,
      multiplier: 1,
    });
    if (route === null) return;
    noteHost(route, host);
    this.count(slot, route, input, offset, ok, denied, withId);
  }

  release(slot: Slot): void {
    const data = slot.api;
    if (data === null) return;
    this.hashCells -= data.cells;
    slot.api = null;
    this.slots.delete(slot);
  }

  private dataOf(slot: Slot): ApiSlot {
    if (slot.api === null) {
      slot.api = new ApiSlot();
      this.slots.add(slot);
    }
    return slot.api;
  }

  private routeOf(
    slot: Slot,
    key: string,
    meta: Pick<ApiRoute, 'host' | 'label' | 'sensitive' | 'declaredId' | 'multiplier'>,
  ): ApiRoute | null {
    const data = this.dataOf(slot);
    const known = data.routes.get(key);
    if (known !== undefined) return known;
    if (!meta.sensitive && data.routes.size >= this.limits.maxApiRoutes) {
      data.truncated = true;
      this.shedRoutes(data);
      if (data.routes.size >= this.limits.maxApiRoutes) return null;
    }
    const route: ApiRoute = {
      key: detach(key),
      host: meta.host,
      mixedHosts: false,
      label: detach(meta.label),
      sensitive: meta.sensitive,
      declaredId: meta.declaredId,
      multiplier: meta.multiplier,
      requests: 0,
      blocked: 0,
      ok: 0,
      writesOk: 0,
      denied: 0,
      families: new Map(),
      countries: new Map(),
      ids: null,
      idRequests: 0,
      idMeasured: 0,
      idsCapped: false,
      clients: null,
      top: new Map(),
      first: SLOT_MS,
      last: 0,
      samples: [],
      uaSample: null,
    };
    data.routes.set(route.key, route);
    return route;
  }

  /** No teto de rotas do slot, sai a metade das mascaradas com menos movimento: quem inventa caminhos não tira a de verdade. */
  private shedRoutes(data: ApiSlot): void {
    const masked = [...data.routes.values()].filter((route) => !route.sensitive);
    masked.sort(
      (a, b) =>
        a.ok + a.denied + (a.ids?.size ?? 0) - (b.ok + b.denied + (b.ids?.size ?? 0)) ||
        (a.key < b.key ? -1 : 1),
    );
    for (const route of masked.slice(0, Math.ceil(masked.length / 2))) {
      data.routes.delete(route.key);
      this.free(data, route.ids);
      this.free(data, route.clients);
    }
  }

  private free(data: ApiSlot, set: IntSet | null): void {
    if (set === null) return;
    data.cells -= set.cells;
    this.hashCells -= set.cells;
  }

  /**
   * Acrescenta ao conjunto, dentro do orçamento de posições; sem lugar, o slot vira piso. O conjunto grande (mais de 64
   * valores) só cresce até três quartos do orçamento: o resto fica para os pequenos. `measured` diz se o valor foi contado
   * de verdade (entrou agora, ou já estava, com o conjunto ainda aberto).
   */
  private addTo(
    data: ApiSlot,
    set: IntSet | null,
    cap: number,
    value: number,
  ): { set: IntSet | null; measured: boolean } {
    let target = set;
    if (target === null) {
      if (this.hashCells + FIRST_SET_CELLS > this.limits.maxApiHashCells) {
        squeeze(data);
        return { set: null, measured: false };
      }
      target = new IntSet(cap);
      data.cells += target.cells;
      this.hashCells += target.cells;
    }
    const before = target.cells;
    // O próximo valor novo dobra a tabela: só se couber.
    if (target.size * 2 >= before) {
      const limit = before * 2 > SMALL_SET_CELLS ? this.sharedCells : this.limits.maxApiHashCells;
      if (this.hashCells + before > limit) {
        squeeze(data);
        return { set: target, measured: false };
      }
    }
    const wasFull = target.full;
    target.add(value);
    data.cells += target.cells - before;
    this.hashCells += target.cells - before;
    if (target.full) data.truncated = true;
    return { set: target, measured: !wasFull && !target.full };
  }

  private count(
    slot: Slot,
    route: ApiRoute,
    input: ObservedLine,
    offset: number,
    ok: boolean,
    denied: boolean,
    withId = false,
  ): void {
    const data = this.dataOf(slot);
    const { line, ref, family } = input;
    route.requests += 1;
    if (line.blocked) route.blocked += 1;
    if (offset < route.first) route.first = offset;
    if (offset > route.last) route.last = offset;
    if (denied) route.denied += 1;
    const write = isWrite(line.method);
    if (ok) {
      route.ok += 1;
      if (write) route.writesOk += 1;
      if (route.sensitive || SCRIPT_FAMILIES.has(family)) bump(route.families, family, write);
      if (route.sensitive && ref.cls === 'direct' && ref.country > 0) {
        if (route.countries.has(ref.country) || route.countries.size < MAX_COUNTRIES) {
          bump(route.countries, ref.country, write);
        } else data.truncated = true;
      }
      if (route.uaSample === null && AUTOMATION_FAMILIES.has(family) && !line.ambiguous) {
        route.uaSample = sampleUserAgent(line.userAgent);
      }
    }
    if (withId && input.segments !== null) {
      route.idRequests += 1;
      // Com o conjunto cheio, nada mais é medido: o hash (a parte cara) nem é feito.
      if (route.ids?.full === true) route.idsCapped = true;
      else {
        const added = this.addTo(data, route.ids, MAX_IDS_PER_ROUTE, this.hash.of(input.segments.join('/')));
        route.ids = added.set;
        if (added.measured) route.idMeasured += 1;
        else route.idsCapped = true;
      }
    }
    route.clients = this.addTo(data, route.clients, MAX_CLIENTS_PER_ROUTE, this.tagOf(ref)).set;
    countTop(route.top, ref, ok);
    // As amostras: as respostas 2xx primeiro (o que a rota entregou), depois o resto.
    if (route.samples.length < MAX_SAMPLES && (ok || route.samples.length < 2)) {
      const path = input.masked();
      if (path !== null) route.samples.push(sampleOf(slot, offset, input, path));
    }
  }

  private countAdmin(
    slot: Slot,
    host: string | null,
    masked: string,
    input: ObservedLine,
    offset: number,
    ok: boolean,
    denied: boolean,
    script: boolean,
  ): void {
    const data = this.dataOf(slot);
    let bucket = data.admin;
    if (bucket === null) {
      bucket = {
        host,
        mixedHosts: false,
        paths: new Map(),
        requests: 0,
        blocked: 0,
        clients: null,
        top: new Map(),
        first: SLOT_MS,
        last: 0,
        families: new Map(),
      };
      data.admin = bucket;
    }
    noteHost(bucket, host);
    bucket.requests += 1;
    if (offset < bucket.first) bucket.first = offset;
    if (offset > bucket.last) bucket.last = offset;
    bucket.clients = this.addTo(data, bucket.clients, MAX_CLIENTS_PER_ROUTE, this.tagOf(input.ref)).set;
    countTop(bucket.top, input.ref, ok);
    // A sonda barrada pelo WAF entra na evidência, e nunca como rota que existe.
    if (input.line.blocked) {
      bucket.blocked += 1;
      return;
    }
    let path = bucket.paths.get(masked);
    if (path === undefined) {
      if (bucket.paths.size >= MAX_ADMIN_PATHS) {
        data.truncated = true;
        return;
      }
      path = {
        ok: 0,
        denied: 0,
        scriptOk: 0,
        scriptWrites: 0,
        okBytes: -1,
        first: sampleOf(slot, offset, input, masked),
      };
      bucket.paths.set(detach(masked), path);
    }
    if (ok) {
      const write = isWrite(input.line.method);
      path.ok += 1;
      if (path.okBytes < 0) path.okBytes = input.line.sentBytes;
      if (script) {
        path.scriptOk += 1;
        if (write) path.scriptWrites += 1;
      }
      bump(bucket.families, input.family, write);
    }
    if (denied) path.denied += 1;
  }
}

function squeeze(data: ApiSlot): void {
  data.truncated = true;
  data.squeezed = true;
}

/** O SNI de mais uma linha: diferente do primeiro, o host deixa de ser mostrado. */
function noteHost(item: HostSeen, host: string | null): void {
  if (!item.mixedHosts && item.host !== host) item.mixedHosts = true;
}

function bump<K>(counts: Map<K, OkCount>, key: K, write: boolean): void {
  const held = counts.get(key);
  if (held === undefined) counts.set(key, { ok: 1, writes: write ? 1 : 0 });
  else {
    held.ok += 1;
    if (write) held.writes += 1;
  }
}

function countTop(top: Map<string, ApiClientCount>, ref: ClientRef, ok: boolean): void {
  const held = top.get(ref.key);
  if (held !== undefined) {
    held.requests += 1;
    if (ok) held.ok += 1;
  } else if (top.size < MAX_TOP) top.set(ref.key, { ref, requests: 1, ok: ok ? 1 : 0 });
}

function sampleOf(slot: Slot, offset: number, input: ObservedLine, path: string): RawSample {
  return {
    atMs: slot.startMs + offset,
    method: methodOf(input.line.method),
    path,
    status: input.line.elbStatus,
    bytes: input.line.sentBytes,
    objectKey: input.objectKey,
  };
}
