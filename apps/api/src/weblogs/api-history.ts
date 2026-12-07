import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { ApiRoute } from './api-watch.js';
import { every, isDigit, isLower } from './ascii.js';
import { isMaskedPath } from './path.js';
import { WEB_ROUTE_KINDS, type WebRouteKind } from './routes.js';
import { type LoginCell, type LoginRoute, OVERFLOW_HOST, type Slot } from './tally.js';
import type { CountryLookup } from './traffic.js';
import { UA_FAMILIES, type UaFamily } from './user-agent.js';

/**
 * A linha de base das regras de abuso de API (990408 a 990412): o normal de cada rota, guardado entre reinícios no estado
 * do motor (`WebEngineState`, ao lado do resumo do dia). O motor só tem 70 minutos na memória; o que é mais lento que isso
 * (horas, a mesma hora dos 7 dias anteriores) vem daqui.
 *
 * **O que é guardado** (nunca a linha, nunca um endereço):
 *
 * | Parte        | Chave                                   | Valores                                                         |
 * | ------------ | --------------------------------------- | --------------------------------------------------------------- |
 * | `login`      | host + rota de login (a do motor)       | falhas e tentativas espalhadas por hora, 8 dias                 |
 * | `sensitive`  | rota declarada como sensível            | 2xx por hora (8 dias); famílias de User-Agent e países com 2xx  |
 * | `templates`  | caminho mascarado (todos os hosts)      | o último dia com 401/403; famílias de script com 2xx; o pico de |
 * |              |                                         | identificadores distintos por hora de cada dia (8 dias)         |
 * | `admin`      | o balanceador                           | resumos (SHA-256 cortado) das rotas administrativas respondidas |
 *
 * As famílias, os países e as rotas administrativas valem por 30 dias depois da última vez vistos. País é o código ISO (o
 * índice da tabela muda com a versão dela). O SNI não é chave de nada aqui: quem pede o escolhe (`api-watch.ts`).
 *
 * **Aprendizado.** Uma rota só é comparada com o próprio normal depois de 7 dias de história (`LEARN_DAYS`); o balanceador,
 * depois de 7 dias desde que a linha de base começou (`since`). Antes disso, o que passaria dos limites vai para a
 * observação (conta, não alerta). O que estava lá durante o aprendizado vira o normal, inclusive um atacante que já
 * estivesse agindo: é o limite de toda linha de base, e o texto da regra diz isso.
 *
 * **Tetos.** Chave nova não tira chave com história. No teto, só sai a que ainda aprende (menos de 7 dias) e não é declarada,
 * a de menos movimento; sem nenhuma assim, a chave nova fica de fora. Quem inventa caminhos que respondem 401, rotas de
 * login ou SNIs não apaga o normal da rota de verdade. Cada descarte fica à vista na nota do motor `api_baseline_full`.
 *
 * **Contas idempotentes.** Como no resumo do dia (`digest.ts`): o slot entra uma vez, quando sai da memória (`settle`), e o
 * `settledThrough` diz até onde. Num reinício, a tarefa relê os 70 minutos depois dele, e o que já foi assentado não soma de
 * novo. O que o motor de atraso lê não entra na linha de base (o estado dele é descartado). O objeto atrasado que o motor
 * acha na varredura de hora em hora não passa pelas regras de abuso de API: dele só entram as contas de login, e nenhuma
 * família, rota administrativa ou rota que recusa vira conhecida sem ter sido avaliada.
 */

export const HOUR_MS = 60 * 60_000;
export const DAY_MS = 24 * HOUR_MS;
/** Dias de história para a rota ser comparada com o próprio normal. */
export const LEARN_DAYS = 7;
/** Horas guardadas por rota: os 7 dias anteriores e o de hoje. */
export const KEEP_HOURS = (LEARN_DAYS + 1) * 24;
/** Família, país e rota administrativa vistos há mais tempo que isto deixam de ser "conhecidos". */
export const KNOWN_DAYS = 30;

const MAX_LOGIN = 64;
const MAX_SENSITIVE = 64;
const MAX_TEMPLATES = 300;
const MAX_ADMIN_PATHS = 200;
const MAX_COUNTRIES = 300;
const MAX_SLOTS = 1_000_000;

// ---------------------------------------------------------------------------------------------------------------------
// As falhas espalhadas (990408)
// ---------------------------------------------------------------------------------------------------------------------

/** As falhas e as tentativas de uma rota de login num slot, sem as dos clientes que a 990405 apontou. */
export interface Spread {
  failures: number;
  attempts: number;
}

/** Muda a cada célula apontada: a conta guardada de cada rota deixa de valer. */
let pointedVersion = 0;
const spreadMemo = new WeakMap<
  LoginRoute,
  { attempts: number; cells: number; version: number; value: Spread }
>();

/**
 * A 990405 apontou o cliente (o par de cliente e rota, em cada slot da janela dela): as falhas dele já são de um achado, e
 * ficam fora da soma da 990408. Só o que ela apontou: o cliente que não é direto, o que está atrás de NAT abaixo do limite
 * dela e o que acerta demais para ela continuam na soma, e é justamente ali que a 990408 é a única que vê.
 */
export function markPointed(cells: readonly { cell: LoginCell }[]): void {
  for (const { cell } of cells) {
    if (cell.pointed) continue;
    cell.pointed = true;
    pointedVersion += 1;
  }
}

/** As falhas e as tentativas da rota no slot, fora as dos clientes apontados pela 990405. */
export function spreadOf(route: LoginRoute): Spread {
  const held = spreadMemo.get(route);
  if (
    held !== undefined &&
    held.attempts === route.attempts &&
    held.cells === route.cells.size &&
    held.version === pointedVersion
  ) {
    return held.value;
  }
  let failures = route.failures - route.pointedFailures;
  let attempts = route.attempts - route.pointedAttempts;
  for (const { cell } of route.cells.values()) {
    if (!cell.pointed) continue;
    failures -= cell.failures;
    attempts -= cell.attempts;
  }
  const value = { failures: Math.max(0, failures), attempts: Math.max(0, attempts) };
  spreadMemo.set(route, {
    attempts: route.attempts,
    cells: route.cells.size,
    version: pointedVersion,
    value,
  });
  return value;
}

export const hourOf = (ms: number): number => Math.floor(ms / HOUR_MS);
export const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);

/** Resumo estável de uma rota administrativa (o mascarado), para lembrar dela sem guardar o caminho. */
export const adminDigest = (masked: string): string =>
  createHash('sha256').update(masked, 'utf8').digest('hex').slice(0, 16);

// ---------------------------------------------------------------------------------------------------------------------
// O formato guardado
// ---------------------------------------------------------------------------------------------------------------------

const count = z.int().min(0).max(Number.MAX_SAFE_INTEGER);
const isHostChar = (code: number): boolean =>
  isLower(code) || isDigit(code) || code === 45 || code === 46 || code === 95;
const host = z
  .string()
  .min(1)
  .max(253)
  .refine((value) => every(value, isHostChar))
  .nullable();
/** O caminho mascarado ou o declarado (com `*`). */
const label = z
  .string()
  .max(256)
  .refine((value) => isMaskedPath(value.split('*').join('x')));
const family = z.enum(UA_FAMILIES);
const known = <T extends z.ZodType>(key: T, max: number) => z.array(z.tuple([key, count])).max(max);

const loginSchema = z.strictObject({
  host,
  /** `d:<id>` ou `h:<caminho mascarado>` (`tally.ts`). */
  routeId: z.string().min(3).max(300),
  label,
  kind: z.enum(WEB_ROUTE_KINDS),
  firstHour: count,
  /** Hora, falhas espalhadas, tentativas espalhadas (`spreadOf`). */
  hours: z.array(z.tuple([count, count, count])).max(KEEP_HOURS),
});
const sensitiveSchema = z.strictObject({
  id: z.string().min(1).max(64),
  label,
  firstHour: count,
  /** Hora, respostas 2xx. */
  hours: z.array(z.tuple([count, count])).max(KEEP_HOURS),
  families: known(family, UA_FAMILIES.length),
  countries: known(z.string().regex(/^[A-Z]{2}$/), MAX_COUNTRIES),
});
const templateSchema = z.strictObject({
  label,
  firstDay: count,
  lastDay: count,
  /** Os slots em que a rota apareceu: o movimento, para o teto. */
  slots: count.max(MAX_SLOTS),
  protectedDay: count.nullable(),
  families: known(family, UA_FAMILIES.length),
  /** Dia, o maior número de identificadores distintos numa hora dele (somados os slots). */
  peaks: z.array(z.tuple([count, count])).max(LEARN_DAYS + 2),
  /** A hora corrente e a soma dela até aqui. */
  hour: z.tuple([count, count]).nullable(),
});
const adminSchema = z.strictObject({
  firstDay: count,
  /** Resumo, o último dia em que foi respondida, a primeira hora em que foi vista. */
  paths: z.array(z.tuple([z.string().regex(/^[0-9a-f]{16}$/), count, count])).max(MAX_ADMIN_PATHS),
});

export const apiHistoryStateSchema = z.strictObject({
  version: z.literal(1),
  /** Quando a linha de base deste balanceador começou (ms). */
  since: count,
  settledThrough: count.nullable(),
  login: z.array(loginSchema).max(MAX_LOGIN),
  sensitive: z.array(sensitiveSchema).max(MAX_SENSITIVE),
  templates: z.array(templateSchema).max(MAX_TEMPLATES),
  admin: adminSchema.nullable(),
});
export type ApiHistoryState = z.infer<typeof apiHistoryStateSchema>;

// ---------------------------------------------------------------------------------------------------------------------
// Na memória
// ---------------------------------------------------------------------------------------------------------------------

export interface LoginRecord {
  host: string | null;
  routeId: string;
  label: string;
  kind: WebRouteKind;
  firstHour: number;
  /** Hora → [falhas, tentativas]. */
  hours: Map<number, [number, number]>;
}

export interface SensitiveRecord {
  id: string;
  label: string;
  firstHour: number;
  hours: Map<number, number>;
  families: Map<UaFamily, number>;
  countries: Map<string, number>;
}

export interface TemplateRecord {
  label: string;
  firstDay: number;
  lastDay: number;
  slots: number;
  protectedDay: number | null;
  families: Map<UaFamily, number>;
  peaks: Map<number, number>;
  hour: [number, number] | null;
}

export interface AdminSeen {
  lastDay: number;
  firstHour: number;
}

export interface AdminRecord {
  firstDay: number;
  paths: Map<string, AdminSeen>;
}

export const loginKey = (host: string | null, routeId: string): string => `${host ?? ''}|${routeId}`;
/** A chave da rota mascarada: o caminho, em qualquer host (a mesma de `ApiRoute.key`). */
export const templateKey = (masked: string): string => `m:${masked}`;

/** A mediana; 0 sem valores. */
export function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1
    ? (sorted[middle] ?? 0)
    : ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
}

/** O normal de uma janela de horas: a soma, hora a hora, da mediana da mesma hora nos dias anteriores que existem. */
export interface Expected {
  /** A soma das medianas. */
  value: number;
  /** Os dias anteriores com história em todas as horas da janela (0 a 7). */
  days: number;
}

/**
 * A janela `hours` (as horas que terminam em `lastHour`) contra a mesma hora dos dias anteriores, de 1 a 7: só os dias em
 * que a rota já existia (`firstHour`) entram na mediana. A hora sem valor guardado é zero.
 */
export function expectedOf(
  valueAt: (hour: number) => number,
  firstHour: number,
  lastHour: number,
  hours: number,
): Expected {
  let value = 0;
  let days = LEARN_DAYS;
  for (let hour = lastHour - hours + 1; hour <= lastHour; hour += 1) {
    const prior: number[] = [];
    for (let day = 1; day <= LEARN_DAYS; day += 1) {
      const at = hour - 24 * day;
      if (at >= firstHour) prior.push(valueAt(at));
    }
    days = Math.min(days, prior.length);
    value += median(prior);
  }
  return { value, days };
}

const sumOf = (values: Iterable<number>): number => {
  let total = 0;
  for (const value of values) total += value;
  return total;
};

export class ApiHistory {
  since: number;
  private settledThrough: number | null = null;
  readonly login = new Map<string, LoginRecord>();
  readonly sensitive = new Map<string, SensitiveRecord>();
  readonly templates = new Map<string, TemplateRecord>();
  admin: AdminRecord | null = null;
  /** A última vez que uma chave saiu ou ficou de fora por causa do teto (a nota `api_baseline_full`); null se nunca. */
  shedAt: number | null = null;
  private readonly countries: CountryLookup | null;

  constructor(now: number, countries: CountryLookup | null) {
    this.since = now;
    this.countries = countries;
  }

  /** O balanceador já tem 7 dias de linha de base. */
  learned(nowMs: number): boolean {
    return nowMs - this.since >= LEARN_DAYS * DAY_MS;
  }

  /** Alguma chave saiu ou ficou de fora no teto, nas últimas 24 horas. */
  fullSince(nowMs: number): boolean {
    return this.shedAt !== null && nowMs - this.shedAt < DAY_MS;
  }

  /** O slot já está na linha de base. O objeto atrasado é outro: chega uma vez só e entra sozinho. */
  isSettled(slot: Slot): boolean {
    return !slot.late && this.settledThrough !== null && slot.index <= this.settledThrough;
  }

  /** O slot vai sair da memória: a parte dele entra na linha de base. */
  settle(slot: Slot, now: number): void {
    if (this.isSettled(slot)) return;
    if (!slot.late) this.settledThrough = Math.max(this.settledThrough ?? 0, slot.index);
    const hour = hourOf(slot.startMs);
    const day = dayOf(slot.startMs);
    if (hour < hourOf(now) - KEEP_HOURS) return;
    for (const route of slot.login.values()) {
      if (route.host === OVERFLOW_HOST || route.routeId === 'h:*' || route.attempts === 0) continue;
      const record = this.loginRecord(route, hour, now);
      if (record === null) continue;
      const spread = spreadOf(route);
      const held = record.hours.get(hour) ?? [0, 0];
      record.hours.set(hour, [held[0] + spread.failures, held[1] + spread.attempts]);
    }
    // O objeto atrasado não passou pelas regras de abuso de API: nada dele vira conhecido.
    const data = slot.late ? null : slot.api;
    if (data !== null) {
      for (const route of data.routes.values()) {
        if (route.sensitive) this.settleSensitive(route, hour, day, now);
        else this.settleTemplate(route, hour, day, now);
      }
      if (data.admin !== null) this.settleAdmin(data.admin.paths, hour, day, now);
    }
    this.prune(now);
  }

  private settleSensitive(route: ApiRoute, hour: number, day: number, now: number): void {
    const id = route.declaredId ?? route.key;
    let record = this.sensitive.get(id);
    if (record === undefined) {
      const room = this.makeRoom(
        this.sensitive,
        MAX_SENSITIVE,
        (item) => item.firstHour > hourOf(now) - LEARN_DAYS * 24,
        (item) => sumOf(item.hours.values()),
        now,
      );
      if (!room) return;
      record = {
        id,
        label: route.label,
        firstHour: hour,
        hours: new Map(),
        families: new Map(),
        countries: new Map(),
      };
      this.sensitive.set(id, record);
    }
    record.label = route.label;
    record.hours.set(hour, (record.hours.get(hour) ?? 0) + route.ok);
    for (const [name, counts] of route.families) if (counts.ok > 0) record.families.set(name, day);
    for (const [index, counts] of route.countries) {
      const code = this.countries?.code(index) ?? null;
      if (counts.ok > 0 && code !== null && /^[A-Z]{2}$/.test(code) && code !== 'ZZ')
        record.countries.set(code, day);
    }
    capKnown(record.countries, MAX_COUNTRIES);
  }

  private settleTemplate(route: ApiRoute, hour: number, day: number, now: number): void {
    const key = templateKey(route.label);
    let record = this.templates.get(key);
    if (record === undefined) {
      const room = this.makeRoom(
        this.templates,
        MAX_TEMPLATES,
        (item) => item.firstDay > dayOf(now) - LEARN_DAYS,
        (item) => item.slots,
        now,
      );
      if (!room) return;
      record = {
        label: route.label,
        firstDay: day,
        lastDay: day,
        slots: 0,
        protectedDay: null,
        families: new Map(),
        peaks: new Map(),
        hour: null,
      };
      this.templates.set(key, record);
    }
    record.lastDay = Math.max(record.lastDay, day);
    record.slots = Math.min(MAX_SLOTS, record.slots + 1);
    if (route.denied > 0) record.protectedDay = Math.max(record.protectedDay ?? 0, day);
    for (const [name, counts] of route.families) if (counts.ok > 0) record.families.set(name, day);
    // Com o conjunto cortado, os distintos são piso: o normal guarda as leituras (o teto), e a regra fica mais difícil, nunca
    // mais fácil, de disparar.
    const ids = route.idsCapped ? Math.max(route.ids?.size ?? 0, route.idRequests) : (route.ids?.size ?? 0);
    if (ids > 0) {
      const sum = (record.hour !== null && record.hour[0] === hour ? record.hour[1] : 0) + ids;
      record.hour = [hour, sum];
      record.peaks.set(day, Math.max(record.peaks.get(day) ?? 0, sum));
    }
  }

  private settleAdmin(
    paths: ReadonlyMap<string, { ok: number; denied: number }>,
    hour: number,
    day: number,
    now: number,
  ): void {
    this.admin ??= { firstDay: day, paths: new Map() };
    const record = this.admin;
    const youngFrom = hourOf(now) - LEARN_DAYS * 24;
    for (const [path, counts] of paths) {
      if (counts.ok + counts.denied === 0) continue;
      const digest = adminDigest(path);
      const held = record.paths.get(digest);
      if (held !== undefined) {
        held.lastDay = Math.max(held.lastDay, day);
        continue;
      }
      // No teto, sai a rota vista há menos de 7 dias e há mais tempo respondida; as de sempre ficam.
      if (record.paths.size >= MAX_ADMIN_PATHS) {
        this.shedAt = now;
        let victim: string | null = null;
        let at: AdminSeen | null = null;
        for (const [key, seen] of record.paths) {
          if (seen.firstHour <= youngFrom) continue;
          if (
            at === null ||
            seen.lastDay < at.lastDay ||
            (seen.lastDay === at.lastDay && seen.firstHour > at.firstHour)
          ) {
            victim = key;
            at = seen;
          }
        }
        if (victim === null) continue;
        record.paths.delete(victim);
      }
      record.paths.set(digest, { lastDay: day, firstHour: hour });
    }
  }

  private loginRecord(route: LoginRoute, hour: number, now: number): LoginRecord | null {
    const key = loginKey(route.host, route.routeId);
    let record = this.login.get(key);
    if (record === undefined) {
      // A rota declarada nunca sai para uma observada; nenhuma com história sai para uma nova.
      const room = this.makeRoom(
        this.login,
        MAX_LOGIN,
        (item) => !item.routeId.startsWith('d:') && item.firstHour > hourOf(now) - LEARN_DAYS * 24,
        (item) => sumOf([...item.hours.values()].map(([, attempts]) => attempts)),
        now,
      );
      if (!room) return null;
      record = {
        host: route.host,
        routeId: route.routeId,
        label: route.label,
        kind: route.kind,
        firstHour: hour,
        hours: new Map(),
      };
      this.login.set(key, record);
    }
    return record;
  }

  /**
   * Lugar para uma chave nova no teto: sai, entre as que ainda aprendem (`young`), a de menos movimento; sem nenhuma, a nova
   * fica de fora. Os dois casos ficam à vista (`shedAt`).
   */
  private makeRoom<T>(
    records: Map<string, T>,
    max: number,
    young: (record: T) => boolean,
    movement: (record: T) => number,
    now: number,
  ): boolean {
    if (records.size < max) return true;
    this.shedAt = now;
    let victim: string | null = null;
    let least = Infinity;
    for (const [key, record] of records) {
      if (!young(record)) continue;
      const value = movement(record);
      if (value < least) {
        least = value;
        victim = key;
      }
    }
    if (victim === null) return false;
    records.delete(victim);
    return true;
  }

  /** Esquece as horas, os dias e os valores conhecidos que não valem mais, e as chaves que ficaram vazias. */
  prune(now: number): void {
    const oldestHour = hourOf(now) - KEEP_HOURS;
    const oldestDay = dayOf(now) - KNOWN_DAYS;
    const oldestPeak = dayOf(now) - LEARN_DAYS - 1;
    for (const [key, record] of this.login) {
      dropBefore(record.hours, oldestHour);
      if (record.hours.size === 0 && record.firstHour < oldestHour) this.login.delete(key);
    }
    for (const [key, record] of this.sensitive) {
      dropBefore(record.hours, oldestHour);
      dropBefore(record.families, oldestDay, true);
      dropBefore(record.countries, oldestDay, true);
      const empty = record.hours.size === 0 && record.families.size === 0 && record.countries.size === 0;
      if (empty && record.firstHour < oldestHour) this.sensitive.delete(key);
    }
    for (const [key, record] of this.templates) {
      if (record.lastDay < oldestDay) {
        this.templates.delete(key);
        continue;
      }
      dropBefore(record.families, oldestDay, true);
      dropBefore(record.peaks, oldestPeak);
      if (record.protectedDay !== null && record.protectedDay < oldestDay) record.protectedDay = null;
    }
    if (this.admin !== null) {
      for (const [key, seen] of this.admin.paths) if (seen.lastDay < oldestDay) this.admin.paths.delete(key);
    }
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Reinício
  // -------------------------------------------------------------------------------------------------------------------

  snapshot(): ApiHistoryState {
    return {
      version: 1,
      since: this.since,
      settledThrough: this.settledThrough,
      login: [...this.login.values()].map((record) => ({
        host: record.host,
        routeId: record.routeId,
        label: record.label,
        kind: record.kind,
        firstHour: record.firstHour,
        hours: [...record.hours].map(([hour, [failures, attempts]]) => [hour, failures, attempts]),
      })),
      sensitive: [...this.sensitive.values()].map((record) => ({
        id: record.id,
        label: record.label,
        firstHour: record.firstHour,
        hours: [...record.hours],
        families: [...record.families],
        countries: [...record.countries],
      })),
      templates: [...this.templates.values()].map((record) => ({
        label: record.label,
        firstDay: record.firstDay,
        lastDay: record.lastDay,
        slots: record.slots,
        protectedDay: record.protectedDay,
        families: [...record.families],
        peaks: [...record.peaks],
        hour: record.hour,
      })),
      admin:
        this.admin === null
          ? null
          : {
              firstDay: this.admin.firstDay,
              paths: [...this.admin.paths].map(([digest, seen]) => [digest, seen.lastDay, seen.firstHour]),
            },
    };
  }

  /** Vem do banco: validado como qualquer entrada. O que não serve é recusado (lança), e a linha de base recomeça. */
  restore(state: unknown, now: number): void {
    const parsed = apiHistoryStateSchema.parse(state);
    this.login.clear();
    this.sensitive.clear();
    this.templates.clear();
    this.admin = null;
    // Uma data no futuro (relógio trocado) não adia o aprendizado para sempre.
    this.since = Math.min(parsed.since, now);
    this.settledThrough = parsed.settledThrough;
    for (const record of parsed.login) {
      this.login.set(loginKey(record.host, record.routeId), {
        ...record,
        hours: new Map(record.hours.map(([hour, failures, attempts]) => [hour, [failures, attempts]])),
      });
    }
    for (const record of parsed.sensitive) {
      this.sensitive.set(record.id, {
        ...record,
        hours: new Map(record.hours),
        families: new Map(record.families),
        countries: new Map(record.countries),
      });
    }
    for (const record of parsed.templates) {
      this.templates.set(templateKey(record.label), {
        ...record,
        families: new Map(record.families),
        peaks: new Map(record.peaks),
      });
    }
    if (parsed.admin !== null) {
      this.admin = {
        firstDay: parsed.admin.firstDay,
        paths: new Map(
          parsed.admin.paths.map(([digest, lastDay, firstHour]) => [digest, { lastDay, firstHour }]),
        ),
      };
    }
    this.prune(now);
  }
}

/** Os conhecidos acima do teto: saem os vistos há mais tempo. */
function capKnown<K>(values: Map<K, number>, max: number): void {
  if (values.size <= max) return;
  const sorted = [...values].sort((a, b) => a[1] - b[1]);
  for (const [key] of sorted.slice(0, values.size - max)) values.delete(key);
}

/** Tira as chaves (horas, dias) antes do limite; com `byValue`, os valores (o último dia visto). */
function dropBefore<K>(
  values: Map<K, number> | Map<K, [number, number]>,
  limit: number,
  byValue = false,
): void {
  for (const [key, value] of values as Map<K, unknown>) {
    const at = byValue ? (value as number) : (key as unknown as number);
    if (at < limit) values.delete(key);
  }
}
