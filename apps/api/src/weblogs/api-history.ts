import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { ApiRoute } from './api-watch.js';
import { every, isDigit, isLower } from './ascii.js';
import { isMaskedPath } from './path.js';
import { WEB_ROUTE_KINDS, type WebRouteKind } from './routes.js';
import { type LoginRoute, OVERFLOW_HOST, type Slot } from './tally.js';
import type { CountryLookup } from './traffic.js';
import { UA_FAMILIES, type UaFamily } from './user-agent.js';

/**
 * A linha de base das regras de abuso de API (990408 a 990412): o normal de cada rota, guardado entre reinícios no estado
 * do motor (`WebEngineState`, ao lado do resumo do dia). O motor só tem 70 minutos na memória; o que é mais lento que isso
 * (horas, a mesma hora dos 7 dias anteriores) vem daqui.
 *
 * **O que é guardado** (nunca a linha, nunca um endereço):
 *
 * | Parte        | Chave                                   | Valores                                                       |
 * | ------------ | --------------------------------------- | ------------------------------------------------------------- |
 * | `login`      | host + rota de login (a do motor)       | falhas espalhadas e tentativas por hora, 8 dias               |
 * | `sensitive`  | rota declarada como sensível            | 2xx por hora (8 dias); famílias de User-Agent e países com 2xx |
 * | `templates`  | host + caminho mascarado                | o último dia com 401/403; famílias de script com 2xx; o pico   |
 * |              |                                         | de identificadores distintos por hora de cada dia (8 dias)     |
 * | `admin`      | host                                    | resumos (SHA-256 cortado) das rotas administrativas respondidas |
 *
 * As famílias, os países e as rotas administrativas valem por 30 dias depois da última vez vistos. País é o código ISO (o
 * índice da tabela muda com a versão dela).
 *
 * **Aprendizado.** Uma rota só é comparada com o próprio normal depois de 7 dias de história (`LEARN_DAYS`); o balanceador,
 * depois de 7 dias desde que a linha de base começou (`since`). Antes disso, o que passaria dos limites vai para a
 * observação (conta, não alerta). O que estava lá durante o aprendizado vira o normal, inclusive um atacante que já
 * estivesse agindo: é o limite de toda linha de base, e o texto da regra diz isso.
 *
 * **Contas idempotentes.** Como no resumo do dia (`digest.ts`): o slot entra uma vez, quando sai da memória (`settle`), e o
 * `settledThrough` diz até onde. Num reinício, a tarefa relê os 70 minutos depois dele, e o que já foi assentado não soma de
 * novo. O que o motor de atraso lê não entra na linha de base (o estado dele é descartado).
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
const MAX_ADMIN_HOSTS = 32;
const MAX_ADMIN_PATHS = 200;
const MAX_COUNTRIES = 300;

/**
 * O cliente com mais falhas que isto num slot de 5 minutos numa rota de login já é da força bruta por endereço (990405, que
 * pede 20 em 15 minutos): as falhas dele ficam fora da soma da 990408, que é a do ataque lento ou espalhado. Sem isso, a
 * mesma força bruta de um endereço viraria dois achados.
 */
export const CONCENTRATED_FAILURES = 20;

/** A última conta de cada rota de login, enquanto ela não muda (a avaliação passa pelos mesmos slots várias vezes). */
const spreadMemo = new WeakMap<LoginRoute, { attempts: number; cells: number; value: number }>();

/** As falhas da rota no slot, sem as dos clientes concentrados (os da amostra do registro de expulsos também). */
export function spreadFailures(route: LoginRoute): number {
  const held = spreadMemo.get(route);
  if (held !== undefined && held.attempts === route.attempts && held.cells === route.cells.size)
    return held.value;
  const value = concentratedOut(route);
  spreadMemo.set(route, { attempts: route.attempts, cells: route.cells.size, value });
  return value;
}

function concentratedOut(route: LoginRoute): number {
  let concentrated = 0;
  for (const { cell } of route.cells.values()) {
    if (cell.failures > CONCENTRATED_FAILURES) concentrated += cell.failures;
  }
  for (const [, failures] of route.evicted?.entries() ?? []) {
    if (failures > CONCENTRATED_FAILURES) concentrated += failures;
  }
  return Math.max(0, route.failures - concentrated);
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
  /** Hora, falhas espalhadas (`spreadFailures`), tentativas. */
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
  host,
  label,
  firstDay: count,
  lastDay: count,
  protectedDay: count.nullable(),
  families: known(family, UA_FAMILIES.length),
  /** Dia, o maior número de identificadores distintos numa hora dele (somados os slots). */
  peaks: z.array(z.tuple([count, count])).max(LEARN_DAYS + 2),
  /** A hora corrente e a soma dela até aqui. */
  hour: z.tuple([count, count]).nullable(),
});
const adminSchema = z.strictObject({
  host,
  firstDay: count,
  paths: known(z.string().regex(/^[0-9a-f]{16}$/), MAX_ADMIN_PATHS),
});

export const apiHistoryStateSchema = z.strictObject({
  version: z.literal(1),
  /** Quando a linha de base deste balanceador começou (ms). */
  since: count,
  settledThrough: count.nullable(),
  login: z.array(loginSchema).max(MAX_LOGIN),
  sensitive: z.array(sensitiveSchema).max(MAX_SENSITIVE),
  templates: z.array(templateSchema).max(MAX_TEMPLATES),
  admin: z.array(adminSchema).max(MAX_ADMIN_HOSTS),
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
  host: string | null;
  label: string;
  firstDay: number;
  lastDay: number;
  protectedDay: number | null;
  families: Map<UaFamily, number>;
  peaks: Map<number, number>;
  hour: [number, number] | null;
}

export interface AdminRecord {
  host: string | null;
  firstDay: number;
  paths: Map<string, number>;
}

export const loginKey = (host: string | null, routeId: string): string => `${host ?? ''}|${routeId}`;
export const templateKey = (host: string | null, label: string): string => `${host ?? ''}|m:${label}`;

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

export class ApiHistory {
  since: number;
  private settledThrough: number | null = null;
  readonly login = new Map<string, LoginRecord>();
  readonly sensitive = new Map<string, SensitiveRecord>();
  readonly templates = new Map<string, TemplateRecord>();
  readonly admin = new Map<string, AdminRecord>();
  private readonly countries: CountryLookup | null;

  constructor(now: number, countries: CountryLookup | null) {
    this.since = now;
    this.countries = countries;
  }

  /** O balanceador já tem 7 dias de linha de base. */
  learned(nowMs: number): boolean {
    return nowMs - this.since >= LEARN_DAYS * DAY_MS;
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
      const record = this.loginRecord(route.host, route.routeId, route.label, route.kind, hour);
      const held = record.hours.get(hour) ?? [0, 0];
      record.hours.set(hour, [held[0] + spreadFailures(route), held[1] + route.attempts]);
    }
    const data = slot.api;
    if (data !== null) {
      for (const route of data.routes.values()) {
        if (route.sensitive) this.settleSensitive(route, hour, day);
        else this.settleTemplate(route, hour, day);
      }
      for (const entry of data.admin.values()) {
        const record = this.adminRecord(entry.host, day);
        for (const [path, counts] of entry.paths) {
          if (counts.ok + counts.denied > 0) record.paths.set(adminDigest(path), day);
        }
        capKnown(record.paths, MAX_ADMIN_PATHS);
      }
    }
    this.prune(now);
  }

  private settleSensitive(route: ApiRoute, hour: number, day: number): void {
    const id = route.declaredId ?? route.key;
    let record = this.sensitive.get(id);
    if (record === undefined) {
      if (this.sensitive.size >= MAX_SENSITIVE)
        shedOldest(this.sensitive, (item) => lastHourOf(item.hours, item.firstHour));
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

  private settleTemplate(route: ApiRoute, hour: number, day: number): void {
    const key = templateKey(route.host, route.label);
    let record = this.templates.get(key);
    if (record === undefined) {
      if (this.templates.size >= MAX_TEMPLATES) shedOldest(this.templates, (item) => item.lastDay);
      record = {
        host: route.host,
        label: route.label,
        firstDay: day,
        lastDay: day,
        protectedDay: null,
        families: new Map(),
        peaks: new Map(),
        hour: null,
      };
      this.templates.set(key, record);
    }
    record.lastDay = Math.max(record.lastDay, day);
    if (route.denied > 0) record.protectedDay = Math.max(record.protectedDay ?? 0, day);
    for (const [name, counts] of route.families) if (counts.ok > 0) record.families.set(name, day);
    const ids = route.ids?.size ?? 0;
    if (ids > 0) {
      const sum = (record.hour !== null && record.hour[0] === hour ? record.hour[1] : 0) + ids;
      record.hour = [hour, sum];
      record.peaks.set(day, Math.max(record.peaks.get(day) ?? 0, sum));
    }
  }

  private loginRecord(
    routeHost: string | null,
    routeId: string,
    routeLabel: string,
    kind: WebRouteKind,
    hour: number,
  ): LoginRecord {
    const key = loginKey(routeHost, routeId);
    let record = this.login.get(key);
    if (record === undefined) {
      if (this.login.size >= MAX_LOGIN)
        shedOldest(this.login, (item) => lastHourOf(item.hours, item.firstHour));
      record = { host: routeHost, routeId, label: routeLabel, kind, firstHour: hour, hours: new Map() };
      this.login.set(key, record);
    }
    return record;
  }

  private adminRecord(adminHost: string | null, day: number): AdminRecord {
    const key = adminHost ?? '';
    let record = this.admin.get(key);
    if (record === undefined) {
      if (this.admin.size >= MAX_ADMIN_HOSTS)
        shedOldest(this.admin, (item) => Math.max(item.firstDay, ...item.paths.values()));
      record = { host: adminHost, firstDay: day, paths: new Map() };
      this.admin.set(key, record);
    }
    return record;
  }

  /** Esquece as horas, os dias e os valores conhecidos que não valem mais. */
  prune(now: number): void {
    const oldestHour = hourOf(now) - KEEP_HOURS;
    const oldestDay = dayOf(now) - KNOWN_DAYS;
    const oldestPeak = dayOf(now) - LEARN_DAYS - 1;
    for (const record of this.login.values()) dropBefore(record.hours, oldestHour);
    for (const record of this.sensitive.values()) {
      dropBefore(record.hours, oldestHour);
      dropBefore(record.families, oldestDay, true);
      dropBefore(record.countries, oldestDay, true);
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
    for (const record of this.admin.values()) dropBefore(record.paths, oldestDay, true);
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
        host: record.host,
        label: record.label,
        firstDay: record.firstDay,
        lastDay: record.lastDay,
        protectedDay: record.protectedDay,
        families: [...record.families],
        peaks: [...record.peaks],
        hour: record.hour,
      })),
      admin: [...this.admin.values()].map((record) => ({
        host: record.host,
        firstDay: record.firstDay,
        paths: [...record.paths],
      })),
    };
  }

  /** Vem do banco: validado como qualquer entrada. O que não serve é recusado (lança), e a linha de base recomeça. */
  restore(state: unknown, now: number): void {
    const parsed = apiHistoryStateSchema.parse(state);
    this.login.clear();
    this.sensitive.clear();
    this.templates.clear();
    this.admin.clear();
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
      this.templates.set(templateKey(record.host, record.label), {
        ...record,
        families: new Map(record.families),
        peaks: new Map(record.peaks),
      });
    }
    for (const record of parsed.admin) {
      this.admin.set(record.host ?? '', { ...record, paths: new Map(record.paths) });
    }
    this.prune(now);
  }
}

function lastHourOf(hours: ReadonlyMap<number, unknown>, fallback: number): number {
  let last = fallback;
  for (const hour of hours.keys()) last = Math.max(last, hour);
  return last;
}

/** No teto, sai o que teve atividade há mais tempo. */
function shedOldest<T>(records: Map<string, T>, lastOf: (record: T) => number): void {
  let oldest: string | null = null;
  let at = Infinity;
  for (const [key, record] of records) {
    const last = lastOf(record);
    if (last < at) {
      at = last;
      oldest = key;
    }
  }
  if (oldest !== null) records.delete(oldest);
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
