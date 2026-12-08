import { createHash } from 'node:crypto';
import { mitreTacticsOfTechnique } from '@verax/shared';
import { severityOfLevel } from '../alerts/finding-draft.js';
import type { CompiledIoc, CompiledRouteRate, EngineDetections } from '../detection-rules/compile.js';
import {
  detectionResource,
  IOC_ALB_RULE,
  ROUTE_RATE_RULE,
  SHARED_ALB_RULE,
  TENANT_RULES,
} from '../detection-rules/tenant-rules.js';
import type { WebCorrelation, WebFindingDraft, WebSource } from './draft.js';
import {
  EVIDENCE_VERSION,
  type EvidenceNote,
  MAX_EVIDENCE_CLIENTS,
  MAX_EVIDENCE_POINTERS,
  MAX_EVIDENCE_SAMPLES,
  sealEvidence,
  type WebEvidence,
  webEvidenceSchema,
} from './evidence.js';
import { MINUTE_MS, SHORT_SLOTS, SLOT_MS } from './limits.js';
import { matchesRouteGlob } from './routes.js';
import { emptyCounters } from './rules.js';
import type { ClientRef, ObservedLine, RawSample, Slot } from './tally.js';
import { UA_FAMILIES } from './user-agent.js';

/**
 * As regras de detecção por cliente no motor dos logs do ALB (`DetectionRule`, cadastradas pela equipe da Verax): a
 * contagem por slot, ao lado da do motor (`tally.ts`), e a avaliação junto das janelas dele.
 *
 * - **Limite por rota (990600):** as requisições que casam com a rota, o host, o método, a classe do status e a família do
 *   User-Agent da regra, contadas por minuto, por endereço do cliente (o IPv4 ou o /64, só de cliente direto: o endereço
 *   de uma CDN ou de um proxy nunca é acusado) ou pela família do User-Agent. A janela, de 1 a 60 min, desliza de minuto
 *   em minuto e termina no slot avaliado; o que passa do limite vira achado. A fonte confiável do cliente cala a regra por
 *   endereço (`trusted`), e o endereço de uma lista de isenção da regra nem conta.
 * - **Endereço de IOC (990601):** qualquer requisição de um endereço de uma lista de IOCs da regra (cliente direto) vira
 *   achado. A fonte confiável não cala.
 * - **Indicador da inteligência compartilhada (990603):** o mesmo, com a lista gerenciada pela Verax (indicadores
 *   confirmados num incidente de outro cliente). Aqui a fonte confiável do cliente cala: o pentest ou o monitor que ele
 *   declarou podem ter sido acusados em outro cliente.
 *
 * O achado é um por regra do cliente e por chave (o endereço ou a família), com a versão na hora cheia da última
 * atividade, como os do motor: reavaliar a mesma janela cai na mesma chave. Os acima de 10 por regra numa avaliação viram
 * um resumo (`*`), com os maiores na evidência. O título é o fixo do tipo; o nome da regra vai no evento.
 *
 * **Memória:** as células (regra e chave por slot) têm teto próprio (`maxDetectionCells`). No teto, sai a metade com
 * menos requisições, e o slot fica marcado como piso (`counts_are_floor`): encher a memória com endereços de uma
 * requisição não esconde quem tem centenas.
 */

const SLOT_MINUTES = SLOT_MS / MINUTE_MS;
const CELL_SAMPLES = 3;
/** Os achados de uma regra numa avaliação; os outros, num resumo. */
export const MAX_DETECTION_FINDINGS_PER_RULE = 10;
const MEMO_ENTRIES = 8_192;

/** Uma regra e uma chave num slot. */
export interface DetectionCell {
  client: ClientRef | null;
  /** As requisições de cada minuto do slot. */
  minutes: number[];
  total: number;
  blocked: number;
  /** Deslocamento em milissegundos dentro do slot. */
  first: number;
  last: number;
  host: string | null;
  uaLow: number;
  uaHigh: number;
  /** 2xx, 3xx, 4xx, 5xx e o resto. */
  statuses: number[];
  samples: RawSample[];
}

/** O que as regras por cliente contaram num slot. */
export class DetectionSlot {
  /** Por assinatura da regra de limite (`CompiledRouteRate.signature`), por chave. */
  readonly rates = new Map<string, Map<string, DetectionCell>>();
  /** Por regra de IOC, por cliente. */
  readonly iocs = new Map<string, Map<string, DetectionCell>>();
  cells = 0;
  truncated = false;
}

export interface DetectionView {
  /** O último slot da janela. */
  endIndex: number;
  /** O objeto atrasado, avaliado sozinho: só o slot dele. */
  late: Slot | null;
}

export interface DetectionHit {
  tenantRule: typeof ROUTE_RATE_RULE | typeof IOC_ALB_RULE | typeof SHARED_ALB_RULE;
  rule: CompiledRouteRate | CompiledIoc;
  /** O endereço (IPv4 ou /64), a família do User-Agent ou, no resumo, `*`. */
  key: string;
  client: ClientRef | null;
  /** A maior contagem numa janela (limite) ou as requisições da janela de 15 min (IOC). */
  count: number;
  windowFromMs: number;
  windowToMs: number;
  firstMs: number;
  lastMs: number;
  host: string | null;
  blocked: number;
  statuses: number[];
  uaLow: number;
  uaHigh: number;
  samples: RawSample[];
  /** Só no resumo: os maiores além do teto. */
  participants: { client: string; requests: number; count: number }[];
  truncated: boolean;
  late: boolean;
}

/** O achado de uma regra do cliente, com o que a gravação decide: o id da regra e se ela está alertando. */
export interface DetectionDraft {
  draft: WebFindingDraft;
  /** O id da regra do cliente (`DetectionRule.id`). */
  ruleId: string;
  alerting: boolean;
}

interface IpMatches {
  iocs: CompiledIoc[];
  /** As regras de limite que isentam o endereço. */
  allowed: ReadonlySet<string>;
}

const NONE: EngineDetections = { routeRates: [], iocs: [] };
const statusIndex = (status: number): number =>
  status >= 200 && status <= 599 ? Math.floor(status / 100) - 2 : 4;

const newCell = (client: ClientRef | null): DetectionCell => ({
  client,
  minutes: new Array<number>(SLOT_MINUTES).fill(0),
  total: 0,
  blocked: 0,
  first: SLOT_MS,
  last: 0,
  host: null,
  uaLow: 0,
  uaHigh: 0,
  statuses: [0, 0, 0, 0, 0],
  samples: [],
});

/** A contagem das regras por cliente, ligada ao `WebTally` (que chama `see` a cada linha e `release` ao largar o slot). */
export class DetectionTally {
  private config: EngineDetections = NONE;
  private cells = 0;
  private readonly slots = new Set<Slot>();
  private readonly memo = new Map<string, IpMatches>();

  constructor(private readonly maxCells: number) {}

  /** As regras de agora: valem para as linhas seguintes. O que já foi contado fica, pela assinatura da regra. */
  configure(config: EngineDetections): void {
    this.config = config;
    this.memo.clear();
  }

  get usage(): number {
    return this.cells;
  }

  get active(): boolean {
    return this.config.routeRates.length > 0 || this.config.iocs.length > 0;
  }

  see(slot: Slot, input: ObservedLine): void {
    const { routeRates, iocs } = this.config;
    if (routeRates.length === 0 && iocs.length === 0) return;
    const { line, ref } = input;
    const offset = Math.min(SLOT_MS - 1, Math.max(0, line.timeMs - slot.startMs));
    const matches = this.matchesOf(ref);
    for (const rule of routeRates) {
      if (!rateMatches(rule, input) || matches.allowed.has(rule.id)) continue;
      if (rule.key === 'user_agent') {
        this.count(slot, 'rates', rule.signature, input.family, null, input, offset);
      } else if (ref.cls === 'direct') {
        this.count(slot, 'rates', rule.signature, ref.key, ref, input, offset);
      }
    }
    if (ref.cls !== 'direct') return;
    for (const rule of matches.iocs) this.count(slot, 'iocs', rule.id, ref.key, ref, input, offset);
  }

  release(slot: Slot): void {
    if (slot.detections === null) return;
    this.cells -= slot.detections.cells;
    slot.detections = null;
    this.slots.delete(slot);
  }

  /** As listas em que o endereço está, uma vez por endereço (as linhas de um cliente se repetem). */
  private matchesOf(ref: ClientRef): IpMatches {
    const known = this.memo.get(ref.ip);
    if (known !== undefined) return known;
    const allowed = new Set<string>();
    const iocs: CompiledIoc[] = [];
    for (const rule of this.config.routeRates) if (rule.allow?.hasText(ref.ip) === true) allowed.add(rule.id);
    for (const rule of this.config.iocs) if (rule.index.hasText(ref.ip)) iocs.push(rule);
    const matches = { iocs, allowed };
    if (this.memo.size >= MEMO_ENTRIES) this.memo.clear();
    this.memo.set(ref.ip, matches);
    return matches;
  }

  private count(
    slot: Slot,
    table: 'rates' | 'iocs',
    ruleKey: string,
    key: string,
    client: ClientRef | null,
    input: ObservedLine,
    offset: number,
  ): void {
    const data = (slot.detections ??= new DetectionSlot());
    this.slots.add(slot);
    let byKey = data[table].get(ruleKey);
    if (byKey === undefined) {
      byKey = new Map();
      data[table].set(ruleKey, byKey);
    }
    let cell = byKey.get(key);
    if (cell === undefined) {
      if (this.cells >= this.maxCells) {
        this.shed();
        data.truncated = true;
        if (this.cells >= this.maxCells) return;
      }
      cell = newCell(client);
      byKey.set(key, cell);
      data.cells += 1;
      this.cells += 1;
    }
    const { line } = input;
    cell.total += 1;
    const minute = Math.floor(offset / MINUTE_MS);
    cell.minutes[minute] = (cell.minutes[minute] ?? 0) + 1;
    if (line.blocked) cell.blocked += 1;
    const at = statusIndex(line.elbStatus);
    cell.statuses[at] = (cell.statuses[at] ?? 0) + 1;
    if (offset < cell.first) cell.first = offset;
    if (offset > cell.last) cell.last = offset;
    cell.host ??= line.domainName;
    if (input.familyBit < 31) cell.uaLow |= 1 << input.familyBit;
    else cell.uaHigh |= 1 << (input.familyBit - 31);
    if (cell.samples.length < CELL_SAMPLES) {
      const path = input.masked();
      if (path !== null) {
        cell.samples.push({
          atMs: slot.startMs + offset,
          method: input.method,
          path,
          status: line.elbStatus,
          bytes: line.sentBytes,
          objectKey: input.objectKey,
        });
      }
    }
  }

  /** No teto: sai a metade das células com menos requisições, de todos os slots. */
  private shed(): void {
    const all: { data: DetectionSlot; cells: Map<string, DetectionCell>; key: string; total: number }[] = [];
    for (const slot of this.slots) {
      const data = slot.detections;
      if (data === null) continue;
      for (const table of [data.rates, data.iocs]) {
        for (const cells of table.values()) {
          for (const [key, cell] of cells) all.push({ data, cells, key, total: cell.total });
        }
      }
    }
    all.sort((a, b) => a.total - b.total);
    for (const item of all.slice(0, Math.max(1, Math.floor(all.length / 2)))) {
      item.cells.delete(item.key);
      item.data.cells -= 1;
      item.data.truncated = true;
      this.cells -= 1;
    }
  }

  /**
   * As detecções das janelas que terminam em cada slot avaliado. Só a chave que teve requisição no último slot da janela
   * é olhada: a que parou já foi avaliada na janela de antes. `slotAt` dá o slot ao vivo de um índice (os da janela de
   * 60 min ficam na memória do motor); o objeto atrasado conta só o slot dele.
   */
  evaluate(
    views: readonly DetectionView[],
    slotAt: (index: number) => Slot | undefined,
    trusted: (ip: string) => boolean,
  ): DetectionHit[] {
    const { routeRates, iocs } = this.config;
    if (routeRates.length === 0 && iocs.length === 0) return [];
    const best = new Map<string, DetectionHit>();
    const keep = (hit: DetectionHit): void => {
      const id = `${hit.tenantRule}|${hit.rule.id}|${hit.key}`;
      const held = best.get(id);
      if (held === undefined || hit.count > held.count) {
        best.set(id, held === undefined ? hit : { ...hit, firstMs: Math.min(held.firstMs, hit.firstMs) });
      } else held.firstMs = Math.min(held.firstMs, hit.firstMs);
    };
    for (const view of views) {
      const last = view.late ?? slotAt(view.endIndex);
      const data = last?.detections;
      if (last === undefined || data === null || data === undefined) continue;
      const slotsOf = (from: number): Slot[] => {
        if (view.late !== null) return [view.late];
        const out: Slot[] = [];
        for (let index = from; index <= view.endIndex; index += 1) {
          const slot = slotAt(index);
          if (slot !== undefined) out.push(slot);
        }
        return out;
      };
      for (const rule of routeRates) {
        const cells = data.rates.get(rule.signature);
        if (cells === undefined) continue;
        const lastStart = (view.endIndex - 1) * SLOT_MINUTES;
        const from = Math.floor((lastStart - rule.windowMinutes + 1) / SLOT_MINUTES) + 1;
        const slots = slotsOf(from);
        for (const [key, cell] of cells) {
          if (rule.key === 'client' && (cell.client === null || cell.client.cls !== 'direct')) continue;
          const peak = peakOf(slots, 'rates', rule.signature, key, lastStart, rule.windowMinutes);
          if (peak.count < rule.threshold) continue;
          if (cell.client !== null && trusted(cell.client.ip)) continue;
          const windowFromMs = (peak.end - rule.windowMinutes + 1) * MINUTE_MS;
          const windowToMs = (peak.end + 1) * MINUTE_MS;
          keep(
            hitOf(ROUTE_RATE_RULE, rule, key, cell.client, peak.count, slots, 'rates', rule.signature, {
              windowFromMs: Math.max(windowFromMs, slots[0]?.startMs ?? windowFromMs),
              windowToMs,
              late: view.late !== null,
            }),
          );
        }
      }
      for (const rule of iocs) {
        const cells = data.iocs.get(rule.id);
        if (cells === undefined) continue;
        const slots = slotsOf(view.endIndex - SHORT_SLOTS + 1);
        for (const [key, cell] of cells) {
          if (cell.client === null || cell.client.cls !== 'direct') continue;
          if (rule.shared === true && trusted(cell.client.ip)) continue;
          const count = slots.reduce(
            (sum, slot) => sum + (slot.detections?.iocs.get(rule.id)?.get(key)?.total ?? 0),
            0,
          );
          keep(
            hitOf(
              rule.shared === true ? SHARED_ALB_RULE : IOC_ALB_RULE,
              rule,
              key,
              cell.client,
              count,
              slots,
              'iocs',
              rule.id,
              {
                windowFromMs: slots[0]?.startMs ?? last.startMs,
                windowToMs: last.endMs,
                late: view.late !== null,
              },
            ),
          );
        }
      }
    }
    return fold([...best.values()]);
  }
}

function rateMatches(rule: CompiledRouteRate, { line, segments, family, method }: ObservedLine): boolean {
  if (rule.methods !== null && !rule.methods.has(method)) return false;
  if (rule.statusClasses !== null && !rule.statusClasses.has(Math.floor(line.elbStatus / 100))) return false;
  if (rule.families !== null && !rule.families.has(family)) return false;
  if (rule.host !== null && line.domainName !== rule.host) return false;
  return segments !== null && matchesRouteGlob(rule.glob, segments);
}

/** A maior contagem de uma janela de `width` minutos que termina num minuto do último slot (começa em `lastStart`). */
function peakOf(
  slots: readonly Slot[],
  table: 'rates' | 'iocs',
  ruleKey: string,
  key: string,
  lastStart: number,
  width: number,
): { count: number; end: number } {
  const counts = new Map<number, number>();
  for (const slot of slots) {
    const cell = slot.detections?.[table].get(ruleKey)?.get(key);
    if (cell === undefined) continue;
    const base = (slot.index - 1) * SLOT_MINUTES;
    cell.minutes.forEach((count, i) => {
      if (count > 0) counts.set(base + i, (counts.get(base + i) ?? 0) + count);
    });
  }
  let best = { count: 0, end: lastStart + SLOT_MINUTES - 1 };
  for (let end = lastStart; end < lastStart + SLOT_MINUTES; end += 1) {
    let sum = 0;
    for (let minute = end - width + 1; minute <= end; minute += 1) sum += counts.get(minute) ?? 0;
    if (sum > best.count) best = { count: sum, end };
  }
  return best;
}

/** A detecção, com o que as células da chave nos slots da janela dizem. */
function hitOf(
  tenantRule: DetectionHit['tenantRule'],
  rule: CompiledRouteRate | CompiledIoc,
  key: string,
  client: ClientRef | null,
  count: number,
  slots: readonly Slot[],
  table: 'rates' | 'iocs',
  ruleKey: string,
  window: { windowFromMs: number; windowToMs: number; late: boolean },
): DetectionHit {
  const hit: DetectionHit = {
    tenantRule,
    rule,
    key,
    client,
    count,
    windowFromMs: window.windowFromMs,
    windowToMs: window.windowToMs,
    firstMs: Infinity,
    lastMs: 0,
    host: null,
    blocked: 0,
    statuses: [0, 0, 0, 0, 0],
    uaLow: 0,
    uaHigh: 0,
    samples: [],
    participants: [],
    truncated: false,
    late: window.late,
  };
  for (const slot of slots) {
    const data = slot.detections;
    const cell = data?.[table].get(ruleKey)?.get(key);
    if (data === null || data === undefined || cell === undefined) continue;
    hit.firstMs = Math.min(hit.firstMs, slot.startMs + cell.first);
    hit.lastMs = Math.max(hit.lastMs, slot.startMs + cell.last);
    hit.host ??= cell.host;
    hit.blocked += cell.blocked;
    cell.statuses.forEach((value, i) => {
      hit.statuses[i] = (hit.statuses[i] ?? 0) + value;
    });
    hit.uaLow |= cell.uaLow;
    hit.uaHigh |= cell.uaHigh;
    for (const sample of cell.samples)
      if (hit.samples.length < MAX_EVIDENCE_SAMPLES) hit.samples.push(sample);
    hit.truncated ||= data.truncated || slot.truncated;
  }
  if (hit.firstMs === Infinity) hit.firstMs = window.windowFromMs;
  if (hit.lastMs === 0) hit.lastMs = window.windowToMs - 1;
  return hit;
}

/** O teto por regra: os de maior contagem e um resumo (`*`) dos outros, com os maiores na evidência. */
function fold(hits: readonly DetectionHit[]): DetectionHit[] {
  const byRule = new Map<string, DetectionHit[]>();
  for (const hit of hits) {
    const id = `${hit.tenantRule}|${hit.rule.id}`;
    byRule.set(id, [...(byRule.get(id) ?? []), hit]);
  }
  const out: DetectionHit[] = [];
  for (const list of byRule.values()) {
    list.sort((a, b) => b.count - a.count || (a.key < b.key ? -1 : 1));
    out.push(...list.slice(0, MAX_DETECTION_FINDINGS_PER_RULE));
    const rest = list.slice(MAX_DETECTION_FINDINGS_PER_RULE);
    const [first] = rest;
    if (first === undefined) continue;
    out.push({
      ...first,
      key: '*',
      client: null,
      count: rest.reduce((sum, hit) => sum + hit.count, 0),
      windowFromMs: Math.min(...rest.map((hit) => hit.windowFromMs)),
      windowToMs: Math.max(...rest.map((hit) => hit.windowToMs)),
      firstMs: Math.min(...rest.map((hit) => hit.firstMs)),
      lastMs: Math.max(...rest.map((hit) => hit.lastMs)),
      host: null,
      blocked: rest.reduce((sum, hit) => sum + hit.blocked, 0),
      statuses: [0, 1, 2, 3, 4].map((i) => rest.reduce((sum, hit) => sum + (hit.statuses[i] ?? 0), 0)),
      uaLow: rest.reduce((bits, hit) => bits | hit.uaLow, 0),
      uaHigh: rest.reduce((bits, hit) => bits | hit.uaHigh, 0),
      samples: [],
      participants: rest
        .filter((hit) => hit.client?.cls === 'direct')
        .slice(0, MAX_EVIDENCE_CLIENTS)
        .map((hit) => ({ client: hit.key, requests: hit.count, count: hit.count })),
      truncated: rest.some((hit) => hit.truncated),
      late: rest.some((hit) => hit.late),
    });
  }
  return out;
}

const iso = (ms: number): string => new Date(ms).toISOString();
const hourOf = (ms: number): string => iso(Math.floor(ms / (60 * MINUTE_MS)) * 60 * MINUTE_MS);
const STATUS_LABELS = ['2xx', '3xx', '4xx', '5xx', '-'] as const;

function familiesOf(low: number, high: number): WebEvidence['userAgents']['families'] {
  return UA_FAMILIES.filter((_, i) => (i < 31 ? (low & (1 << i)) !== 0 : (high & (1 << (i - 31))) !== 0));
}

/** A chave do achado: `aws/<conta>/alb:<sha40(regra|balanceador|regra do cliente|chave|nível)>`. */
export function detectionFindingKey(
  source: WebSource,
  hit: Pick<DetectionHit, 'tenantRule' | 'rule' | 'key'>,
): string {
  const identity = [hit.tenantRule, source.loadBalancer, hit.rule.id, hit.key, String(hit.rule.level)].join(
    '|',
  );
  const digest = createHash('sha256').update(identity, 'utf8').digest('hex').slice(0, 40);
  return `aws/${source.accountId}/alb:${digest}`;
}

function eventNameOf(hit: DetectionHit): string {
  const { rule } = hit;
  if (hit.tenantRule === SHARED_ALB_RULE) {
    return `${rule.name}: ${hit.count} ${hit.count === 1 ? 'requisição' : 'requisições'} de um indicador confirmado em outro cliente, em 15 min`;
  }
  if (hit.tenantRule === IOC_ALB_RULE) {
    return `${rule.name}: ${hit.count} ${hit.count === 1 ? 'requisição' : 'requisições'} de endereço da lista em 15 min`;
  }
  const rate = rule as CompiledRouteRate;
  const who =
    hit.key === '*' ? 'de vários endereços' : rate.key === 'user_agent' ? `da família ${hit.key}` : '';
  return (
    `${rule.name}: ${hit.count} requisições em ${rate.windowMinutes} min ${who}`.trim() +
    ` (limite ${rate.threshold})`
  );
}

function evidenceOf(hit: DetectionHit): WebEvidence {
  const notes = new Set<EvidenceNote>();
  if (hit.truncated) notes.add('counts_are_floor');
  if (hit.late) notes.add('late_object').add('counts_are_floor');
  if (hit.key === '*') notes.add('client_not_direct');
  const route =
    'path' in hit.rule && webEvidenceSchema.shape.route.safeParse(hit.rule.path).success
      ? hit.rule.path
      : null;
  const pointers = new Map<string, { objectKey: string; minute: string }>();
  for (const sample of hit.samples) {
    const minute = iso(Math.floor(sample.atMs / MINUTE_MS) * MINUTE_MS);
    if (pointers.size < MAX_EVIDENCE_POINTERS)
      pointers.set(`${sample.objectKey}|${minute}`, { objectKey: sample.objectKey, minute });
  }
  return sealEvidence({
    version: EVIDENCE_VERSION,
    ruleId: hit.tenantRule,
    windowFrom: iso(hit.windowFromMs),
    windowTo: iso(hit.windowToMs),
    firstSeenAt: iso(hit.firstMs),
    lastSeenAt: iso(hit.lastMs),
    client: hit.client?.cls === 'direct' ? hit.client.key : null,
    clientClass: hit.client?.cls ?? null,
    host: hit.host,
    route,
    routeKind: null,
    routeSemantics: null,
    counters: {
      ...emptyCounters(),
      requests: hit.count,
      blocked: Math.min(hit.blocked, hit.count),
      clients: hit.key === '*' ? hit.participants.length : hit.client === null ? 0 : 1,
    },
    blockedPercent: hit.count === 0 ? 0 : Math.min(100, Math.floor((100 * hit.blocked) / hit.count)),
    statuses: STATUS_LABELS.flatMap((status, i) => {
      const count = hit.statuses[i] ?? 0;
      return count > 0 ? [{ status, count }] : [];
    }),
    probeFamilies: [],
    routes: [],
    clients: hit.participants,
    userAgents: { families: familiesOf(hit.uaLow, hit.uaHigh), sample: null },
    samples: hit.samples.slice(0, MAX_EVIDENCE_SAMPLES).map((sample) => ({
      at: iso(sample.atMs),
      method: sample.method,
      path: sample.path,
      status: sample.status,
      bytes: sample.bytes,
    })),
    pointers: [...pointers.values()],
    truncated: hit.truncated,
    notes: [...notes],
  });
}

/** O achado de uma detecção, pronto para a gravação (que decide pelo modo da regra e do balanceador). */
export function toDetectionDraft(source: WebSource, hit: DetectionHit): DetectionDraft {
  const key = detectionFindingKey(source, hit);
  const version = hourOf(hit.lastMs);
  const keys: string[] = [];
  if (hit.client?.cls === 'direct') keys.push(`web:actor:${hit.client.key}`);
  keys.push(`web:alb:${source.loadBalancer.slice(source.loadBalancer.lastIndexOf('/') + 1)}`);
  const correlation: WebCorrelation = { firstSeenAt: iso(hit.firstMs), lastSeenAt: iso(hit.lastMs), keys };
  const draft: WebFindingDraft = {
    tenantId: source.tenantId,
    accountId: source.accountId,
    source: 'aws',
    sourceEventId: key,
    occurredAt: iso(hit.lastMs),
    severity: severityOfLevel(hit.rule.level),
    ruleId: hit.tenantRule,
    ruleLevel: hit.rule.level,
    title: TENANT_RULES[hit.tenantRule].title,
    logSource: 'alb',
    eventName: eventNameOf(hit).slice(0, 256),
    region: source.region,
    resource: detectionResource(hit.rule.id),
    actorUser: null,
    actorType: null,
    accessKeyId: null,
    sourceIp: hit.client?.cls === 'direct' ? hit.client.ip : null,
    // A regra do cliente só traz a técnica: a tática sai da matriz do ATT&CK (`mitreTacticsOfTechnique`).
    mitreTactics: mitreTacticsOfTechnique(hit.rule.technique),
    mitreTechniques: hit.rule.technique === null ? [] : [hit.rule.technique],
    recurrence: { lastSeenAt: version, chainKey: key, sourceEventId: `${key}@${version}` },
    evidence: evidenceOf(hit),
    correlation,
  };
  return { draft, ruleId: hit.rule.id, alerting: hit.rule.alerting };
}
