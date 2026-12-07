import { evidenceBytes } from './finding-evidence.js';
import { sanitizeRawAlert } from './raw-alert.js';
import { REDACTED, TRUNCATED } from './raw-url-mask.js';

/**
 * O evento do alerta guardado com o achado (`Finding.alertEvent`, regra de 04/12/2026: a Verax nunca guarda nem faz backup
 * do log bruto do cliente). Do evento que disparou o alerta fica só a evidência mínima que o explica, reduzida e mascarada
 * na chegada; o detalhe do achado a mostra sem consultar o indexer, que passou a ser só a fila de passagem da
 * sincronização (7 dias). O log bruto continua na conta do cliente: `data.aws.log_info` diz em que objeto ele está.
 *
 * Como sai:
 * - do documento do alerta, só o horário, a regra (id, nível, descrição, grupos e MITRE), o agente (id e nome), o decoder,
 *   a origem (`location`) e os campos decodificados (`data`). Nunca o `full_log` (a linha inteira do log), o
 *   `previous_output` (eventos anteriores de uma correlação), o `manager`, o `input` nem o `predecoder`;
 * - primeiro o saneamento de sempre do detalhe (`sanitizeRawAlert`): URLs e queries com segredo e dado pessoal mascarados
 *   (`raw-url-mask.ts`), cabeçalhos de credencial trocados, chaves que mexem em protótipo descartadas;
 * - depois, o valor de todo campo com nome de segredo (`secretField`: senha, token, chave privada, cookie) sai, em
 *   qualquer nível, e um JWT solto num texto também;
 * - os campos entram dos mais rasos para os mais fundos (o nome do evento, a origem e o erro antes dos parâmetros da
 *   chamada), cada texto com até `MAX_TEXT` caracteres e cada lista com até `MAX_ITEMS` itens, até `MAX_FIELDS` campos e
 *   `DATA_BUDGET_BYTES`. O que fica de fora é contado em `_excerpt.omitted`, e nada do valor dele fica.
 *
 * O resultado cabe sempre no CHECK do banco (`MAX_ALERT_EVENT_BYTES`, medido como o `jsonb` o escreve): se a conta
 * aproximada errar, os campos decodificados saem inteiros e só a regra fica.
 */

export const ALERT_EVENT_VERSION = 1;
/** O teto do CHECK `Finding_alertEvent_check` (migration `20261209120000_finding_alert_event`). */
export const MAX_ALERT_EVENT_BYTES = 8192;
/** O que os campos decodificados podem ocupar: a regra e o resto cabem na folga até o teto. */
const DATA_BUDGET_BYTES = 6144;
const MAX_TEXT = 256;
const MAX_LABEL = 96;
const MAX_ITEMS = 10;
const MAX_FIELDS = 80;
const MAX_DEPTH = 8;

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** A última palavra do nome diz que o valor é segredo (`password`, `sessionToken`, `clientSecret`). */
const SECRET_LAST_WORDS = new Set([
  'authorization',
  'cookie',
  'otp',
  'passphrase',
  'passwd',
  'password',
  'pwd',
  'secret',
  'token',
  'totp',
]);
/** Pedaço do nome colado que já basta, onde quer que esteja (`SecretAccessKey`, `x_api_key`, `privateKeyPem`). */
const SECRET_PARTS = [
  'apikey',
  'cookie',
  'passwd',
  'password',
  'privatekey',
  'secretaccesskey',
  'secretbinary',
  'secretstring',
  'tokencode',
];
/** JWT (cabeçalho, conteúdo e assinatura em base64url) dentro de um texto. */
const JWT = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/g;

/**
 * O campo guarda um segredo? Pela última palavra do nome (o `secretId` e o `passwordResetRequired` dizem de que segredo se
 * trata, e ficam) ou por um pedaço do nome colado.
 */
export function secretField(name: string): boolean {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((word) => word !== '');
  const last = words.at(-1) ?? '';
  if (SECRET_LAST_WORDS.has(last) || (last.endsWith('s') && SECRET_LAST_WORDS.has(last.slice(0, -1)))) {
    return true;
  }
  const compact = words.join('');
  return SECRET_PARTS.some((part) => compact.includes(part));
}

type Scalar = string | number | boolean | null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isScalar(value: unknown): value is Scalar {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

function cutText(value: string): string {
  const masked = value.replace(JWT, REDACTED);
  return masked.length > MAX_TEXT ? `${masked.slice(0, MAX_TEXT)}${TRUNCATED}` : masked;
}

function cutScalar(value: Scalar): Scalar {
  return typeof value === 'string' ? cutText(value) : value;
}

/** Propriedade própria, nunca pelo setter do protótipo. */
function define(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

/** O lugar de um objeto ou lista na saída, criado só quando um campo dele entra (nada de objeto vazio). */
interface Slot {
  out: Record<string, unknown> | unknown[] | undefined;
  array: boolean;
  parent: Slot | null;
  key: string;
}

function ensure(slot: Slot): Record<string, unknown> | unknown[] {
  if (slot.out === undefined) {
    slot.out = slot.array ? [] : {};
    if (slot.parent !== null) attach(slot.parent, slot.key, slot.out);
  }
  return slot.out;
}

function attach(slot: Slot, key: string, value: unknown): void {
  const container = ensure(slot);
  // Na lista, os itens entram em ordem e sem buraco.
  if (Array.isArray(container)) container.push(value);
  else define(container, key, value);
}

interface Pending {
  value: unknown;
  parent: Slot;
  key: string;
  depth: number;
}

/**
 * Os campos decodificados, dos mais rasos para os mais fundos, até os tetos. Devolve a saída (ou undefined, sem nenhum
 * campo) e quantos ficaram de fora.
 */
function reduceData(data: Record<string, unknown>): {
  data: Record<string, unknown> | undefined;
  omitted: number;
} {
  const root: Slot = { out: undefined, array: false, parent: null, key: '' };
  const queue: Pending[] = Object.entries(data).map(([key, value]) => ({
    value,
    parent: root,
    key,
    depth: 1,
  }));
  let used = 0;
  let fields = 0;
  let omitted = 0;

  const leaf = (item: Pending, value: unknown) => {
    const cost =
      Buffer.byteLength(JSON.stringify(item.key), 'utf8') +
      Buffer.byteLength(JSON.stringify(value), 'utf8') +
      2;
    if (fields >= MAX_FIELDS || used + cost > DATA_BUDGET_BYTES) {
      omitted += 1;
      return;
    }
    used += cost;
    fields += 1;
    attach(item.parent, item.key, value);
  };

  for (let index = 0; index < queue.length; index += 1) {
    const item = queue[index]!;
    if (UNSAFE_KEYS.has(item.key)) continue;
    const { value } = item;
    if (!item.parent.array && secretField(item.key)) {
      leaf(item, REDACTED);
      continue;
    }
    if (isScalar(value)) {
      leaf(item, cutScalar(value));
      continue;
    }
    if (item.depth >= MAX_DEPTH) {
      omitted += 1;
      continue;
    }
    if (Array.isArray(value)) {
      const kept = value.slice(0, MAX_ITEMS);
      omitted += value.length - kept.length;
      if (kept.every(isScalar)) {
        // A lista de valores simples é um campo só (os grupos, as regiões, as portas).
        leaf(item, kept.map(cutScalar));
        continue;
      }
      const slot: Slot = { out: undefined, array: true, parent: item.parent, key: item.key };
      kept.forEach((child, position) =>
        queue.push({ value: child, parent: slot, key: String(position), depth: item.depth + 1 }),
      );
      continue;
    }
    if (isRecord(value)) {
      const slot: Slot = { out: undefined, array: false, parent: item.parent, key: item.key };
      for (const [key, child] of Object.entries(value)) {
        queue.push({ value: child, parent: slot, key, depth: item.depth + 1 });
      }
    }
  }
  return { data: root.out as Record<string, unknown> | undefined, omitted };
}

/**
 * Só as chaves escolhidas, cada valor simples cortado; a lista de valores simples (os grupos e o MITRE da regra), com até
 * `MAX_ITEMS` itens de até `MAX_LABEL` caracteres. Com esses tetos, o cabeçalho sozinho sempre cabe no CHECK.
 */
function pick(source: unknown, keys: readonly string[]): Record<string, unknown> | undefined {
  if (!isRecord(source)) return undefined;
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    const value = source[key];
    if (isScalar(value)) define(out, key, cutScalar(value));
    else if (Array.isArray(value)) {
      const labels = value.slice(0, MAX_ITEMS).filter(isScalar);
      define(
        out,
        key,
        labels.map((label) => (typeof label === 'string' ? label.slice(0, MAX_LABEL) : label)),
      );
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function ruleOf(rule: unknown): Record<string, unknown> | undefined {
  const out = pick(rule, ['id', 'level', 'description', 'groups']);
  const mitre = isRecord(rule) ? pick(rule['mitre'], ['id', 'tactic', 'technique']) : undefined;
  if (out === undefined) return mitre === undefined ? undefined : { mitre };
  if (mitre !== undefined) define(out, 'mitre', mitre);
  return out;
}

/**
 * O evento enxuto e mascarado de um documento de alerta do indexer, ou null se o documento não é um objeto. Puro: a mesma
 * entrada dá sempre a mesma saída.
 */
export function alertEventExcerpt(document: unknown): Record<string, unknown> | null {
  const clean = sanitizeRawAlert(document);
  if (!isRecord(clean)) return null;
  const head: Record<string, unknown> = {};
  const timestamp = clean['timestamp'];
  if (typeof timestamp === 'string') define(head, 'timestamp', cutText(timestamp));
  const parts: [string, Record<string, unknown> | undefined][] = [
    ['rule', ruleOf(clean['rule'])],
    ['agent', pick(clean['agent'], ['id', 'name'])],
    ['decoder', pick(clean['decoder'], ['name', 'parent'])],
  ];
  for (const [key, value] of parts) if (value !== undefined) define(head, key, value);
  const location = clean['location'];
  if (typeof location === 'string') define(head, 'location', cutText(location));

  const reduced = isRecord(clean['data']) ? reduceData(clean['data']) : { data: undefined, omitted: 0 };
  const full = { ...head };
  if (reduced.data !== undefined) define(full, 'data', reduced.data);
  define(full, '_excerpt', { version: ALERT_EVENT_VERSION, omitted: reduced.omitted });
  if (evidenceBytes(full) <= MAX_ALERT_EVENT_BYTES) return full;
  // A conta aproximada errou (texto com muitos bytes por caractere, ou escapado no JSON): o cabeçalho sem os campos
  // decodificados; se nem ele couber, sem os grupos e o MITRE da regra; e, por fim, só o id e o nível da regra, que
  // sempre cabem.
  const leaves = (value: unknown) => (value === undefined ? 0 : countLeaves(value));
  const total = reduced.omitted + leaves(reduced.data) + leaves(head);
  const shortRule = pick(clean['rule'], ['id', 'level', 'description']);
  const { rule: _wholeRule, ...rest } = head;
  const candidates: Record<string, unknown>[] = [
    head,
    shortRule === undefined ? rest : { ...rest, rule: shortRule },
    { rule: pick(clean['rule'], ['id', 'level']) ?? {} },
  ];
  for (const candidate of candidates) {
    const event = { ...candidate };
    define(event, '_excerpt', { version: ALERT_EVENT_VERSION, omitted: total - leaves(candidate) });
    if (evidenceBytes(event) <= MAX_ALERT_EVENT_BYTES) return event;
  }
  return { _excerpt: { version: ALERT_EVENT_VERSION, omitted: total } };
}

function countLeaves(value: unknown): number {
  if (Array.isArray(value)) return value.reduce((sum: number, item) => sum + countLeaves(item), 0);
  if (isRecord(value)) return Object.values(value).reduce((sum: number, item) => sum + countLeaves(item), 0);
  return 1;
}

/** O evento guardado no achado, como sai do banco: só um objeto JSON vale (o CHECK garante; o tipo, não). */
export function storedAlertEvent(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}
