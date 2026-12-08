import { evidenceBytes } from './finding-evidence.js';
import { sanitizeRawAlert } from './raw-alert.js';
import {
  maskDocuments,
  nameWords,
  REDACTED,
  type SensitiveName,
  sensitiveName,
  TRUNCATED,
} from './raw-url-mask.js';

/**
 * O evento do alerta guardado com o achado (`Finding.alertEvent`, regra de 04/12/2026: a Verax nunca guarda nem faz backup
 * do log bruto do cliente). Do evento que disparou o alerta fica só a evidência mínima que o explica, reduzida e mascarada
 * na chegada; o detalhe do achado a mostra sem consultar o indexer, que passou a ser só a fila de passagem da
 * sincronização. O log bruto continua na conta do cliente: `data.aws.log_info` diz em que objeto ele está.
 *
 * Como sai:
 * - do documento do alerta, só o horário, a regra (id, nível, descrição, grupos e MITRE), o agente (id e nome), o decoder,
 *   a origem (`location`), os campos decodificados (`data`) e, no alerta de integridade de arquivo (FIM) dos agentes, o
 *   que o explica no `syscheck` (`SYSCHECK_FIELDS`: o caminho, o que mudou, o antes e o depois, os hashes e quem mudou).
 *   Nunca o `full_log` (a linha inteira do log), o `previous_output` (eventos anteriores de uma correlação), o `diff` do
 *   FIM (o conteúdo do arquivo), o `manager`, o `input` nem o `predecoder`;
 * - primeiro o saneamento de sempre do detalhe (`sanitizeRawAlert`): URLs e queries com segredo e dado pessoal mascarados
 *   (`raw-url-mask.ts`), cabeçalhos de credencial trocados, chaves que mexem em protótipo descartadas;
 * - depois, pelo nome do campo (`sensitiveField`, com a lista de nomes da máscara das URLs): o valor de todo campo com
 *   nome de segredo (senha, token, chave, sessão, credencial, assinatura, cookie) ou de dado pessoal (e-mail, telefone,
 *   CPF, nascimento) sai, em qualquer nível. O par `{ name, value }` (variáveis de ambiente, tags) é visto pelo nome que
 *   ele carrega. Verdadeiro e falso nunca são segredo, e ficam;
 * - em todo texto, o JWT e os documentos (CPF, CNPJ, cartão, celular: `maskDocuments`) saem;
 * - os campos entram dos mais rasos para os mais fundos (o nome do evento, a origem e o erro antes dos parâmetros da
 *   chamada), cada texto com até `MAX_TEXT` caracteres e cada lista com até `MAX_ITEMS` itens, na ordem de origem, até
 *   `MAX_FIELDS` campos e `DATA_BUDGET_BYTES`. O que fica de fora é contado em `_excerpt.omitted`, e nada do valor dele
 *   fica.
 *
 * O resultado cabe sempre no CHECK do banco (`MAX_ALERT_EVENT_BYTES`, medido como o `jsonb` o escreve): se a conta
 * aproximada errar, os campos decodificados saem inteiros e só a regra fica.
 *
 * Limites conhecidos (como os da máscara das URLs): um segredo num campo de nome neutro (`msg`, `q`) só sai se for JWT; o
 * e-mail fora de um campo de dado pessoal fica (é quem agiu, como no ARN da sessão, e o achado já o guarda em
 * `actorUser`).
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
/** JWT (cabeçalho, conteúdo e assinatura em base64url) dentro de um texto. */
const JWT = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/g;

const words = (list: string): ReadonlySet<string> => new Set(list.split(' '));

/** Pedaço do nome colado que já basta, onde quer que esteja (`passwordLastUsed`, `SecretAccessKey`, `x_api_key`). */
const STRONG_SECRET_PARTS = [
  ...words(
    'apikey cookie passwd password privatekey secretaccesskey secretbinary secretstring senha sessaoid sessid ' +
      'sessionid tokencode',
  ),
];
/**
 * A última palavra diz que o campo identifica ou descreve o segredo, sem ser ele (`accessKeyId`, `secretArn`, `keyName`,
 * `tokenType`, `sessionDuration`, `mfaAuthenticated`, `MobileVersion`).
 */
const DESCRIBES = words(
  'age algorithm alias arn authenticated count created date duration enabled expiration expired expires expiry ' +
    'fingerprint format id issuer kind label length method name origin policy provider reason region required sha ' +
    'size source spec state status tag time timestamp type usage used verified version',
);
/** Do dado pessoal, o nome é o próprio dado (`firstName`, `fullName`): `name` não descreve. */
const PERSONAL_ITSELF = words('name');
/**
 * A última palavra diz que o objeto reúne campos sobre o segredo (`accessKeyDetails`, `sessionContext`): ele é aberto, e
 * cada filho é visto pelo próprio nome. Só vale para objeto; um texto ou lista com esse nome sai.
 */
const CONTAINERS = words(
  'attributes config configuration context detail details info information metadata options properties settings ' +
    'summary',
);
/** O que vem antes de `code` num código que não é segredo (`errorCode`, `httpStatusCode`, `countryCode`). */
const HARMLESS_CODES = words(
  'area country currency error event exit http iso lang language locale postal reason region response result return ' +
    'state status zip',
);
/** O par `{ name, value }` (ou `{ key, value }`): o nome do campo vem num, e o valor no outro. */
const PAIR_NAMES = words('name key');
const PAIR_VALUE = 'value';

/**
 * Os campos do `syscheck` (raiz do alerta de integridade de arquivo dos agentes) que explicam o alerta: o caminho, o que
 * aconteceu, o modo, o que mudou, o antes e o depois (tamanho, permissões, dono, datas, hashes), a chave do registro do
 * Windows e quem mudou (`audit`, no modo whodata). Nunca o `diff`, que é o conteúdo do arquivo.
 */
const SYSCHECK_FIELDS: readonly string[] = [
  'path',
  'event',
  'mode',
  'changed_attributes',
  'value_name',
  'value_type',
  'arch',
  'audit',
  ...[
    'size',
    'perm',
    'uid',
    'gid',
    'uname',
    'gname',
    'mtime',
    'inode',
    'md5',
    'sha1',
    'sha256',
    'attrs',
  ].flatMap((field) => [`${field}_before`, `${field}_after`]),
];

const singular = (word: string) => (word.endsWith('s') ? word.slice(0, -1) : word);
const inSet = (set: ReadonlySet<string>, word: string) => set.has(word) || set.has(singular(word));

/**
 * O nome do campo diz que o valor é segredo ou dado pessoal? Pela lista de nomes da máscara das URLs (`sensitiveName`),
 * menos o que só identifica ou descreve o segredo (`DESCRIBES`), o código que não é segredo (`errorCode`) e o SID do
 * Windows (`subjectUserSid`); e sempre que o nome colado tem um pedaço forte (`STRONG_SECRET_PARTS`). Com `container`, o
 * valor é um objeto, e o nome que só reúne campos (`CONTAINERS`) também não conta.
 */
export function sensitiveField(name: string, container = false): SensitiveName | null {
  const { words: own, compact } = nameWords(name);
  if (STRONG_SECRET_PARTS.some((part) => compact.includes(part))) return 'secret';
  const kind = sensitiveName(name);
  if (kind === null) return null;
  const last = own.at(-1) ?? '';
  const describes = inSet(DESCRIBES, last) && !(kind === 'personal' && inSet(PERSONAL_ITSELF, last));
  if (describes || (container && inSet(CONTAINERS, last))) return null;
  const before = (count: number) => own.slice(0, -count).join(' ');
  if (
    own.length > 1 &&
    (last === 'code' || last === 'codigo') &&
    HARMLESS_CODES.has(own.at(-2) ?? '') &&
    sensitiveName(before(2)) === null
  ) {
    return null;
  }
  if (own.length > 1 && last === 'sid' && sensitiveName(before(1)) === null) return null;
  return kind;
}

/** O campo guarda um segredo (pelo nome)? */
export function secretField(name: string): boolean {
  return sensitiveField(name) === 'secret';
}

type Scalar = string | number | boolean | null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isScalar(value: unknown): value is Scalar {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

/** Verdadeiro, falso ou nada: nunca é segredo nem dado pessoal (`mfaAuthenticated: "true"`, `passwordResetRequired`). */
function isFlag(value: unknown): boolean {
  if (value === null || typeof value === 'boolean') return true;
  return typeof value === 'string' && ['true', 'false'].includes(value.toLowerCase());
}

function cutText(value: string): string {
  const masked = maskDocuments(value.replace(JWT, REDACTED));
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
  // Na lista, cada item no lugar de origem: o item raso não passa à frente do fundo que veio antes dele. Os buracos (os
  // itens que ficaram de fora) saem no fim, em `compact`.
  if (Array.isArray(container)) container[Number(key)] = value;
  else define(container, key, value);
}

/** As listas sem os buracos dos itens que ficaram de fora, na ordem de origem. */
function compact(value: unknown): unknown {
  if (Array.isArray(value)) return value.filter(() => true).map(compact);
  if (isRecord(value)) {
    for (const [key, child] of Object.entries(value)) define(value, key, compact(child));
  }
  return value;
}

/** Como o nome de um campo é visto: pelo próprio nome, como rótulo (fica) ou pelo nome que o par carrega. */
type FieldName = { kind: 'own' } | { kind: 'label' } | { kind: 'pair'; sensitive: boolean };

interface Pending {
  value: unknown;
  parent: Slot;
  key: string;
  depth: number;
  name: FieldName;
}

/** Os filhos de um objeto, com o par `{ name, value }` visto pelo nome que carrega e o `key` do objeto no S3 mantido. */
function childrenOf(record: Record<string, unknown>, slot: Slot, depth: number): Pending[] {
  const entries = Object.entries(record);
  const lower = (key: string) => key.toLowerCase();
  const [labelKey, labelValue] =
    entries.find(([key, value]) => PAIR_NAMES.has(lower(key)) && typeof value === 'string') ?? [];
  const pair = typeof labelValue === 'string' && entries.some(([key]) => lower(key) === PAIR_VALUE);
  const pairSensitive = typeof labelValue === 'string' && pair && sensitiveField(labelValue) !== null;
  // `{ bucketName, key }` (o CloudTrail do S3): o `key` é o caminho do objeto, não uma chave.
  const s3Object = !pair && entries.some(([key]) => lower(key) === 'bucketname');
  const nameOf = (key: string): FieldName => {
    if (pair && key === labelKey) return { kind: 'label' };
    if (pair && lower(key) === PAIR_VALUE) return { kind: 'pair', sensitive: pairSensitive };
    return s3Object && key === 'key' ? { kind: 'label' } : { kind: 'own' };
  };
  return entries.map(([key, value]) => ({ value, parent: slot, key, depth, name: nameOf(key) }));
}

/** O valor sai inteiro pelo nome (do campo ou do par)? Verdadeiro e falso ficam. */
function redacted(item: Pending): boolean {
  if (isFlag(item.value)) return false;
  if (item.name.kind === 'pair') return item.name.sensitive;
  if (item.name.kind === 'label' || item.parent.array) return false;
  return sensitiveField(item.key, isRecord(item.value)) !== null;
}

/**
 * Os blocos escolhidos (os campos decodificados e o `syscheck`), dos campos mais rasos para os mais fundos, até os tetos.
 * Devolve a saída (ou undefined, sem nenhum campo) e quantos ficaram de fora.
 */
function reduceBlocks(blocks: Record<string, Record<string, unknown>>): {
  out: Record<string, unknown> | undefined;
  omitted: number;
} {
  const root: Slot = { out: undefined, array: false, parent: null, key: '' };
  const queue: Pending[] = Object.entries(blocks).map(([key, value]) => ({
    value,
    parent: root,
    key,
    depth: 0,
    name: { kind: 'label' },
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
    if (redacted(item)) {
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
        queue.push({
          value: child,
          parent: slot,
          key: String(position),
          depth: item.depth + 1,
          name: { kind: 'own' },
        }),
      );
      continue;
    }
    if (isRecord(value)) {
      const slot: Slot = { out: undefined, array: false, parent: item.parent, key: item.key };
      queue.push(...childrenOf(value, slot, item.depth + 1));
    }
  }
  return { out: compact(root.out) as Record<string, unknown> | undefined, omitted };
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

/** Do `syscheck`, só os campos de `SYSCHECK_FIELDS` (os valores ainda passam pelos tetos e pelas máscaras). */
function syscheckOf(syscheck: unknown): Record<string, unknown> | undefined {
  if (!isRecord(syscheck)) return undefined;
  const out: Record<string, unknown> = {};
  for (const key of SYSCHECK_FIELDS) {
    if (Object.hasOwn(syscheck, key)) define(out, key, syscheck[key]);
  }
  return Object.keys(out).length > 0 ? out : undefined;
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

  const blocks: Record<string, Record<string, unknown>> = {};
  const syscheck = syscheckOf(clean['syscheck']);
  if (syscheck !== undefined) define(blocks, 'syscheck', syscheck);
  if (isRecord(clean['data'])) define(blocks, 'data', clean['data']);
  const reduced = reduceBlocks(blocks);
  const full = { ...head, ...reduced.out };
  define(full, '_excerpt', { version: ALERT_EVENT_VERSION, omitted: reduced.omitted });
  if (evidenceBytes(full) <= MAX_ALERT_EVENT_BYTES) return full;
  // A conta aproximada errou (texto com muitos bytes por caractere, ou escapado no JSON): o cabeçalho sem os campos
  // decodificados; se nem ele couber, sem os grupos e o MITRE da regra; e, por fim, só o id e o nível da regra, que
  // sempre cabem.
  const leaves = (value: unknown) => (value === undefined ? 0 : countLeaves(value));
  const total = reduced.omitted + leaves(reduced.out) + leaves(head);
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
