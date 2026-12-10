import { JA4_PATTERN } from '@verax/shared';
import { clientKeyOf, parseIp } from '../weblogs/ip.js';

/**
 * As linhas que o CloudWatch Logs Insights devolve (`GetQueryResults`), conferidas campo a campo. A resposta é entrada
 * externa: um número que não é número, um horário fora do formato, uma impressão fora do padrão JA4 ou um endereço que não
 * é IP saem como ausentes, e a linha que não tem o que a regra precisa sai inteira. Nada de texto livre passa adiante sem
 * ser cortado; o User-Agent é mascarado antes de chegar a uma evidência (`weblogs/user-agent.ts`).
 */

/** Um campo do resultado, como o SDK entrega. */
export interface ResultField {
  field?: string | undefined;
  value?: string | undefined;
}

const MAX_TEXT = 256;

function fieldsOf(row: readonly ResultField[]): Map<string, string> {
  const fields = new Map<string, string>();
  for (const { field, value } of row) {
    if (typeof field !== 'string' || typeof value !== 'string') continue;
    if (field.startsWith('@')) continue;
    fields.set(field, value.slice(0, MAX_TEXT));
  }
  return fields;
}

/** Um contador: inteiro de 0 a 2⁵³. O `sum` volta como decimal (`12.0`). */
function counter(text: string | undefined): number | null {
  if (text === undefined || text === '') return null;
  const value = Number(text);
  if (!Number.isFinite(value) || value < 0) return null;
  return Math.min(Number.MAX_SAFE_INTEGER, Math.round(value));
}

/** O horário do Insights (`2026-12-04 15:00:00.123`, em UTC) em ms; null fora do formato. */
export function insightsTime(text: string | undefined): number | null {
  if (text === undefined) return null;
  const match = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}[.]?\d{0,3})Z?$/.exec(text.trim());
  if (match === null) return null;
  const ms = Date.parse(`${match[1]}T${match[2]}Z`);
  return Number.isFinite(ms) ? ms : null;
}

/** A impressão JA4 normalizada, ou null. */
export function ja4Of(text: string | undefined): string | null {
  if (text === undefined) return null;
  const value = text.trim().toLowerCase();
  return JA4_PATTERN.test(value) ? value : null;
}

/** O endereço como o banco e a evidência o aceitam (minúsculo), só se for IP. */
export function addressOf(text: string | undefined): string | null {
  if (text === undefined) return null;
  const value = text.trim().toLowerCase();
  return value.length <= 45 && parseIp(value) !== null ? value : null;
}

/** Texto de uma linha (sem controle), cortado. */
function textOf(text: string | undefined, max: number): string | null {
  if (text === undefined) return null;
  let out = '';
  for (const char of text.slice(0, max)) {
    const code = char.charCodeAt(0);
    out += code < 32 || code === 127 ? ' ' : char;
  }
  const trimmed = out.trim();
  return trimmed === '' ? null : trimmed;
}

export interface Ja4Row {
  ja4: string;
  requests: number;
  allowed: number;
  clients: number;
  agents: number;
  countries: number;
  firstMs: number;
  lastMs: number;
  ipSample: string | null;
  uaSample: string | null;
}

/** As ações do WAF que a consulta das rotas devolve; outra vira `other`. */
export const WAF_ACTIONS = ['allow', 'block', 'count', 'captcha', 'challenge', 'other'] as const;
export type WafAction = (typeof WAF_ACTIONS)[number];

function actionOf(text: string | undefined): WafAction {
  const value = text?.trim().toLowerCase() ?? '';
  return (WAF_ACTIONS as readonly string[]).includes(value) ? (value as WafAction) : 'other';
}

export interface RouteRow {
  /** null: a requisição veio sem impressão (o `-` da consulta). */
  ja4: string | null;
  /** A rota como a consulta a mascarou (o identificador virou `0`); ainda não passou pela máscara do nó. */
  route: string;
  action: WafAction;
  /** A primeira palavra do User-Agent; null sem User-Agent. */
  agent: string | null;
  /** O grupo e a regra gerenciada (`sql-database:SQLi_QueryArguments`); null sem regra. */
  managed: string | null;
  requests: number;
  clients: number;
  identifiers: number;
  firstMs: number;
  lastMs: number;
  ipSample: string | null;
  uaSample: string | null;
}

/** Uma linha da consulta das impressões; null se faltar o que a regra usa. */
export function parseJa4Row(row: readonly ResultField[]): Ja4Row | null {
  const fields = fieldsOf(row);
  const ja4 = ja4Of(fields.get('ja4'));
  const requests = counter(fields.get('requests'));
  const firstMs = insightsTime(fields.get('first_at'));
  const lastMs = insightsTime(fields.get('last_at'));
  if (ja4 === null || requests === null || requests === 0 || firstMs === null || lastMs === null) return null;
  return {
    ja4,
    requests,
    allowed: Math.min(requests, counter(fields.get('allowed_requests')) ?? 0),
    clients: counter(fields.get('clients')) ?? 0,
    agents: counter(fields.get('agents')) ?? 0,
    countries: counter(fields.get('countries')) ?? 0,
    firstMs: Math.min(firstMs, lastMs),
    lastMs: Math.max(firstMs, lastMs),
    ipSample: addressOf(fields.get('ip_sample')),
    uaSample: textOf(fields.get('ua_sample'), 200),
  };
}

const MANAGED = /^[a-z0-9-]{1,40}:[A-Za-z0-9_:-]{1,80}$/;
const AGENT = /^[A-Za-z][A-Za-z0-9._-]{0,31}$/;

/** Uma linha da consulta das rotas; null se faltar o que a regra usa. */
export function parseRouteRow(row: readonly ResultField[]): RouteRow | null {
  const fields = fieldsOf(row);
  const route = fields.get('route');
  const requests = counter(fields.get('requests'));
  const firstMs = insightsTime(fields.get('first_at'));
  const lastMs = insightsTime(fields.get('last_at'));
  if (route === undefined || !route.startsWith('/') || requests === null || requests === 0) return null;
  if (firstMs === null || lastMs === null) return null;
  const agent = fields.get('agent');
  const managed = fields.get('rule');
  return {
    ja4: ja4Of(fields.get('ja4')),
    route: route.slice(0, 200),
    action: actionOf(fields.get('action')),
    agent: agent !== undefined && AGENT.test(agent) ? agent.toLowerCase() : null,
    managed: managed !== undefined && MANAGED.test(managed) ? managed : null,
    requests,
    clients: counter(fields.get('clients')) ?? 0,
    identifiers: counter(fields.get('identifiers')) ?? 0,
    firstMs: Math.min(firstMs, lastMs),
    lastMs: Math.max(firstMs, lastMs),
    ipSample: addressOf(fields.get('ip_sample')),
    uaSample: textOf(fields.get('ua_sample'), 200),
  };
}

/** Uma linha da consulta das barradas (`blockedQuery`). */
export interface BlockedRow {
  /** O endereço como veio (minúsculo, já conferido como IP). */
  ip: string;
  /** O nome da regra que barrou, ou `-` fora do formato de nome do WAF. */
  rule: string;
  requests: number;
  lastMs: number;
}

/** O nome de uma regra do WAF (`terminatingRuleId`): letras, números, `_` e `-`, até 128. */
function wafRuleOf(text: string | undefined): string {
  const value = text?.trim() ?? '';
  if (value.length === 0 || value.length > 128) return '-';
  for (const char of value) {
    const code = char.charCodeAt(0);
    const word =
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      code === 95 ||
      code === 45;
    if (!word) return '-';
  }
  return value;
}

/** Uma linha da consulta das barradas; null se faltar o endereço ou a contagem. */
export function parseBlockedRow(row: readonly ResultField[]): BlockedRow | null {
  const fields = fieldsOf(row);
  const ip = addressOf(fields.get('ip'));
  const requests = counter(fields.get('requests'));
  const lastMs = insightsTime(fields.get('last_at'));
  if (ip === null || requests === null || requests === 0 || lastMs === null) return null;
  return { ip, rule: wafRuleOf(fields.get('rule')), requests, lastMs };
}

/** Uma linha da consulta dos sinais da 990406 (`loginSignalQuery`). */
export interface LoginSignalRow {
  /** O cliente como o motor do ALB o conta (`weblogs/ip.ts`): o IPv4, ou o /64 do IPv6. */
  client: string;
  /** null: a requisição veio sem impressão (o `-` da consulta). */
  ja4: string | null;
  method: 'POST' | 'PUT' | 'PATCH';
  /** O caminho como a consulta o mascarou (o identificador virou `0`). */
  route: string;
  /** A primeira palavra do User-Agent; null sem User-Agent. */
  agent: string | null;
  requests: number;
  /** As que trouxeram o cabeçalho do visitante; null: a consulta não o procurou (nenhum definido). */
  withHeader: number | null;
  firstMs: number;
  lastMs: number;
  uaSample: string | null;
}

const LOGIN_SIGNAL_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH']);

/** Uma linha da consulta dos sinais; null se faltar o que a conferência usa. */
export function parseLoginSignalRow(row: readonly ResultField[]): LoginSignalRow | null {
  const fields = fieldsOf(row);
  const ip = parseIp(fields.get('ip')?.trim().toLowerCase() ?? '');
  const method = fields.get('method')?.trim().toUpperCase() ?? '';
  const route = fields.get('route');
  const requests = counter(fields.get('requests'));
  const firstMs = insightsTime(fields.get('first_at'));
  const lastMs = insightsTime(fields.get('last_at'));
  if (ip === null || !LOGIN_SIGNAL_METHODS.has(method)) return null;
  if (route === undefined || !route.startsWith('/') || requests === null || requests === 0) return null;
  if (firstMs === null || lastMs === null) return null;
  const agent = fields.get('agent');
  const header = fields.get('with_header');
  return {
    client: clientKeyOf(ip),
    ja4: ja4Of(fields.get('ja4')),
    method: method as LoginSignalRow['method'],
    route: route.slice(0, 200),
    agent: agent !== undefined && AGENT.test(agent) ? agent.toLowerCase() : null,
    requests,
    withHeader: header === undefined ? null : Math.min(requests, counter(header) ?? 0),
    firstMs: Math.min(firstMs, lastMs),
    lastMs: Math.max(firstMs, lastMs),
    uaSample: textOf(fields.get('ua_sample'), 200),
  };
}
