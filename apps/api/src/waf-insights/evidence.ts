import { findingWafEvidenceSchema } from '@verax/shared';
import { z } from 'zod';
import { isMaskedPath } from '../weblogs/path.js';
import { PROBE_FAMILIES } from '../weblogs/probes.js';
import { isUaSample, sampleUserAgent, UA_FAMILIES } from '../weblogs/user-agent.js';
import { routeInfo, type WafHit } from './detections.js';
import { WAF_ACTIONS } from './rows.js';

/**
 * A evidência de um achado do log do WAF (versão 2 do `FindingEvidence`): o que fica no lugar da linha de log, que nunca
 * sai da conta do cliente. O schema do painel (`@verax/shared`, aberto nos códigos) com os códigos fechados deste nó: é a
 * última barreira antes de gravar. A amostra que não passa sai; o resto que não passa é defeito nosso, e lança.
 */
export const WAF_EVIDENCE_VERSION = 2;
export const MAX_WAF_EVIDENCE_ROUTES = 10;
export const MAX_WAF_EVIDENCE_SAMPLES = 5;
export const MAX_WAF_EVIDENCE_POINTERS = 5;

/** O que o leitor precisa saber para não ler a contagem como exata, ou o achado como certeza. */
export const WAF_EVIDENCE_NOTES = [
  /** A consulta chegou ao teto de linhas: as contagens são piso. */
  'counts_are_floor',
  /** Endereços somados de várias linhas (o mesmo endereço pode contar mais de uma vez). */
  'clients_summed',
  /** Cliente de script ou biblioteca HTTP (pelo User-Agent, que quem pede escolhe). */
  'script_client',
  /** Biblioteca HTTP de app móvel (okhttp, Dart) com impressão nova: o app novo, ou quem o imita. */
  'mobile_app_library',
  /** Um caminho de segredo (`.env`, `.git`, chaves, dumps) foi liberado pelo WAF. */
  'secret_path_allowed',
  /** Requisições até 1,5 vez os endereços: um endereço por requisição (proxies residenciais, botnet). */
  'one_client_per_request',
  /** Muitos User-Agents na mesma impressão: o cliente troca de User-Agent. */
  'many_user_agents',
  /** A impressão já é estabelecida no cliente: os limites valeram três vezes. */
  'ja4_established',
  /** A impressão é nova para o cliente (nunca vista, de menos de um dia, ou sumida há 7 dias). */
  'ja4_new_for_tenant',
  /** Identificadores diferentes na mesma rota, quase um por requisição. */
  'identifiers_enumerated',
  /** De mais de três endereços. */
  'distributed',
  /** A regra gerenciada casou, mas está em contagem: a requisição passou. */
  'counted_not_blocked',
  /** A impressão está numa lista de IOCs do cliente. */
  'ioc_list',
] as const;
export type WafEvidenceNote = (typeof WAF_EVIDENCE_NOTES)[number];

const ROUTE_KINDS = ['probe', 'admin', 'auth', 'sensitive', 'static', 'root', 'api', 'page'] as const;
const masked = z.string().refine(isMaskedPath);

export const wafEvidenceSchema = findingWafEvidenceSchema.extend({
  route: masked.nullable(),
  routeKind: z.enum(ROUTE_KINDS).nullable(),
  probeFamilies: z.array(z.enum(PROBE_FAMILIES)).max(PROBE_FAMILIES.length),
  routes: z
    .array(
      z.strictObject({
        path: masked,
        action: z.enum(WAF_ACTIONS),
        requests: findingWafEvidenceSchema.shape.counters.shape.requests,
        clients: findingWafEvidenceSchema.shape.counters.shape.clients,
      }),
    )
    .max(MAX_WAF_EVIDENCE_ROUTES),
  userAgents: z.strictObject({
    families: z.array(z.enum(UA_FAMILIES)).max(UA_FAMILIES.length),
    sample: z.string().refine(isUaSample).nullable(),
  }),
  samples: z
    .array(
      z.strictObject({
        at: z.iso.datetime(),
        client: findingWafEvidenceSchema.shape.client,
        path: masked,
        action: z.enum(WAF_ACTIONS),
      }),
    )
    .max(MAX_WAF_EVIDENCE_SAMPLES),
  pointers: findingWafEvidenceSchema.shape.pointers.max(MAX_WAF_EVIDENCE_POINTERS),
  notes: z.array(z.enum(WAF_EVIDENCE_NOTES)).max(WAF_EVIDENCE_NOTES.length),
});
export type WafEvidence = z.infer<typeof wafEvidenceSchema>;

const iso = (ms: number): string => new Date(ms).toISOString();
const minuteOf = (ms: number): string => iso(Math.floor(ms / 60_000) * 60_000);

export interface WafEvidenceContext {
  logGroup: string;
  window: { fromMs: number; toMs: number };
  scannedBytes: number;
  learning: boolean;
}

/** A evidência de uma detecção, selada. */
export function wafEvidenceOf(hit: WafHit, context: WafEvidenceContext): WafEvidence {
  const routes = hit.rows.slice(0, MAX_WAF_EVIDENCE_ROUTES * 2).flatMap((row) => {
    const path = routeMasked(row.route);
    return path === null ? [] : [{ path, action: row.action, requests: row.requests, clients: row.clients }];
  });
  const samples = hit.rows.slice(0, MAX_WAF_EVIDENCE_SAMPLES).flatMap((row) => {
    const path = routeMasked(row.route);
    return path === null
      ? []
      : [{ at: iso(row.lastMs), client: row.clients === 1 ? row.ipSample : null, path, action: row.action }];
  });
  const pointers = new Map<string, { logGroup: string; minute: string }>();
  for (const row of hit.rows.length > 0 ? hit.rows : [{ lastMs: hit.lastMs }]) {
    const minute = minuteOf(row.lastMs);
    pointers.set(minute, { logGroup: context.logGroup, minute });
    if (pointers.size >= MAX_WAF_EVIDENCE_POINTERS) break;
  }
  const notes = [...hit.notes].filter((note): note is WafEvidenceNote =>
    (WAF_EVIDENCE_NOTES as readonly string[]).includes(note),
  );
  return sealWafEvidence({
    version: WAF_EVIDENCE_VERSION,
    ruleId: hit.rule,
    windowFrom: iso(context.window.fromMs),
    windowTo: iso(context.window.toMs),
    firstSeenAt: iso(hit.firstMs),
    lastSeenAt: iso(hit.lastMs),
    logGroup: context.logGroup,
    ja4: hit.ja4,
    client: hit.client,
    route: hit.route?.masked ?? null,
    routeKind: hit.route?.kind ?? null,
    managedRule: hit.managed,
    counters: hit.counters,
    probeFamilies: hit.probeFamilies,
    routes: routes.slice(0, MAX_WAF_EVIDENCE_ROUTES),
    userAgents: {
      families: hit.families,
      sample: hit.uaSample === null ? null : sampleUserAgent(hit.uaSample),
    },
    baseline: { ja4SeenHours: hit.ja4SeenHours, learning: context.learning },
    samples,
    pointers: [...pointers.values()],
    scannedBytes: Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, Math.round(context.scannedBytes))),
    truncated: hit.notes.has('counts_are_floor'),
    notes,
  });
}

/** A rota da consulta (o identificador já trocado por `0`) pela máscara do nó: o que sobrar de dado pessoal sai aqui. */
function routeMasked(route: string): string | null {
  if (!route.startsWith('/')) return null;
  const { masked: path } = routeInfo(route);
  return isMaskedPath(path) ? path : null;
}

/**
 * Evidência pronta para gravar: o item de lista que não passa no schema sai (a rota, a amostra, o ponteiro, a amostra do
 * User-Agent); o resto que não passa lança.
 */
export function sealWafEvidence(draft: WafEvidence): WafEvidence {
  const shape = wafEvidenceSchema.shape;
  return wafEvidenceSchema.parse({
    ...draft,
    routes: draft.routes.filter((item) => shape.routes.element.safeParse(item).success),
    samples: draft.samples.filter((item) => shape.samples.element.safeParse(item).success),
    pointers: draft.pointers.filter((item) => shape.pointers.element.safeParse(item).success),
    userAgents: {
      families: draft.userAgents.families,
      sample: shape.userAgents.shape.sample.safeParse(draft.userAgents.sample).success
        ? draft.userAgents.sample
        : null,
    },
  });
}
