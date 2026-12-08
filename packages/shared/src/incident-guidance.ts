import { z } from 'zod';
import { addBusinessHours, businessMsBetween } from './business-hours.js';
import { incidentSchema } from './incidents.js';
import type { Permission } from './permissions.js';
import { authorSchema } from './protected-resources.js';

/**
 * Prazo de orientação do incidente crítico (playbook comercial: "Incidente crítico: orientação de um especialista em até
 * 4 horas úteis"; 08/12/2026).
 *
 * - O relógio começa quando o incidente fica crítico pela primeira vez: confirmado já crítico ou elevado a crítico por
 *   um alerta novo. O prazo é o instante em que se completam 4 horas úteis (`business-hours.ts`) e fica gravado.
 * - Ele para quando a equipe da Verax registra a orientação ao cliente ("Registrar orientação"): um texto curto, que o
 *   cliente vê no incidente e que entra na trilha de auditoria. Uma vez só por incidente.
 * - O prazo não some se a severidade baixar depois, nem se o incidente for resolvido: a orientação continua devida e o
 *   que aconteceu entra na conta do período. A fila "aguardando orientação" mostra só os que não estão resolvidos.
 * - Os incidentes que ficaram críticos antes desta versão não têm prazo (o relógio não é retroativo).
 *
 * Diferença de versão (`web-logs-skew.test.ts`): nenhuma resposta de antes ganha campo e nenhuma permissão é nova. O
 * prazo tem rotas próprias (`/v1/incidents/guidance...` e `/v1/incidents/:id/guidance`); o painel novo com um nó de antes
 * recebe a recusa dessas rotas e só não mostra o prazo.
 */

/**
 * Quem registra a orientação: a equipe da Verax. Sem permissão nova na matriz (o painel de antes recusaria o `GET /v1/me`
 * inteiro): vale a do cadastro de clientes, que só a Verax tem.
 */
export const GUIDANCE_PERMISSION = 'tenants:write' satisfies Permission;

/** Horas úteis até a orientação. */
export const GUIDANCE_BUSINESS_HOURS = 4;
/** Faltando isto (em horas úteis) ou menos, o prazo "vence em breve". */
export const GUIDANCE_WARNING_BUSINESS_HOURS = 1;
/** Tamanho da orientação registrada. */
export const GUIDANCE_NOTE_MAX = 1000;

/** O prazo de um incidente que ficou crítico em `startedAt`. */
export function guidanceDueAt(startedAt: Date): Date {
  return addBusinessHours(startedAt, GUIDANCE_BUSINESS_HOURS);
}

/** O prazo como a lista mostra: quando começou, até quando e quando foi cumprido (`null`: ainda não). */
export const incidentGuidanceSchema = z.strictObject({
  startedAt: z.iso.datetime(),
  dueAt: z.iso.datetime(),
  doneAt: z.iso.datetime().nullable(),
});
export type IncidentGuidance = z.infer<typeof incidentGuidanceSchema>;

/**
 * O prazo de um incidente como as rotas devolvem: o incidente, o prazo, o texto da orientação e quem a registrou (pessoa
 * excluída: `null`). O cliente lê tudo isso.
 */
export const incidentGuidanceItemSchema = incidentGuidanceSchema.extend({
  incidentId: z.uuid(),
  note: z.string().max(GUIDANCE_NOTE_MAX).nullable(),
  by: authorSchema.nullable(),
});
export type IncidentGuidanceItem = z.infer<typeof incidentGuidanceItemSchema>;

/** Quantos incidentes cabem num pedido de prazos (uma página da lista). */
export const MAX_GUIDANCE_IDS = 100;

/** Os prazos dos incidentes dados (`GET /v1/incidents/guidance?ids=a,b`): só os que têm prazo vêm na resposta. */
export const incidentGuidanceListQuerySchema = z.strictObject({
  ids: z
    .string()
    .max(MAX_GUIDANCE_IDS * 37)
    .transform((value) => value.split(','))
    .pipe(z.array(z.uuid()).min(1).max(MAX_GUIDANCE_IDS)),
});
export type IncidentGuidanceListQuery = z.infer<typeof incidentGuidanceListQuerySchema>;

export const incidentGuidanceListSchema = z.strictObject({
  items: z.array(incidentGuidanceItemSchema).max(MAX_GUIDANCE_IDS),
});
export type IncidentGuidanceList = z.infer<typeof incidentGuidanceListSchema>;

/**
 * Os críticos aguardando a orientação (`GET /v1/incidents/guidance/awaiting`, a fila da Verax): com prazo, sem orientação
 * e não resolvidos, do prazo mais próximo ao mais distante, até 100; `total` conta todos.
 */
export const awaitingGuidanceSchema = z.strictObject({
  items: z
    .array(z.strictObject({ incident: incidentSchema, guidance: incidentGuidanceItemSchema }))
    .max(MAX_GUIDANCE_IDS),
  total: z.number().int().min(0),
});
export type AwaitingGuidance = z.infer<typeof awaitingGuidanceSchema>;

/** "Registrar orientação" (`POST /v1/incidents/:id/guidance`). */
export const incidentGuidanceCreateSchema = z.strictObject({
  note: z
    .string()
    .trim()
    .min(1, { error: 'escreva a orientação' })
    .max(GUIDANCE_NOTE_MAX, { error: `até ${GUIDANCE_NOTE_MAX} caracteres` }),
});
export type IncidentGuidanceCreate = z.infer<typeof incidentGuidanceCreateSchema>;

/**
 * O estado do prazo agora:
 * - `pending`: aguardando, com mais de 1 hora útil pela frente;
 * - `due_soon`: aguardando, com 1 hora útil ou menos;
 * - `overdue`: aguardando, prazo vencido;
 * - `met`: orientação registrada até o prazo;
 * - `late`: orientação registrada depois do prazo.
 */
export const GUIDANCE_STATES = ['pending', 'due_soon', 'overdue', 'met', 'late'] as const;
export type GuidanceState = (typeof GUIDANCE_STATES)[number];

export interface GuidanceStatus {
  state: GuidanceState;
  /** Tempo útil que falta (aguardando) ou que passou do prazo (vencido ou registrado com atraso), em ms. */
  businessMs: number;
  /** Tempo útil do início do relógio até a orientação (só com ela registrada), em ms. */
  tookBusinessMs: number | null;
}

export function guidanceStatusOf(guidance: IncidentGuidance, now: Date): GuidanceStatus {
  const startedAt = new Date(guidance.startedAt);
  const dueAt = new Date(guidance.dueAt);
  if (guidance.doneAt !== null) {
    const doneAt = new Date(guidance.doneAt);
    const took = businessMsBetween(startedAt, doneAt);
    return doneAt.getTime() <= dueAt.getTime()
      ? { state: 'met', businessMs: 0, tookBusinessMs: took }
      : { state: 'late', businessMs: businessMsBetween(dueAt, doneAt), tookBusinessMs: took };
  }
  if (now.getTime() > dueAt.getTime()) {
    return { state: 'overdue', businessMs: businessMsBetween(dueAt, now), tookBusinessMs: null };
  }
  const left = businessMsBetween(now, dueAt);
  return {
    state: left <= GUIDANCE_WARNING_BUSINESS_HOURS * 3_600_000 ? 'due_soon' : 'pending',
    businessMs: left,
    tookBusinessMs: null,
  };
}

/**
 * Prazo dos críticos no período (para o relatório executivo): os incidentes cujo relógio começou no período.
 * - `met`: orientação registrada até o prazo;
 * - `late`: registrada depois do prazo, ou ainda sem registro com o prazo vencido;
 * - `open`: sem registro e com o prazo ainda correndo;
 * - `averageBusinessMs`: média do tempo útil até a orientação, entre os que a têm (`null` sem nenhum).
 */
export const criticalGuidanceSummarySchema = z.strictObject({
  from: z.iso.datetime(),
  to: z.iso.datetime(),
  total: z.number().int().min(0),
  met: z.number().int().min(0),
  late: z.number().int().min(0),
  open: z.number().int().min(0),
  averageBusinessMs: z.number().int().min(0).nullable(),
});
export type CriticalGuidanceSummary = z.infer<typeof criticalGuidanceSummarySchema>;

/** O período pedido (`GET /v1/incidents/guidance-summary?from=&to=`): até 400 dias, `from` antes de `to`. */
export const criticalGuidanceSummaryQuerySchema = z
  .strictObject({ from: z.iso.datetime(), to: z.iso.datetime() })
  .refine(({ from, to }) => Date.parse(from) < Date.parse(to), { error: 'o início vem antes do fim' })
  .refine(({ from, to }) => Date.parse(to) - Date.parse(from) <= 400 * 86_400_000, {
    error: 'período de até 400 dias',
  });
export type CriticalGuidanceSummaryQuery = z.infer<typeof criticalGuidanceSummaryQuerySchema>;

/** A conta do período a partir dos prazos (os que começaram nele). Pura: a API e a demonstração usam a mesma. */
export function summarizeCriticalGuidance(
  rows: readonly IncidentGuidance[],
  period: { from: string; to: string },
  now: Date,
): CriticalGuidanceSummary {
  let met = 0;
  let late = 0;
  let open = 0;
  let took = 0;
  let done = 0;
  for (const row of rows) {
    const status = guidanceStatusOf(row, now);
    if (status.state === 'met') met += 1;
    else if (status.state === 'late' || status.state === 'overdue') late += 1;
    else open += 1;
    if (status.tookBusinessMs !== null) {
      took += status.tookBusinessMs;
      done += 1;
    }
  }
  return {
    from: period.from,
    to: period.to,
    total: rows.length,
    met,
    late,
    open,
    averageBusinessMs: done === 0 ? null : Math.round(took / done),
  };
}
