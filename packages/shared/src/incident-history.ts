import { z } from 'zod';
import { INCIDENT_NOTE_MAX, INCIDENT_STATUSES, incidentNoteText, type IncidentStatus } from './incidents.js';
import { type Author, authorSchema } from './protected-resources.js';

/**
 * Histórico do incidente (08/12/2026): o que aconteceu nele, quem fez e quando, com os comentários de quem trata.
 *
 * - **Gravado** (tabela `IncidentEvent`, só acrescenta): a confirmação, a mudança de status, a troca de responsável, os
 *   alertas que entraram ou saíram (à mão, ou pela triagem em massa, um evento por operação com os lotes somados), os
 *   comentários, a conclusão com a observação e a reabertura.
 * - **Do próprio incidente**: a orientação da Verax (o texto e quem registrou já ficam no incidente) e, no incidente de
 *   antes desta versão, a confirmação (quando e quem) e a conclusão (só quando: quem concluiu e a observação não existiam).
 *   Nada é inventado: o que não ficou registrado não aparece.
 * - **Comentário:** quem opera (`incidents:write`) comenta enquanto o incidente está aberto ou em análise; o resolvido
 *   não recebe comentário (reabra antes). Concluir pede a observação (`incidentUpdateSchema.note`).
 *
 * Diferença de versão: o incidente da lista e o detalhe não ganham campo, e nenhuma permissão é nova. O histórico tem
 * rotas próprias (`GET /v1/incidents/:id/history` e `POST /v1/incidents/:id/comments`); o painel novo com um nó de antes
 * recebe 404 nelas e mostra o aviso no lugar do histórico.
 */

export const INCIDENT_EVENT_KINDS = [
  'created',
  'status',
  'assigned',
  'findings_added',
  'findings_removed',
  'comment',
  'resolved',
  'reopened',
  'guidance',
] as const;
export type IncidentEventKind = (typeof INCIDENT_EVENT_KINDS)[number];

/** Os tipos gravados na tabela do histórico (o CHECK da migration). A orientação vem do próprio incidente. */
export const STORED_INCIDENT_EVENT_KINDS = [
  'created',
  'status',
  'assigned',
  'findings_added',
  'findings_removed',
  'comment',
  'resolved',
  'reopened',
] as const satisfies readonly IncidentEventKind[];
export type StoredIncidentEventKind = (typeof STORED_INCIDENT_EVENT_KINDS)[number];

/** Quantos eventos gravados o histórico devolve: os mais recentes. */
export const INCIDENT_HISTORY_MAX = 500;

export const INCIDENT_CHANGE_FIELDS = ['status', 'assignee'] as const;
export type IncidentChangeField = (typeof INCIDENT_CHANGE_FIELDS)[number];

/** Uma mudança registrada: o status pelo valor (`open`, `investigating`, `resolved`), o responsável pelo nome. */
export const incidentChangeSchema = z.strictObject({
  field: z.enum(INCIDENT_CHANGE_FIELDS),
  /** `null`: sem responsável. */
  from: z.string().max(200).nullable(),
  to: z.string().max(200).nullable(),
});
export type IncidentChange = z.infer<typeof incidentChangeSchema>;

export const incidentEventSchema = z.strictObject({
  /** O id do evento gravado; no que vem do próprio incidente, `tipo:id do incidente`. */
  id: z.string().min(1).max(80),
  kind: z.enum(INCIDENT_EVENT_KINDS),
  at: z.iso.datetime(),
  /** Quem fez; `null` quando não se sabe (o agrupamento automático de antes de 17/11/2026, a conclusão de antes). */
  actor: authorSchema.nullable(),
  changes: z.array(incidentChangeSchema).max(INCIDENT_CHANGE_FIELDS.length),
  /** O comentário, a observação da conclusão ou o texto da orientação. */
  note: z.string().max(INCIDENT_NOTE_MAX).nullable(),
  /** Quantos alertas: com que o incidente nasceu, ou que entraram ou saíram. */
  findingCount: z.number().int().min(0).nullable(),
  /** Pela triagem em massa (ou pelo desfazer dela). */
  bulk: z.boolean(),
  /** Reconstituído do incidente de antes do histórico: só o que ficou nele (na conclusão, sem quem e sem observação). */
  derived: z.boolean(),
});
export type IncidentEvent = z.infer<typeof incidentEventSchema>;

/** A conclusão vigente do incidente resolvido: quando, quem e a observação (`null` na de antes do histórico). */
export const incidentResolutionSchema = z.strictObject({
  at: z.iso.datetime(),
  by: authorSchema.nullable(),
  note: z.string().max(INCIDENT_NOTE_MAX).nullable(),
  /** Encerrado pelo desfazer de uma triagem em massa (o incidente ficou só com o alerta que o abriu). */
  bulk: z.boolean(),
});
export type IncidentResolution = z.infer<typeof incidentResolutionSchema>;

/** `GET /v1/incidents/:id/history`: do mais antigo ao mais recente. */
export const incidentHistorySchema = z.strictObject({
  // Os gravados e, no máximo, três do próprio incidente (confirmação, orientação e conclusão).
  items: z.array(incidentEventSchema).max(INCIDENT_HISTORY_MAX + 3),
  /** Havia mais eventos que o limite: os mais antigos ficaram de fora. */
  truncated: z.boolean(),
  /** Só no incidente resolvido. */
  resolution: incidentResolutionSchema.nullable(),
});
export type IncidentHistory = z.infer<typeof incidentHistorySchema>;

/** `POST /v1/incidents/:id/comments`: o comentário (devolve o evento gravado). */
export const incidentCommentCreateSchema = z.strictObject({ body: incidentNoteText });
export type IncidentCommentCreate = z.infer<typeof incidentCommentCreateSchema>;

/** O que o histórico lê do próprio incidente. */
export interface IncidentHistorySource {
  id: string;
  status: IncidentStatus;
  createdAt: string;
  /** Quem confirmou (`null`: agrupamento automático de antes de 17/11/2026, ou pessoa excluída). */
  createdBy: Author | null;
  resolvedAt: string | null;
  /** A orientação da Verax registrada, se houver. */
  guidance: { at: string; note: string; by: Author | null } | null;
}

const blank = (id: string, kind: IncidentEventKind, at: string): IncidentEvent => ({
  id: `${kind}:${id}`,
  kind,
  at,
  actor: null,
  changes: [],
  note: null,
  findingCount: null,
  bulk: false,
  derived: false,
});

/**
 * O histórico do incidente: os eventos gravados (`stored`, do mais antigo ao mais recente, já no limite) com o que vem do
 * próprio incidente, em ordem. Com `truncated`, os mais antigos ficaram de fora: a confirmação de antes do histórico não é
 * reconstituída, e a orientação mais antiga que a janela fica fora também.
 */
export function buildIncidentHistory(
  incident: IncidentHistorySource,
  stored: readonly IncidentEvent[],
  truncated: boolean,
): IncidentHistory {
  const items: IncidentEvent[] = [];
  const windowStart = truncated && stored.length > 0 ? Date.parse(stored[0]?.at ?? '') : -Infinity;
  if (!truncated && !stored.some((event) => event.kind === 'created')) {
    items.push({
      ...blank(incident.id, 'created', incident.createdAt),
      actor: incident.createdBy,
      derived: true,
    });
  }
  items.push(...stored);
  if (incident.guidance && Date.parse(incident.guidance.at) >= windowStart) {
    items.push({
      ...blank(incident.id, 'guidance', incident.guidance.at),
      actor: incident.guidance.by,
      note: incident.guidance.note,
    });
  }
  // A conclusão vigente: a última gravada depois da última reabertura. Sem ela, a de antes do histórico (só a data).
  const lastReopen = stored.findLastIndex((event) => event.kind === 'reopened');
  const resolvedStored = stored.slice(lastReopen + 1).some((event) => event.kind === 'resolved');
  if (incident.status === 'resolved' && incident.resolvedAt !== null && !resolvedStored && !truncated) {
    items.push({
      ...blank(incident.id, 'resolved', incident.resolvedAt),
      changes: [{ field: 'status', from: null, to: 'resolved' }],
      derived: true,
    });
  }
  // Pela hora; no mesmo instante, a confirmação vem antes de tudo e o resto fica na ordem em que entrou.
  const order = items
    .map((event, index) => ({ event, index, at: Date.parse(event.at) }))
    .sort(
      (a, b) =>
        a.at - b.at ||
        Number(b.event.kind === 'created') - Number(a.event.kind === 'created') ||
        a.index - b.index,
    )
    .map(({ event }) => event);
  const resolved =
    incident.status === 'resolved' ? order.findLast((event) => event.kind === 'resolved') : undefined;
  return {
    items: order,
    truncated,
    resolution: resolved
      ? { at: resolved.at, by: resolved.actor, note: resolved.note, bulk: resolved.bulk }
      : null,
  };
}

/** O status como o histórico grava (`incidentChangeSchema`): um dos de `INCIDENT_STATUSES`. */
export function isIncidentStatus(value: string | null): value is IncidentStatus {
  return value !== null && (INCIDENT_STATUSES as readonly string[]).includes(value);
}
