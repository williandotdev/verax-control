import { z } from 'zod';
import { FINDING_SEVERITIES, findingOriginSchema, findingSchema } from './findings.js';
import { withPagination } from './pagination.js';
import { authorSchema } from './protected-resources.js';

/**
 * Incidentes (T5.6 e T5.7; taxonomia de SOC, decisão do responsável de 17/11/2026): evento (o dado bruto) → alerta (o
 * achado, que uma pessoa valida e pode ser falso positivo) → incidente (ameaça confirmada). O incidente só nasce quando
 * alguém com `incidents:write` promove um ou mais alertas, e os alertas entram e saem dele pela API. A regra de
 * correlação (`apps/api/src/incidents/correlation.ts`) só sugere alertas relacionados; a nota de risco é calculada lá.
 * Aqui fica só o formato. O título e o resumo em português são montados no painel a partir destes dados.
 */

export const INCIDENT_STATUSES = ['open', 'investigating', 'resolved'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const CORRELATION_KINDS = ['user', 'key', 'ip', 'resource'] as const;
export type CorrelationKind = (typeof CORRELATION_KINDS)[number];

/** Chave de agrupamento no formato `tipo:valor`, como a API grava (ex.: `ip:192.0.2.1`). */
export const correlationKeySchema = z
  .string()
  .max(2100)
  .regex(/^(user|key|ip|resource):.+$/, { error: 'chave de agrupamento fora do formato' });

/** As chaves de agrupamento por tipo, na ordem em que vieram (`ip:192.0.2.1` → `{ ip: ['192.0.2.1'] }`). */
export function parseCorrelationKeys(keys: readonly string[]): Partial<Record<CorrelationKind, string[]>> {
  const parsed: Partial<Record<CorrelationKind, string[]>> = {};
  for (const key of keys) {
    const separator = key.indexOf(':');
    const kind = key.slice(0, separator) as CorrelationKind;
    (parsed[kind] ??= []).push(key.slice(separator + 1));
  }
  return parsed;
}

/**
 * Título curto do incidente, pelo elo mais forte do agrupamento (chave, usuário, IP e, por fim, recurso): o mesmo no
 * painel e na exportação em OCSF (que não tem o painel para montá-lo).
 */
export function incidentTitleOf(keys: readonly string[]): string {
  const parsed = parseCorrelationKeys(keys);
  const [key] = parsed.key ?? [];
  const [user] = parsed.user ?? [];
  const [ip] = parsed.ip ?? [];
  const [resource] = parsed.resource ?? [];
  if (key) return `Atividade suspeita com a chave de acesso ${key}`;
  if (user)
    return user === 'root' ? 'Atividade suspeita do usuário root' : `Atividade suspeita do usuário ${user}`;
  if (ip) return `Ataque a partir do IP ${ip}`;
  // A pessoa pode confirmar um alerta sem usuário, chave, IP nem recurso: o incidente fica sem elo.
  return resource ? `Atividade suspeita no recurso ${resource}` : 'Incidente confirmado';
}

export const incidentListQuerySchema = withPagination({
  status: z.enum(INCIDENT_STATUSES).optional(),
  severity: z.enum(FINDING_SEVERITIES).optional(),
  /** `true`: só os sem responsável (o atalho da Torre). */
  unassigned: z.enum(['true']).optional(),
});
export type IncidentListQuery = z.infer<typeof incidentListQuerySchema>;

export const incidentSchema = z.strictObject({
  id: z.uuid(),
  severity: z.enum(FINDING_SEVERITIES),
  status: z.enum(INCIDENT_STATUSES),
  /** Nota de risco de 0 a 100; a lista vem ordenada por ela, da maior para a menor. */
  riskScore: z.number().int().min(0).max(100),
  findingCount: z.number().int().min(1),
  firstSeenAt: z.iso.datetime(),
  lastSeenAt: z.iso.datetime(),
  /** Vazio quando nenhum alerta do incidente tem usuário, chave, IP ou recurso (a pessoa pode confirmar qualquer um). */
  keys: z.array(correlationKeySchema).max(200),
  /** Contas e, nos alertas das instâncias, agentes (`agent:<id>`) dos achados do incidente. */
  accounts: z.array(findingOriginSchema).min(1).max(50),
  resources: z.array(z.string().max(2048)).max(200),
  mitreTactics: z.array(z.string().max(100)).max(20),
  assignee: authorSchema.nullable(),
});
export type Incident = z.infer<typeof incidentSchema>;

export const incidentDetailSchema = incidentSchema.extend({
  mitreTechniques: z.array(z.string().max(20)).max(50),
  /** Quem confirmou o incidente; null nos do agrupamento automático de antes de 17/11/2026 (ou pessoa excluída). */
  createdBy: authorSchema.nullable(),
  /** Alertas do incidente, do mais antigo ao mais recente (a linha do tempo). */
  findings: z.array(findingSchema).min(1).max(500),
});
export type IncidentDetail = z.infer<typeof incidentDetailSchema>;

/** Tamanho do comentário e da observação da conclusão do incidente (08/12/2026). */
export const INCIDENT_NOTE_MAX = 2000;

const hasControlChar = (value: string) =>
  [...value].some((char) => {
    const code = char.charCodeAt(0);
    return (code < 32 && char !== '\n' && char !== '\t') || code === 127;
  });

/** Texto livre do incidente: aceita quebra de linha e tabulação, nenhum outro caractere de controle. Pode vir vazio. */
const incidentText = z
  .string()
  .trim()
  .max(INCIDENT_NOTE_MAX)
  .refine((value) => !hasControlChar(value), { error: 'caractere de controle não é permitido' });

/** O comentário de quem trata o incidente: texto livre, não vazio. */
export const incidentNoteText = incidentText.refine((value) => value.length > 0, {
  error: 'escreva o texto',
});

/** Código (400) da conclusão sem a observação, para o painel explicar. */
export const RESOLUTION_NOTE_REQUIRED_CODE = 'RESOLUTION_NOTE_REQUIRED';

/**
 * Mudar status e responsável (T5.7). `assigneeId: null` tira o responsável.
 *
 * Concluir (status `resolved`) pede a observação (`note`, 08/12/2026): o que foi feito e por que o incidente pode ser
 * encerrado. A API recusa a conclusão sem ela, ou só com espaços (400, `RESOLUTION_NOTE_REQUIRED`); a observação fica no
 * histórico do incidente. Opcional no schema pelo mesmo motivo do motivo de fechamento do alerta: um nó de antes recusa o
 * campo (o pedido é estrito), e quem decide se ele falta é a API. Ela só acompanha o status `resolved`.
 */
export const incidentUpdateSchema = z
  .strictObject({
    status: z.enum(INCIDENT_STATUSES).optional(),
    assigneeId: z.string().min(1).max(64).nullable().optional(),
    note: incidentText.optional(),
  })
  .refine((update) => Object.keys(update).length > 0, { error: 'informe ao menos um campo' })
  .refine((update) => update.note === undefined || update.status === 'resolved', {
    error: 'a observação acompanha só a conclusão (status resolvido)',
    path: ['note'],
  });
export type IncidentUpdate = z.infer<typeof incidentUpdateSchema>;

/** Quem pode ser responsável por um incidente do cliente da sessão. */
export const incidentAssigneesSchema = z.strictObject({ items: z.array(authorSchema).max(500) });

/** Quantos alertas cabem num pedido de promover ou anexar. */
export const MAX_INCIDENT_FINDINGS_PER_REQUEST = 50;

const findingIdsSchema = z
  .array(z.uuid())
  .min(1)
  .max(MAX_INCIDENT_FINDINGS_PER_REQUEST)
  .refine((ids) => new Set(ids).size === ids.length, { error: 'alerta repetido na lista' });

/**
 * Promover alertas a um incidente novo (`POST /v1/incidents`): alertas do cliente da sessão que não estão em nenhum
 * incidente e, opcional, o responsável.
 */
export const incidentCreateSchema = z.strictObject({
  findingIds: findingIdsSchema,
  assigneeId: z.string().min(1).max(64).nullable().optional(),
});
export type IncidentCreate = z.infer<typeof incidentCreateSchema>;

/** Anexar alertas a um incidente que não está resolvido (`POST /v1/incidents/:id/findings`). */
export const incidentAttachSchema = z.strictObject({ findingIds: findingIdsSchema });
export type IncidentAttach = z.infer<typeof incidentAttachSchema>;
