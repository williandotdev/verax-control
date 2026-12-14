import { z } from 'zod';
import { CASE_QUEUES } from './cases.js';
import {
  aiLine,
  aiText,
  DETECTION_AI_ERROR_CODES,
  DETECTION_AI_STOP_REASONS,
  detectionAiChatBodySchema,
} from './detection-ai.js';
import { CLOSE_REASONS_BY_STATUS } from './finding-triage.js';
import { type CloseReason, closeReasonSchema, FINDING_SEVERITIES, FINDING_SOURCES } from './findings.js';
import { INCIDENT_STATUSES } from './incidents.js';
import { MAX_TRIAGE_CASES } from './triage-operations.js';

/**
 * Triagem com IA na tela Casos (docs/ARQUITETURA.md, "Triagem com IA nos casos"): a IA lê os casos ativos e os incidentes
 * abertos do cliente, liga os que parecem o mesmo fato e sugere o que fazer, com cartões de ação (encerrar, pôr em análise,
 * abrir um incidente com eles, anexar a um incidente aberto). O caminho é o mesmo da conversa nos casos de uso
 * (`detection-ai.ts`): a sessão e o token da IA, o limite do mês e a chave no plano de controle; o que muda é o contexto,
 * as ferramentas e os eventos.
 *
 * A IA **só propõe**. Cada proposta vira um cartão com "Aplicar", que abre a confirmação da triagem em massa
 * (`POST /v1/triage-operations`) já preenchida; quem confirma é a pessoa, com os papéis, a auditoria e o desfazer de sempre.
 *
 * A IA não vê o id dos casos: cada caso e cada incidente vai com uma referência curta (`c` ou `i` e o fim do id), que o nó
 * troca de volta pelo id antes de mostrar a proposta. A referência é estável enquanto o caso existe (a conversa pode
 * continuar com o caso citado numa resposta anterior). Nada aqui leva log bruto: o resumo de cada caso (o título do
 * dicionário, as partes da chave, as contagens, as datas e o começo das amostras que a lista já mostra), cada um com teto.
 */

/** A rota do plano de controle (cp-public), com o token da IA, como a conversa. */
export const TRIAGE_AI_CHAT_PATH = '/v1/node-ai/triage' as const;
/** A rota do servidor do cliente que o painel chama (o nó de antes responde 404). */
export const TRIAGE_AI_PANEL_PATH = '/v1/detection-ai/triage' as const;
/**
 * Se a barra aparece (`detectionAiStatusSchema`; `canImplement` é poder aplicar as propostas). Só de quem faz triagem:
 * cada análise gasta do limite do mês da IA do cliente, e só quem trata aproveita as sugestões.
 */
export const TRIAGE_AI_STATUS_PATH = '/v1/detection-ai/triage/status' as const;
/** O pedido ao plano de controle: até 150 casos de ~1 kB e a conversa. */
export const TRIAGE_AI_MAX_REQUEST_BYTES = 256 * 1024;

export const TRIAGE_AI_CONTEXT_LIMITS = {
  cases: 150,
  incidents: 30,
  keyParts: 6,
  keyValue: 120,
  /** O começo de cada amostra (contas, atores, IPs, recursos), como a lista mostra. */
  previews: 3,
  previewValue: 120,
  tactics: 6,
  incidentKeys: 6,
} as const;
/** As referências que vão juntas num evento `refs` (o painel junta todos). */
export const TRIAGE_AI_REFS_PER_EVENT = 50;

/** `c` ou `i` e de 6 a 12 dígitos hexadecimais do fim do id (mais longo só quando dois casos colidem). */
export const TRIAGE_CASE_REF_PATTERN = /^c[0-9a-f]{6,12}$/;
export const TRIAGE_INCIDENT_REF_PATTERN = /^i[0-9a-f]{6,12}$/;
const caseRef = z.string().regex(TRIAGE_CASE_REF_PATTERN, { error: 'referência de caso inválida' });
const incidentRef = z
  .string()
  .regex(TRIAGE_INCIDENT_REF_PATTERN, { error: 'referência de incidente inválida' });

/**
 * As referências de uma lista de ids (`c` + o fim do id): 6 dígitos, e mais quando dois ids da lista terminam igual. A
 * mesma lista dá sempre as mesmas referências, e um id que entra ou sai só muda as dos que colidiam com ele.
 */
export function triageRefs(prefix: 'c' | 'i', ids: readonly string[]): Map<string, string> {
  const hexOf = (id: string) => id.toLowerCase().replaceAll('-', '');
  const refs = new Map<string, string>();
  for (const length of [6, 8, 10, 12]) {
    const pending = ids.filter((id) => !refs.has(id));
    if (pending.length === 0) break;
    const counts = new Map<string, number>();
    for (const id of ids) {
      const tail = hexOf(id).slice(-length);
      counts.set(tail, (counts.get(tail) ?? 0) + 1);
    }
    for (const id of pending) {
      const tail = hexOf(id).slice(-length);
      if (counts.get(tail) === 1 || length === 12) refs.set(id, `${prefix}${tail}`);
    }
  }
  return refs;
}

const instant = z.iso.datetime();
const count = z.int().min(0).max(100_000_000);
const severityCounts = z.strictObject({ critical: count, high: count, medium: count, low: count });
const previews = z
  .array(aiText(TRIAGE_AI_CONTEXT_LIMITS.previewValue))
  .max(TRIAGE_AI_CONTEXT_LIMITS.previews);

// --- o contexto ----------------------------------------------------------------------------------------------------

/** Um caso ativo, resumido (o mesmo que a lista mostra, com teto em tudo). */
export const triageAiCaseSchema = z.strictObject({
  ref: caseRef,
  queue: z.enum(CASE_QUEUES),
  /** A família da chave (`console-login`, `alb-login`...). */
  family: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/),
  /** Do dicionário da API (nunca texto do evento). */
  title: aiLine(200),
  /** O que os alertas do caso têm em comum; o valor pode ter vindo do evento. */
  keyParts: z
    .array(
      z.strictObject({
        name: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,31}$/),
        value: aiText(TRIAGE_AI_CONTEXT_LIMITS.keyValue),
      }),
    )
    .max(TRIAGE_AI_CONTEXT_LIMITS.keyParts),
  sources: z.array(z.enum(FINDING_SOURCES)).max(FINDING_SOURCES.length),
  /** A pior severidade entre os pendentes. */
  severity: z.enum(FINDING_SEVERITIES).nullable(),
  /** Toca a lista de proteção do cliente (um usuário, IP ou recurso marcado como sensível). */
  protected: z.boolean(),
  /** Os alertas pendentes (fora de incidente, novos ou em análise), por severidade. */
  pending: severityCounts,
  /** Dos pendentes, os que já estão em análise. */
  investigating: count,
  /** Todos os alertas do caso, e os que estão em incidente. */
  total: count,
  inIncident: count,
  /** Quantas vezes a chave já voltou, e quantas delas depois de tratada. */
  recurrence: count,
  recurrenceTreated: count,
  firstSeenAt: instant,
  lastSeenAt: instant,
  /** Selado (não recebe alerta novo: o seguinte da chave abre outro caso). */
  sealed: z.boolean(),
  accounts: previews,
  actors: previews,
  ips: previews,
  resources: previews,
  mitreTactics: z.array(aiLine(60)).max(TRIAGE_AI_CONTEXT_LIMITS.tactics),
});
export type TriageAiCase = z.infer<typeof triageAiCaseSchema>;

/** Um incidente aberto ou em análise (para a IA propor anexar a ele). */
export const triageAiIncidentSchema = z.strictObject({
  ref: incidentRef,
  severity: z.enum(FINDING_SEVERITIES),
  status: z.enum(INCIDENT_STATUSES),
  alerts: count,
  firstSeenAt: instant,
  lastSeenAt: instant,
  /** O que liga os alertas do incidente (usuário, chave, IP ou recurso), no formato `tipo:valor`. */
  keys: z.array(aiText(TRIAGE_AI_CONTEXT_LIMITS.keyValue)).max(TRIAGE_AI_CONTEXT_LIMITS.incidentKeys),
  mitreTactics: z.array(aiLine(60)).max(TRIAGE_AI_CONTEXT_LIMITS.tactics),
});
export type TriageAiIncident = z.infer<typeof triageAiIncidentSchema>;

export const triageAiContextSchema = z
  .strictObject({
    generatedAt: instant,
    /** Quantos casos ativos o cliente tem (pode ser mais que os que vão, os de maior prioridade). */
    activeCases: count,
    cases: z.array(triageAiCaseSchema).max(TRIAGE_AI_CONTEXT_LIMITS.cases),
    incidents: z.array(triageAiIncidentSchema).max(TRIAGE_AI_CONTEXT_LIMITS.incidents),
  })
  .refine((context) => new Set(context.cases.map((item) => item.ref)).size === context.cases.length, {
    error: 'referência de caso repetida',
  })
  .refine((context) => new Set(context.incidents.map((item) => item.ref)).size === context.incidents.length, {
    error: 'referência de incidente repetida',
  });
export type TriageAiContext = z.infer<typeof triageAiContextSchema>;

/** O que o servidor do cliente manda ao plano de controle: a conversa (a mesma da barra) e o contexto dos casos. */
export const triageAiRequestSchema = z.strictObject({
  messages: detectionAiChatBodySchema.shape.messages,
  context: triageAiContextSchema,
});
export type TriageAiRequest = z.infer<typeof triageAiRequestSchema>;

// --- as propostas --------------------------------------------------------------------------------------------------

/** As ações que a IA pode propor: as mesmas da triagem em massa. */
export const TRIAGE_AI_ACTIONS = ['investigating', 'legitimate', 'resolved', 'promote', 'attach'] as const;
export type TriageAiAction = (typeof TRIAGE_AI_ACTIONS)[number];

const rationale = aiText(1200).trim().min(1);

function uniqueRefs<T extends z.ZodType<string>>(ref: T) {
  return z
    .array(ref)
    .min(1)
    .max(MAX_TRIAGE_CASES)
    .refine((refs) => new Set(refs).size === refs.length, { error: 'caso repetido na proposta' });
}

/** O motivo de fechamento cabe na ação: só nas que fecham, e um dos que a ação aceita. */
export function triageAiReasonFits(action: TriageAiAction, closeReason: CloseReason | null): boolean {
  if (action === 'legitimate' || action === 'resolved') {
    return closeReason !== null && CLOSE_REASONS_BY_STATUS[action].includes(closeReason);
  }
  return closeReason === null;
}

const proposalRules = <T extends { action: TriageAiAction; closeReason: CloseReason | null }>(
  schema: z.ZodType<T>,
  incidentOf: (value: T) => unknown,
) =>
  schema
    .refine((value) => triageAiReasonFits(value.action, value.closeReason), {
      error: 'o motivo não cabe na ação',
      path: ['closeReason'],
    })
    .refine((value) => (value.action === 'attach') === (incidentOf(value) !== null), {
      error: 'só anexar leva o incidente',
      path: ['incident'],
    });

/** A proposta como a IA faz (com as referências), conferida no plano de controle e de novo no nó. */
export const triageAiProposalSchema = proposalRules(
  z.strictObject({
    action: z.enum(TRIAGE_AI_ACTIONS),
    caseRefs: uniqueRefs(caseRef),
    closeReason: closeReasonSchema.nullable(),
    incidentRef: incidentRef.nullable(),
    rationale,
  }),
  (value) => value.incidentRef,
);
export type TriageAiProposal = z.infer<typeof triageAiProposalSchema>;

/** Um caso de uma proposta, como o painel mostra e manda à triagem em massa (o nó leu agora). */
export const triageAiShownCaseSchema = z.strictObject({
  id: z.uuid(),
  ref: caseRef,
  title: aiLine(200),
  severity: z.enum(FINDING_SEVERITIES).nullable(),
  pending: severityCounts,
  investigating: count,
  protected: z.boolean(),
});
export type TriageAiShownCase = z.infer<typeof triageAiShownCaseSchema>;

/** A proposta como vai ao painel: as referências trocadas pelos casos e pelo incidente deste nó. */
export const triageAiShownProposalSchema = proposalRules(
  z.strictObject({
    action: z.enum(TRIAGE_AI_ACTIONS),
    cases: z
      .array(triageAiShownCaseSchema)
      .min(1)
      .max(MAX_TRIAGE_CASES)
      .refine((cases) => new Set(cases.map((item) => item.id)).size === cases.length, {
        error: 'caso repetido na proposta',
      }),
    closeReason: closeReasonSchema.nullable(),
    incident: z.strictObject({ id: z.uuid(), ref: incidentRef }).nullable(),
    rationale,
  }),
  (value) => value.incident,
);
export type TriageAiShownProposal = z.infer<typeof triageAiShownProposalSchema>;

/** A proposta fecha os alertas (legítimo ou resolvido)? */
export const triageAiCloses = (action: TriageAiAction): action is 'legitimate' | 'resolved' =>
  action === 'legitimate' || action === 'resolved';

// --- os eventos (NDJSON) -------------------------------------------------------------------------------------------

const textEvent = z.strictObject({ type: z.literal('text'), text: z.string().min(1).max(8000) });
const rejectedEvent = z.strictObject({ type: z.literal('proposal_rejected') });
const doneEvent = z.strictObject({
  type: z.literal('done'),
  stopReason: z.enum(DETECTION_AI_STOP_REASONS),
  limitReached: z.boolean(),
});
const errorEvent = z.strictObject({ type: z.literal('error'), code: z.enum(DETECTION_AI_ERROR_CODES) });
const proposalId = z.string().regex(/^p[0-9]{1,2}$/);

/** Do plano de controle ao servidor do cliente: as propostas com as referências. */
export const triageAiEventSchema = z.discriminatedUnion('type', [
  textEvent,
  z.strictObject({ type: z.literal('proposal'), id: proposalId, proposal: triageAiProposalSchema }),
  rejectedEvent,
  doneEvent,
  errorEvent,
]);
export type TriageAiEvent = z.infer<typeof triageAiEventSchema>;

/**
 * Do servidor do cliente ao painel: antes do texto, as referências do contexto (em partes de até 50), para o painel
 * trocar `[c1a2b3c]` no texto da IA por um link para o caso; depois o texto, as propostas já com os casos, e o fim.
 */
export const triageAiPanelEventSchema = z.discriminatedUnion('type', [
  z.strictObject({
    type: z.literal('refs'),
    cases: z
      .array(z.strictObject({ ref: caseRef, id: z.uuid(), title: aiLine(200) }))
      .max(TRIAGE_AI_REFS_PER_EVENT),
    incidents: z.array(z.strictObject({ ref: incidentRef, id: z.uuid() })).max(TRIAGE_AI_REFS_PER_EVENT),
  }),
  textEvent,
  z.strictObject({ type: z.literal('proposal'), id: proposalId, proposal: triageAiShownProposalSchema }),
  rejectedEvent,
  doneEvent,
  errorEvent,
]);
export type TriageAiPanelEvent = z.infer<typeof triageAiPanelEventSchema>;

/** Cada linha da resposta ao painel (o maior evento é uma parte das referências ou uma proposta de 50 casos). */
export const TRIAGE_AI_MAX_EVENT_BYTES = 32 * 1024;

/** Os bytes do texto em UTF-8 (o pacote roda no navegador e no Node, sem `TextEncoder` nos tipos dele). */
function utf8Bytes(value: string): number {
  let bytes = 0;
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
  }
  return bytes;
}

function parseLine<T>(schema: z.ZodType<T>, line: string): T | null {
  // O teto é em bytes (um acento ocupa dois): a conta pelos caracteres deixaria passar uma linha maior.
  if (
    line.length === 0 ||
    line.length > TRIAGE_AI_MAX_EVENT_BYTES ||
    utf8Bytes(line) > TRIAGE_AI_MAX_EVENT_BYTES
  ) {
    return null;
  }
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  const parsed = schema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/** Uma linha do plano de controle, conferida; `null` fora do protocolo. */
export const parseTriageAiEvent = (line: string): TriageAiEvent | null =>
  parseLine(triageAiEventSchema, line);
/** Uma linha do servidor do cliente, conferida; `null` fora do protocolo. */
export const parseTriageAiPanelEvent = (line: string): TriageAiPanelEvent | null =>
  parseLine(triageAiPanelEventSchema, line);

/**
 * A referência como a IA escreve no texto (`[c1a2b3c]`), para o painel trocar por um link. Tem a flag `g` (para
 * `split`/`matchAll`): `test` e `exec` guardam o `lastIndex` entre chamadas, então não use esses dois com ela.
 */
export const TRIAGE_AI_TEXT_REF = /\[([ci][0-9a-f]{6,12})\]/g;
