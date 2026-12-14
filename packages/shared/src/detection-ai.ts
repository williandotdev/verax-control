import { z } from 'zod';
import {
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_RULE_KINDS,
  detectionListCreateSchema,
  detectionRuleCreateSchema,
  normalizeDetectionValue,
} from './detection-rules.js';

/**
 * Conversa com a IA na tela "Casos de uso" (docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso"). Três trechos:
 *
 * 1. a sessão: o plano de controle entrega ao nó, na sincronização (`detectionAi` da resposta, só para quem anuncia a
 *    capacidade `detection_ai`), um token curto que só serve para conversar com a IA em nome daquele cliente;
 * 2. a conversa: o servidor do cliente manda `POST /v1/node-ai/chat` ao plano de controle com o token, a conversa e o
 *    contexto do cliente (`detectionAiChatRequestSchema`, com teto em tudo), e lê a resposta em NDJSON
 *    (`detectionAiEventSchema`, uma linha por evento);
 * 3. as propostas: a IA só propõe (ferramentas sem efeito colateral); o plano de controle confere a forma e o nó confere
 *    de novo contra o que existe nele antes de mostrar o cartão. Quem aplica é a pessoa, pela rota de sempre.
 *
 * Nada aqui leva log bruto: o contexto são o catálogo, os parâmetros, as regras e listas (sem os valores das listas),
 * contagens por dia e poucas amostras de evidência já mascarada, cada uma com teto de tamanho.
 */

export const DETECTION_AI_CAPABILITY = 'detection_ai' as const;
export const DETECTION_AI_CHAT_PATH = '/v1/node-ai/chat' as const;

/**
 * O token de sessão: prefixo fixo, o id do cliente no plano de controle (um ULID, que não é segredo e só aponta onde
 * conferir) e 32 bytes aleatórios em base64url (43 caracteres). O plano de controle guarda só o hash.
 */
export const DETECTION_AI_TOKEN_PATTERN = /^vxai_[0-9A-HJKMNP-TV-Z]{26}_[A-Za-z0-9_-]{43}$/;
/** Validade do token: a sincronização roda a cada 5 minutos e troca o token a cada chamada. */
export const DETECTION_AI_TOKEN_TTL_MS = 2 * 60 * 60 * 1000;

export const DETECTION_AI_MAX_MESSAGES = 20;
export const DETECTION_AI_MAX_MESSAGE_LENGTH = 4000;
export const DETECTION_AI_MAX_REQUEST_BYTES = 96 * 1024;
/** Cada linha da resposta (o maior evento é um trecho de texto ou uma proposta). */
export const DETECTION_AI_MAX_EVENT_BYTES = 32 * 1024;
/** A resposta inteira, do plano de controle ao servidor do cliente e dele ao navegador. */
export const DETECTION_AI_MAX_RESPONSE_BYTES = 512 * 1024;

export const DETECTION_AI_CONTEXT_LIMITS = {
  scenarios: 40,
  paramsPerScenario: 30,
  rules: 50,
  lists: 20,
  activity: 60,
  days: 14,
  samples: 12,
  sampleLength: 1200,
} as const;

const instant = z.iso.datetime();
/** Caractere de controle, fora a quebra de linha, o retorno e a tabulação. */
function hasControl(value: string): boolean {
  return [...value].some((char) => {
    const code = char.charCodeAt(0);
    // 9, 10 e 13: a tabulação, a quebra de linha e o retorno.
    return (code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127;
  });
}
/** Texto livre com teto e sem caracteres de controle (a quebra de linha passa). */
const text = (max: number) =>
  z
    .string()
    .max(max)
    .refine((value) => !hasControl(value), { error: 'caractere de controle não é permitido' });
const line = (max: number) =>
  text(max)
    .trim()
    .min(1)
    .refine((value) => !value.includes('\n'), { error: 'uma linha só' });
/** Os mesmos textos com teto, para o outro contrato da IA (a triagem dos casos, `triage-ai.ts`). */
export const aiText = text;
export const aiLine = line;
const identifier = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,39}$/, { error: 'identificador inválido' });
const scenarioId = z.string().regex(/^SC-\d{4}$/, { error: 'caso de uso inválido' });

// --- 1. a sessão ---------------------------------------------------------------------------------------------------

/** A parte `detectionAi` da resposta da sincronização; `null` quando a IA está desligada para o cliente. */
export const nodeSyncDetectionAiSchema = z.strictObject({
  token: z.string().regex(DETECTION_AI_TOKEN_PATTERN),
  expiresAt: instant,
  /** O gasto do mês chegou ao limite: a tela avisa sem precisar tentar. */
  limitReached: z.boolean(),
});
export type NodeSyncDetectionAi = z.infer<typeof nodeSyncDetectionAiSchema>;

// --- 2. a conversa: o contexto -------------------------------------------------------------------------------------

export const detectionAiParamSchema = z.strictObject({
  group: identifier,
  param: identifier,
  label: line(160),
  value: z.int().min(0).max(1_000_000),
  default: z.int().min(0).max(1_000_000),
  min: z.int().min(0).max(1_000_000),
  max: z.int().min(0).max(1_000_000),
});

export const detectionAiScenarioSchema = z.strictObject({
  id: scenarioId,
  title: line(160),
  summary: text(800),
  tunable: z.boolean(),
  enabled: z.boolean(),
  params: z.array(detectionAiParamSchema).max(DETECTION_AI_CONTEXT_LIMITS.paramsPerScenario),
});

export const detectionAiRuleSchema = z.strictObject({
  id: z.uuid(),
  name: line(80),
  kind: z.enum(DETECTION_RULE_KINDS),
  level: z.int().min(0).max(15),
  mode: z.enum(['observe', 'alert']),
  enabled: z.boolean(),
  /** O que a regra procura, em uma linha (montado pelo nó a partir da especificação). */
  summary: text(400),
});

export const detectionAiListSchema = z.strictObject({
  id: z.uuid(),
  name: line(80),
  kind: z.enum(DETECTION_LIST_KINDS),
  purpose: z.enum(DETECTION_LIST_PURPOSES),
  /** Só a contagem: os valores das listas não vão à IA. */
  entries: z.int().min(0).max(1_000_000),
});

export const detectionAiActivitySchema = z.strictObject({
  ruleId: z.string().regex(/^[A-Za-z0-9:._-]{1,64}$/),
  title: line(200),
  days: z
    .array(
      z.strictObject({
        day: z.iso.date(),
        alerts: z.int().min(0).max(10_000_000),
        falsePositives: z.int().min(0).max(10_000_000),
        incidents: z.int().min(0).max(10_000_000),
      }),
    )
    .max(DETECTION_AI_CONTEXT_LIMITS.days),
});

export const detectionAiSampleSchema = z.strictObject({
  ruleId: z.string().regex(/^[A-Za-z0-9:._-]{1,64}$/),
  /** A evidência já mascarada do alerta (`FindingEvidence`), em JSON compacto e cortada no teto. */
  evidence: text(DETECTION_AI_CONTEXT_LIMITS.sampleLength),
});

export const detectionAiContextSchema = z.strictObject({
  generatedAt: instant,
  scenarios: z.array(detectionAiScenarioSchema).max(DETECTION_AI_CONTEXT_LIMITS.scenarios),
  rules: z.array(detectionAiRuleSchema).max(DETECTION_AI_CONTEXT_LIMITS.rules),
  lists: z.array(detectionAiListSchema).max(DETECTION_AI_CONTEXT_LIMITS.lists),
  activity: z.array(detectionAiActivitySchema).max(DETECTION_AI_CONTEXT_LIMITS.activity),
  samples: z.array(detectionAiSampleSchema).max(DETECTION_AI_CONTEXT_LIMITS.samples),
});
export type DetectionAiContext = z.infer<typeof detectionAiContextSchema>;

// --- 2. a conversa: o pedido ---------------------------------------------------------------------------------------

export const detectionAiMessageSchema = z.strictObject({
  role: z.enum(['user', 'assistant']),
  text: text(DETECTION_AI_MAX_MESSAGE_LENGTH).trim().min(1),
});
export type DetectionAiMessage = z.infer<typeof detectionAiMessageSchema>;

/** A conversa alterna as vozes, começa e termina na pessoa. */
function wellFormed(messages: readonly DetectionAiMessage[]): boolean {
  return messages.every((message, index) => message.role === (index % 2 === 0 ? 'user' : 'assistant'))
    ? messages.at(-1)?.role === 'user'
    : false;
}

/** O que o navegador manda ao servidor do cliente: só a conversa (o contexto o servidor monta). */
export const detectionAiChatBodySchema = z.strictObject({
  messages: z
    .array(detectionAiMessageSchema)
    .min(1)
    .max(DETECTION_AI_MAX_MESSAGES)
    .refine(wellFormed, { error: 'a conversa alterna pessoa e IA e termina na pessoa' }),
});
export type DetectionAiChatBody = z.infer<typeof detectionAiChatBodySchema>;

/** O que o servidor do cliente manda ao plano de controle: a conversa e o contexto que ele montou. */
export const detectionAiChatRequestSchema = z.strictObject({
  messages: detectionAiChatBodySchema.shape.messages,
  context: detectionAiContextSchema,
});
export type DetectionAiChatRequest = z.infer<typeof detectionAiChatRequestSchema>;

// --- 3. as propostas -----------------------------------------------------------------------------------------------

export const DETECTION_AI_PROPOSAL_KINDS = ['tuning', 'rule', 'list', 'new_case'] as const;
export type DetectionAiProposalKind = (typeof DETECTION_AI_PROPOSAL_KINDS)[number];
export const DETECTION_AI_MAX_LIST_ENTRIES = 50;
export const DETECTION_AI_MAX_TUNING_CHANGES = 12;

const rationale = text(1200).trim().min(1);

/** Mudança de parâmetros de um caso de uso (aplicada por `PUT /v1/detection-tunings/:scenario`). */
export const detectionAiTuningProposalSchema = z.strictObject({
  kind: z.literal('tuning'),
  scenarioId,
  changes: z
    .array(z.strictObject({ group: identifier, param: identifier, value: z.int().min(0).max(1_000_000) }))
    .min(1)
    .max(DETECTION_AI_MAX_TUNING_CHANGES)
    .refine((changes) => new Set(changes.map((c) => `${c.group}.${c.param}`)).size === changes.length, {
      error: 'parâmetro repetido',
    }),
  enabled: z.boolean().nullable(),
  rationale,
});

/** Regra exclusiva nova (aplicada por `POST /v1/detection-rules`); nasce em observação. */
export const detectionAiRuleProposalSchema = z.strictObject({
  kind: z.literal('rule'),
  rule: detectionRuleCreateSchema,
  rationale,
});

function entriesValid(proposal: {
  list: { kind: (typeof DETECTION_LIST_KINDS)[number] };
  entries: readonly string[];
}): boolean {
  return proposal.entries.every((entry) => normalizeDetectionValue(proposal.list.kind, entry) !== null);
}

/**
 * Lista exclusiva: nova (com valores iniciais opcionais) ou só valores para uma lista que já existe (`targetListId`).
 * Aplicada por `POST /v1/detection-lists` e `POST /v1/detection-lists/:id/entries`.
 */
export const detectionAiListProposalSchema = z
  .strictObject({
    kind: z.literal('list'),
    targetListId: z.uuid().nullable(),
    list: detectionListCreateSchema,
    entries: z.array(z.string().trim().min(1).max(256)).max(DETECTION_AI_MAX_LIST_ENTRIES),
    rationale,
  })
  .refine(entriesValid, { error: 'valor fora do tipo da lista', path: ['entries'] })
  .refine((proposal) => proposal.targetListId === null || proposal.entries.length > 0, {
    error: 'informe os valores para a lista existente',
    path: ['entries'],
  });

/** Caso novo, que pede lógica nova no motor: vira um pedido à Verax (`POST /v1/detection-coverage/requests`). */
export const detectionAiNewCaseProposalSchema = z.strictObject({
  kind: z.literal('new_case'),
  title: line(120),
  description: text(1500).trim().min(1),
  rationale,
});

export const detectionAiProposalSchema = z.union([
  detectionAiTuningProposalSchema,
  detectionAiRuleProposalSchema,
  detectionAiListProposalSchema,
  detectionAiNewCaseProposalSchema,
]);
export type DetectionAiProposal = z.infer<typeof detectionAiProposalSchema>;

// --- 2. a conversa: a resposta (NDJSON) ----------------------------------------------------------------------------

export const DETECTION_AI_ERROR_CODES = [
  'ai_disabled',
  'limit_reached',
  'rate_limited',
  'unauthenticated',
  'unavailable',
  'refused',
  'invalid_request',
] as const;
export type DetectionAiErrorCode = (typeof DETECTION_AI_ERROR_CODES)[number];

export const DETECTION_AI_STOP_REASONS = ['end_turn', 'max_tokens', 'refusal', 'other'] as const;

export const detectionAiEventSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('text'), text: z.string().min(1).max(8000) }),
  z.strictObject({
    type: z.literal('proposal'),
    id: z.string().regex(/^p[0-9]{1,2}$/),
    proposal: detectionAiProposalSchema,
  }),
  /** Uma proposta da IA que não passou na conferência: fica de fora, e a tela diz que uma foi descartada. */
  z.strictObject({ type: z.literal('proposal_rejected') }),
  z.strictObject({
    type: z.literal('done'),
    stopReason: z.enum(DETECTION_AI_STOP_REASONS),
    limitReached: z.boolean(),
  }),
  z.strictObject({ type: z.literal('error'), code: z.enum(DETECTION_AI_ERROR_CODES) }),
]);
export type DetectionAiEvent = z.infer<typeof detectionAiEventSchema>;

/** Uma linha NDJSON de evento, conferida; `null` quando não é um evento do protocolo. */
export function parseDetectionAiEvent(line: string): DetectionAiEvent | null {
  if (line.length === 0 || line.length > DETECTION_AI_MAX_EVENT_BYTES) return null;
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  const parsed = detectionAiEventSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

// --- o painel ------------------------------------------------------------------------------------------------------

/** As rotas do servidor do cliente que o painel chama. O servidor de antes responde 404: a tela fica sem a barra. */
export const DETECTION_AI_STATUS_PATH = '/v1/detection-ai/status' as const;
export const DETECTION_AI_PANEL_CHAT_PATH = '/v1/detection-ai/chat' as const;
/**
 * O teto da conversa que o painel manda (bytes do JSON), abaixo do limite do corpo da API do nó (100 kB) e com folga para
 * o contexto no pedido ao plano de controle (`DETECTION_AI_MAX_REQUEST_BYTES`): o painel tira as trocas mais antigas.
 */
export const DETECTION_AI_MAX_BODY_BYTES = 40 * 1024;

/** `GET /v1/detection-ai/status` no servidor do cliente. */
export const detectionAiStatusSchema = z.strictObject({
  enabled: z.boolean(),
  limitReached: z.boolean(),
  /** A pessoa pode aplicar as propostas (os mesmos papéis que escrevem nos casos de uso). */
  canImplement: z.boolean(),
});
export type DetectionAiStatus = z.infer<typeof detectionAiStatusSchema>;
