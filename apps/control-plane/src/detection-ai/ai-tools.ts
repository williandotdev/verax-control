import {
  DETECTION_HTTP_METHODS,
  DETECTION_LIST_KINDS,
  DETECTION_LIST_PURPOSES,
  DETECTION_RATE_KEYS,
  DETECTION_STATUS_CLASSES,
  DETECTION_UA_SELECTORS,
  type DetectionAiProposal,
  detectionAiProposalSchema,
} from '@verax/shared';
import { z } from 'zod';

/**
 * As ferramentas da IA: todas só PROPÕEM. Nenhuma tem efeito colateral no plano de controle nem no nó: a entrada de
 * cada uma vira, depois de conferida aqui (zod) e de novo no nó, um cartão com "Implementar", e quem aplica é a pessoa,
 * pela rota de sempre, com os papéis e a auditoria de sempre.
 *
 * Os esquemas vão com `strict: true` (a entrada sempre no formato) e `eager_input_streaming: true`. O modo estrito não
 * aceita limites numéricos nem de tamanho: eles ficam na descrição e na conferência do zod, que é a que vale.
 */

export type JsonSchema = Record<string, unknown>;

export const nullable = (schema: JsonSchema): JsonSchema => ({ anyOf: [schema, { type: 'null' }] });
export const object = (properties: Record<string, JsonSchema>): JsonSchema => ({
  type: 'object',
  additionalProperties: false,
  required: Object.keys(properties),
  properties,
});
const RATIONALE: JsonSchema = {
  type: 'string',
  description: 'Por que a mudança ajuda, em até 3 frases, citando os números do contexto que a sustentam.',
};

export interface AiTool {
  name: string;
  description: string;
  strict: true;
  eager_input_streaming: true;
  input_schema: JsonSchema & { type: 'object' };
}

/** Uma ferramenta que só propõe, no modo estrito e com o streaming antecipado da entrada (também a da triagem). */
export function tool(name: string, description: string, properties: Record<string, JsonSchema>): AiTool {
  return {
    name,
    description,
    strict: true,
    eager_input_streaming: true,
    input_schema: object(properties) as JsonSchema & { type: 'object' },
  };
}

export const AI_TOOLS: readonly AiTool[] = [
  tool(
    'propose_tuning',
    'Propõe mudar parâmetros de um caso de uso do catálogo (só os que aparecem em `params` dele, dentro de min e max). ' +
      'Não aplica nada: vira um cartão que a pessoa revisa e aplica.',
    {
      scenarioId: { type: 'string', description: 'O id do caso de uso, ex.: SC-0002.' },
      changes: {
        type: 'array',
        description: 'Só os parâmetros que mudam (até 12).',
        items: object({
          group: { type: 'string', description: 'O `group` do parâmetro no contexto.' },
          param: { type: 'string', description: 'O `param` no contexto.' },
          value: { type: 'integer', description: 'O valor novo, entre `min` e `max`.' },
        }),
      },
      enabled: nullable({
        type: 'boolean',
        description: 'Ligar (true) ou desligar (false) o caso; null mantém.',
      }),
      rationale: RATIONALE,
    },
  ),
  tool(
    'propose_rule',
    'Propõe uma regra exclusiva nova do cliente: limite de requisições numa rota (`route_rate`) ou busca de indicadores ' +
      'de uma lista (`ioc_match`). A regra nasce em observação. Preencha só a especificação do tipo escolhido; a outra vai null.',
    {
      name: { type: 'string', description: 'Nome curto (até 80 caracteres).' },
      level: { type: 'integer', description: 'Gravidade de 5 a 12.' },
      mitre: nullable({ type: 'string', description: 'Técnica do MITRE ATT&CK, ex.: T1110.' }),
      ruleKind: { type: 'string', enum: ['route_rate', 'ioc_match'] },
      routeRate: nullable(
        object({
          host: nullable({ type: 'string', description: 'O host, em minúsculas; null para todos.' }),
          path: {
            type: 'string',
            description: 'Caminho com `*` (um segmento) e no máximo um `**`, ex.: /api/login.',
          },
          methods: { type: 'array', items: { type: 'string', enum: [...DETECTION_HTTP_METHODS] } },
          statusClasses: { type: 'array', items: { type: 'string', enum: [...DETECTION_STATUS_CLASSES] } },
          userAgents: { type: 'array', items: { type: 'string', enum: [...DETECTION_UA_SELECTORS] } },
          key: { type: 'string', enum: [...DETECTION_RATE_KEYS] },
          threshold: { type: 'integer', description: 'Requisições na janela (1 a 1.000.000).' },
          windowMinutes: { type: 'integer', description: 'A janela, de 1 a 60 minutos.' },
          allowListIds: {
            type: 'array',
            description: 'Ids de listas de permissão de IP (purpose allow) do contexto; até 5.',
            items: { type: 'string', format: 'uuid' },
          },
        }),
      ),
      iocMatch: nullable(
        object({
          listIds: {
            type: 'array',
            description: 'Ids de listas de indicadores (purpose ioc) do contexto; de 1 a 5.',
            items: { type: 'string', format: 'uuid' },
          },
          albTraffic: { type: 'boolean', description: 'Procurar no tráfego do balanceador.' },
          findings: { type: 'boolean', description: 'Procurar nos alertas dos outros casos.' },
        }),
      ),
      rationale: RATIONALE,
    },
  ),
  tool(
    'propose_list',
    'Propõe uma lista exclusiva nova (com valores iniciais opcionais) ou valores novos para uma lista que já existe ' +
      '(`targetListId` com o id dela, e `list` igual à dela). Até 50 valores.',
    {
      targetListId: nullable({
        type: 'string',
        format: 'uuid',
        description: 'O id de uma lista do contexto.',
      }),
      list: object({
        name: { type: 'string', description: 'Nome curto (até 80 caracteres).' },
        kind: { type: 'string', enum: [...DETECTION_LIST_KINDS] },
        purpose: { type: 'string', enum: [...DETECTION_LIST_PURPOSES] },
        description: nullable({ type: 'string', description: 'Até 200 caracteres.' }),
      }),
      entries: { type: 'array', items: { type: 'string' } },
      rationale: RATIONALE,
    },
  ),
  tool(
    'request_new_case',
    'Quando o pedido precisa de lógica nova no motor (algo que nem os parâmetros nem uma regra exclusiva cobrem): ' +
      'propõe um pedido de caso novo à equipe da Verax.',
    {
      title: { type: 'string', description: 'Título do caso (até 120 caracteres).' },
      description: {
        type: 'string',
        description: 'O que detectar, em que fonte e por quê (até 1500 caracteres).',
      },
      rationale: RATIONALE,
    },
  ),
];

const routeRateInput = z.strictObject({
  host: z.string().nullable(),
  path: z.string(),
  methods: z.array(z.string()),
  statusClasses: z.array(z.string()),
  userAgents: z.array(z.string()),
  key: z.string(),
  threshold: z.number(),
  windowMinutes: z.number(),
  allowListIds: z.array(z.string()),
});
const iocMatchInput = z.strictObject({
  listIds: z.array(z.string()),
  albTraffic: z.boolean(),
  findings: z.boolean(),
});
const ruleInput = z.strictObject({
  name: z.string(),
  level: z.number(),
  mitre: z.string().nullable(),
  ruleKind: z.enum(['route_rate', 'ioc_match']),
  routeRate: routeRateInput.nullable(),
  iocMatch: iocMatchInput.nullable(),
  rationale: z.string(),
});

/**
 * A entrada de uma ferramenta, conferida, vira a proposta do protocolo (`detectionAiProposalSchema`, a mesma conferência
 * que o nó repete). `null` quando a ferramenta não existe ou a entrada não passa: a proposta é descartada (a entrada com
 * o streaming antecipado pode vir truncada, e a conferência é o que garante o formato).
 */
export function proposalFromTool(name: string, input: unknown): DetectionAiProposal | null {
  if (typeof input !== 'object' || input === null) return null;
  let candidate: unknown;
  switch (name) {
    case 'propose_tuning':
      candidate = { ...input, kind: 'tuning' };
      break;
    case 'propose_rule': {
      const parsed = ruleInput.safeParse(input);
      if (!parsed.success) return null;
      const rule = parsed.data;
      const spec =
        rule.ruleKind === 'route_rate'
          ? rule.routeRate === null || rule.iocMatch !== null
            ? null
            : { specVersion: 1, sourceId: null, ...rule.routeRate }
          : rule.iocMatch === null || rule.routeRate !== null
            ? null
            : { specVersion: 1, ...rule.iocMatch };
      if (spec === null) return null;
      candidate = {
        kind: 'rule',
        rule: {
          kind: rule.ruleKind,
          name: rule.name,
          level: rule.level,
          mitre: rule.mitre,
          mode: 'observe',
          spec,
        },
        rationale: rule.rationale,
      };
      break;
    }
    case 'propose_list':
      candidate = { ...input, kind: 'list' };
      break;
    case 'request_new_case':
      candidate = { ...input, kind: 'new_case' };
      break;
    default:
      return null;
  }
  const parsed = detectionAiProposalSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}
