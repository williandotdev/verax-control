import {
  CLOSE_REASONS,
  MAX_TRIAGE_CASES,
  type TriageAiProposal,
  triageAiProposalSchema,
} from '@verax/shared';
import { z } from 'zod';
import { type AiTool, type JsonSchema, nullable, tool } from './ai-tools.js';

/**
 * As ferramentas da triagem com IA na tela Casos: como as da conversa (`ai-tools.ts`), todas só PROPÕEM. A entrada de
 * cada uma, conferida aqui (`triageAiProposalSchema`) e de novo no nó (as referências trocadas pelos casos de lá), vira um
 * cartão com "Aplicar", que abre a confirmação da triagem em massa; quem confirma é a pessoa.
 *
 * A IA cita os casos e os incidentes pelas referências do contexto (`c…` e `i…`), nunca pelo id.
 */

const CASE_REFS: JsonSchema = {
  type: 'array',
  description: `As referências dos casos (as do contexto, ex.: c0c0ffe), sem repetir; de 1 a ${MAX_TRIAGE_CASES}.`,
  items: { type: 'string' },
};
const RATIONALE: JsonSchema = {
  type: 'string',
  description:
    'Por que esta ação, em até 3 frases, citando o que nos casos a sustenta (a chave, as contagens, as datas).',
};

export const TRIAGE_TOOLS: readonly AiTool[] = [
  tool(
    'propose_status',
    'Propõe mudar o status dos alertas pendentes de um grupo de casos: pôr em análise (investigating) ou encerrar ' +
      '(legitimate ou resolved, com o motivo). Não aplica nada: vira um cartão que a pessoa revisa e confirma.',
    {
      caseRefs: CASE_REFS,
      status: { type: 'string', enum: ['investigating', 'legitimate', 'resolved'] },
      closeReason: nullable({
        type: 'string',
        enum: [...CLOSE_REASONS],
        description:
          'Obrigatório para encerrar, null em investigating. legitimate: expected, false_positive ou duplicate. ' +
          'resolved: true_positive, contained, false_positive ou duplicate.',
      }),
      rationale: RATIONALE,
    },
  ),
  tool(
    'propose_incident',
    'Propõe abrir um incidente novo com os alertas pendentes de um grupo de casos que formam um ataque real e pedem ' +
      'resposta. Não aplica nada: vira um cartão que a pessoa revisa e confirma.',
    { caseRefs: CASE_REFS, rationale: RATIONALE },
  ),
  tool(
    'propose_attach',
    'Propõe anexar os alertas pendentes de um grupo de casos a um incidente aberto do contexto, quando são parte dele. ' +
      'Não aplica nada: vira um cartão que a pessoa revisa e confirma.',
    {
      caseRefs: CASE_REFS,
      incidentRef: {
        type: 'string',
        description: 'A referência do incidente (a do contexto, ex.: i00a1b2).',
      },
      rationale: RATIONALE,
    },
  ),
];

/** A referência como a IA pode ter escrito (`[c0c0ffe]`, com espaço ou maiúscula), no formato do contexto. */
const ref = (value: string): string => value.replace(/^\s*\[?\s*|\s*\]?\s*$/g, '').toLowerCase();

const statusInput = z.strictObject({
  caseRefs: z.array(z.string()),
  status: z.enum(['investigating', 'legitimate', 'resolved']),
  closeReason: z.string().nullable(),
  rationale: z.string(),
});
const incidentInput = z.strictObject({ caseRefs: z.array(z.string()), rationale: z.string() });
const attachInput = z.strictObject({
  caseRefs: z.array(z.string()),
  incidentRef: z.string(),
  rationale: z.string(),
});

/**
 * A entrada de uma ferramenta da triagem, conferida, vira a proposta do protocolo (`triageAiProposalSchema`, a mesma
 * conferência que o nó repete). `null` quando a ferramenta não existe ou a entrada não passa (o motivo que não cabe no
 * status, a referência fora do formato, mais de 50 casos): a proposta é descartada.
 */
export function triageProposalFromTool(name: string, input: unknown): TriageAiProposal | null {
  let candidate: unknown;
  switch (name) {
    case 'propose_status': {
      const parsed = statusInput.safeParse(input);
      if (!parsed.success) return null;
      const { caseRefs, status, closeReason, rationale } = parsed.data;
      candidate = { action: status, caseRefs: caseRefs.map(ref), closeReason, incidentRef: null, rationale };
      break;
    }
    case 'propose_incident': {
      const parsed = incidentInput.safeParse(input);
      if (!parsed.success) return null;
      candidate = {
        action: 'promote',
        caseRefs: parsed.data.caseRefs.map(ref),
        closeReason: null,
        incidentRef: null,
        rationale: parsed.data.rationale,
      };
      break;
    }
    case 'propose_attach': {
      const parsed = attachInput.safeParse(input);
      if (!parsed.success) return null;
      candidate = {
        action: 'attach',
        caseRefs: parsed.data.caseRefs.map(ref),
        closeReason: null,
        incidentRef: ref(parsed.data.incidentRef),
        rationale: parsed.data.rationale,
      };
      break;
    }
    default:
      return null;
  }
  const parsed = triageAiProposalSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}
