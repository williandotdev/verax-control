import {
  DETECTION_AI_ERROR_CODES,
  type DetectionAiErrorCode,
  type DetectionAiProposal,
  detectionAiProposalSchema,
  LOGIN_TUNING_GROUPS,
  LOGIN_TUNING_RULES,
} from '@verax/shared';
import { z } from 'zod';
import type { ChatTurn } from './detection-ai-api';

/** O que cada recusa diz na tela. */
export const AI_ERROR_TEXT: Readonly<Record<DetectionAiErrorCode, string>> = {
  ai_disabled: 'A IA foi desligada para este cliente.',
  limit_reached: 'O limite de uso da IA deste mês acabou.',
  rate_limited: 'Muitas conversas agora. Tente de novo em alguns minutos.',
  unauthenticated: 'A IA não está disponível agora. Tente de novo em alguns minutos.',
  unavailable: 'A IA não respondeu. Tente de novo.',
  refused: 'A IA recusou o pedido.',
  invalid_request: 'A conversa ficou grande demais. Limpe e comece outra.',
};

export const STORAGE_PREFIX = 'verax.ia.casos-de-uso.';
export const MAX_TURNS = 40;

/** A conversa guardada na aba, conferida ao ler (fora do formato, começa vazia). */
const storedTurnsSchema = z
  .array(
    z.object({
      role: z.enum(['user', 'assistant']),
      text: z.string().max(600_000),
      proposals: z.array(z.object({ id: z.string().max(8), proposal: detectionAiProposalSchema })).max(50),
      rejected: z.int().min(0).max(1000),
      error: z.enum(DETECTION_AI_ERROR_CODES).nullable(),
      stop: z.enum(['refusal', 'max_tokens']).nullable(),
    }),
  )
  .max(MAX_TURNS);

export function loadTurns(key: string): ChatTurn[] {
  try {
    const raw = window.sessionStorage.getItem(key);
    if (raw === null) return [];
    const parsed = storedTurnsSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : [];
  } catch {
    return [];
  }
}

/** Como um cartão descreve cada proposta: o título e as linhas do que muda. */
export interface ProposalLabels {
  scenarioTitle: (id: string) => string;
  listName: (id: string) => string;
}

export function proposalText(
  proposal: DetectionAiProposal,
  labels: ProposalLabels,
): { title: string; lines: string[] } {
  switch (proposal.kind) {
    case 'tuning': {
      const lines = proposal.changes.map(({ group, param, value }) => {
        const rule = (LOGIN_TUNING_GROUPS as readonly string[]).includes(group)
          ? LOGIN_TUNING_RULES[group as (typeof LOGIN_TUNING_GROUPS)[number]]
          : undefined;
        const label =
          (rule?.params as Record<string, { label: string }> | undefined)?.[param]?.label ?? param;
        return `${rule?.title ?? group}: ${label} = ${value}`;
      });
      if (proposal.enabled === false) lines.push('Desligar o ajuste (volta o padrão).');
      return { title: `Ajustar “${labels.scenarioTitle(proposal.scenarioId)}”`, lines };
    }
    case 'rule': {
      const { rule } = proposal;
      if (rule.kind === 'route_rate') {
        const by = rule.spec.key === 'client' ? 'endereço' : 'família de User-Agent';
        return {
          title: `Nova regra: ${rule.name}`,
          lines: [`${rule.spec.path}: ${rule.spec.threshold} em ${rule.spec.windowMinutes} min por ${by}`],
        };
      }
      return {
        title: `Nova regra: ${rule.name}`,
        lines: [`Listas: ${rule.spec.listIds.map(labels.listName).join(', ')}`],
      };
    }
    case 'list': {
      const values =
        proposal.entries.length > 0
          ? [
              `Valores: ${proposal.entries.slice(0, 5).join(', ')}${proposal.entries.length > 5 ? ` e mais ${proposal.entries.length - 5}` : ''}`,
            ]
          : [];
      return proposal.targetListId === null
        ? { title: `Nova lista: ${proposal.list.name}`, lines: values }
        : { title: `Incluir na lista ${labels.listName(proposal.targetListId)}`, lines: values };
    }
    case 'new_case':
      return { title: `Caso novo para a Verax: ${proposal.title}`, lines: [proposal.description] };
  }
}
