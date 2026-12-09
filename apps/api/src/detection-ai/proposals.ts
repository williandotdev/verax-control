import {
  DETECTION_TUNING_SCENARIOS,
  type DetectionAiProposal,
  type DetectionListKind,
  type DetectionListPurpose,
  detectionListFits,
  detectionSpecLists,
  detectionTuningWriteSchema,
  LOGIN_TUNING_GROUPS,
  type LoginTuning,
} from '@verax/shared';

/**
 * O que o nó sabe agora para conferir uma proposta da IA (lido antes da conversa, do banco do cliente da sessão): os
 * parâmetros de cada caso de uso (os gravados, ou o padrão, como o formulário começa) e as listas exclusivas.
 */
export interface ProposalState {
  tunings: ReadonlyMap<string, { base: LoginTuning; enabled: boolean }>;
  lists: ReadonlyMap<string, { kind: DetectionListKind; purpose: DetectionListPurpose }>;
}

const isGroup = (value: string): value is (typeof LOGIN_TUNING_GROUPS)[number] =>
  (LOGIN_TUNING_GROUPS as readonly string[]).includes(value);

/**
 * Os valores de um caso de uso depois das mudanças propostas, conferidos pelo mesmo contrato da rota
 * (`detectionTuningWriteSchema`); null quando um parâmetro não existe, um valor sai dos limites ou nada muda.
 */
export function tunedValues(
  proposal: Extract<DetectionAiProposal, { kind: 'tuning' }>,
  current: { base: LoginTuning; enabled: boolean },
): { values: LoginTuning; enabled: boolean } | null {
  const values = structuredClone(current.base) as Record<string, Record<string, number>>;
  let changed = proposal.enabled !== null && proposal.enabled !== current.enabled;
  for (const change of proposal.changes) {
    const group = isGroup(change.group) ? values[change.group] : undefined;
    if (group === undefined || !Object.hasOwn(group, change.param)) return null;
    if (group[change.param] !== change.value) changed = true;
    group[change.param] = change.value;
  }
  if (!changed) return null;
  const parsed = detectionTuningWriteSchema.safeParse({
    values,
    enabled: proposal.enabled ?? current.enabled,
  });
  return parsed.success ? parsed.data : null;
}

/**
 * Confere de novo, contra o que existe neste nó, uma proposta que o plano de controle já conferiu pela forma: o caso de
 * uso e os parâmetros existem e os valores cabem nos limites; as listas citadas pela regra são deste cliente, do tipo e
 * da finalidade certos; a lista que recebe valores existe e é do mesmo tipo. Devolve a proposta como vai ao painel, ou
 * null (o painel diz que uma foi descartada). Nada aqui grava: quem aplica é a pessoa, pela rota de sempre.
 */
export function checkProposal(
  proposal: DetectionAiProposal,
  state: ProposalState,
): DetectionAiProposal | null {
  switch (proposal.kind) {
    case 'tuning': {
      if (!(DETECTION_TUNING_SCENARIOS as readonly string[]).includes(proposal.scenarioId)) return null;
      const current = state.tunings.get(proposal.scenarioId);
      if (current === undefined) return null;
      return tunedValues(proposal, current) === null ? null : proposal;
    }
    case 'rule': {
      const { rule } = proposal;
      // A IA não escolhe o balanceador: a regra vale para todos, e a pessoa ajusta no formulário.
      if (rule.kind === 'route_rate' && rule.spec.sourceId !== null) return null;
      const fits = detectionSpecLists(rule.kind, rule.spec).every((need) => {
        const list = state.lists.get(need.id);
        return list !== undefined && detectionListFits(need, list);
      });
      return fits ? proposal : null;
    }
    case 'list': {
      if (proposal.targetListId === null) return proposal;
      const target = state.lists.get(proposal.targetListId);
      return target !== undefined &&
        target.kind === proposal.list.kind &&
        target.purpose === proposal.list.purpose
        ? proposal
        : null;
    }
    case 'new_case':
      return proposal;
  }
}
