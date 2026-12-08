import {
  COVERAGE_SOURCE_ACTIONS,
  type CoverageScenario,
  type CoverageSituation,
  type CoverageSourceState,
  type CoverageSuggestion,
  type DetectionScenarioState,
  type FindingSource,
} from '@verax/shared';
import type { Tone } from '@/components/ui/status';
import { FINDING_SOURCE_LABELS } from '@/features/findings/labels';
import { plural } from '@/lib/format';

/** O tom de cada situação: o ativo é o normal; o que precisa de fonte pede ação. */
export const SITUATION_TONES: Readonly<Record<CoverageSituation, Tone>> = {
  active: 'ok',
  needs_source: 'medium',
  retired: 'idle',
};

/** O que cada situação quer dizer, para o leitor (o detalhe do caso de uso e a legenda). */
export const SITUATION_HINTS: Readonly<Record<CoverageSituation, string>> = {
  active: 'Uma fonte deste caso de uso está ligada neste cliente: ele roda nos dados dele e alerta.',
  needs_source: 'Nenhuma fonte deste caso de uso está ligada neste cliente: ele não tem o que ler.',
  retired: 'Fora de uso: não roda mais.',
};

/** A homologação, à parte da situação: o que o estado do caso de uso quer dizer para o leitor. */
export const STATE_HINTS: Readonly<Partial<Record<DetectionScenarioState, string>>> = {
  homologado:
    'Homologado pela Verax: o teste automático confirma que a regra dispara e que fica quieta no normal.',
  em_teste:
    'A Verax ainda junta a evidência do teste automático para homologar. Com a fonte ligada, ele já roda e alerta.',
  aposentado: 'Fora de uso: não roda mais.',
};

/** O tom do selo da homologação: o homologado é o normal; o em teste só informa. */
export const STATE_TONES: Readonly<Partial<Record<DetectionScenarioState, Tone>>> = {
  homologado: 'ok',
  em_teste: 'low',
  aposentado: 'idle',
};

export const SOURCE_STATE_TONES: Readonly<Record<CoverageSourceState, Tone>> = {
  collecting: 'ok',
  pending: 'low',
  problem: 'high',
  missing: 'idle',
};

/** A ordem da tabela: o que precisa de ação por último, depois do que já roda. */
export const SITUATION_ORDER: Readonly<Record<CoverageSituation, number>> = {
  active: 0,
  needs_source: 1,
  retired: 2,
};

export const sourceLabel = (source: keyof typeof FINDING_SOURCE_LABELS): string =>
  FINDING_SOURCE_LABELS[source];

/** O nome da fonte numa sugestão: as duas do Cloudflare vêm juntas (a mesma conexão), pela de auditoria. */
const suggestionSourceLabel = (source: FindingSource): string =>
  source === 'cloudflare_audit' ? 'Cloudflare' : sourceLabel(source);

/** O que fazer com uma fonte que não está coletando. */
export function sourceAction(
  source: keyof typeof COVERAGE_SOURCE_ACTIONS,
  state: CoverageSourceState,
): string {
  if (state === 'problem') return 'A coleta parou ou falhou: veja a fonte em Fontes.';
  if (state === 'pending') return 'Ligada: aguardando os primeiros dados.';
  return COVERAGE_SOURCE_ACTIONS[source];
}

/** O título e a explicação de uma sugestão, montados no painel (a API só manda o que ela cita). */
export function suggestionText(
  suggestion: CoverageSuggestion,
  scenarios: readonly CoverageScenario[],
): { title: string; detail: string } {
  const titles = suggestion.scenarios.map(
    (id) => scenarios.find((scenario) => scenario.id === id)?.title ?? id,
  );
  const count = plural(suggestion.scenarios.length, 'caso de uso', 'casos de uso');
  switch (suggestion.kind) {
    case 'enable_source': {
      const source = suggestion.source ?? 'cloudtrail';
      const state =
        scenarios.flatMap((scenario) => scenario.sources).find((item) => item.source === source)?.state ??
        'missing';
      const label = suggestionSourceLabel(source);
      return state === 'problem'
        ? {
            title: `Arrumar a coleta de ${label}`,
            detail: `A coleta parou ou falhou, e ${count} dependem dela: ${titles.join('; ')}.`,
          }
        : {
            title: `Ligar ${label}`,
            detail: `Destrava ${count}: ${titles.join('; ')}. ${COVERAGE_SOURCE_ACTIONS[source]}`,
          };
    }
    case 'route_without_rule':
      return {
        title: `Limite próprio na rota de login ${suggestion.route ?? ''}`,
        detail:
          'O motor dos logs do balanceador vê tentativas de login nesta rota, e nenhuma regra exclusiva limita as requisições a ela.',
      };
    case 'ioc_list_empty':
      return {
        title: `Preencher a lista de IOCs "${suggestion.list?.name ?? ''}"`,
        detail: 'A lista não tem nenhum valor válido: a regra que a usa não acusa nada.',
      };
    case 'ioc_rule_missing':
      return {
        title: 'Vigiar os endereços de um incidente (IOCs)',
        detail:
          'Nenhuma regra de IOC: os endereços de um incidente ou de um relatório de ameaça podem virar alerta no tráfego do balanceador e na origem dos outros alertas.',
      };
    case 'scenarios_testing':
      return {
        title: `Homologar ${count} em teste`,
        detail:
          'Juntar a evidência do teste automático (positiva e negativa) de cada regra deles. O cliente vê o rótulo "Em teste".',
      };
  }
}
