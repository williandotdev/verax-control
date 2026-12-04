import type { MitreTacticName, WafInsightsRuleId } from '@verax/shared';

/**
 * As regras das consultas agregadas do log do WAF (faixa 990700 a 990709). Rodam no worker, sem o Wazuh, sobre as contagens
 * que o CloudWatch Logs Insights devolve de cada janela (`detections.ts`). O título é fixo e em português; nada que o
 * atacante escolhe (caminho, User-Agent) entra nele.
 *
 * `level` é o maior nível que a regra dá (a severidade do cenário no catálogo); o nível de cada achado sai da contagem.
 * O MITRE é o da tabela: cada achado leva a tática da regra e as técnicas que valem para ele.
 */
export interface WafInsightsRule {
  title: string;
  level: number;
  tactics: readonly MitreTacticName[];
  techniques: readonly string[];
}

export const WAF_INSIGHTS_RULES = {
  '990700': {
    title: 'Cliente de script com requisições liberadas pelo WAF em rota da aplicação',
    level: 10,
    tactics: ['Reconnaissance'],
    techniques: ['T1595'],
  },
  '990701': {
    title: 'Sondagem de caminhos sensíveis ou de administração liberada pelo WAF',
    level: 10,
    tactics: ['Reconnaissance'],
    techniques: ['T1595.003'],
  },
  '990702': {
    title: 'Mesma impressão TLS (JA4) espalhada em muitos endereços ou User-Agents',
    level: 10,
    tactics: ['Command and Control'],
    techniques: ['T1090.002'],
  },
  '990703': {
    title: 'Impressão TLS (JA4) nova para o cliente numa rota de autenticação ou sensível',
    level: 10,
    tactics: ['Credential Access'],
    techniques: ['T1110'],
  },
  '990704': {
    title: 'Enumeração de identificadores numa rota da aplicação',
    level: 12,
    tactics: ['Collection'],
    techniques: ['T1119'],
  },
  '990705': {
    title: 'Regra gerenciada do WAF casou em contagem e deixou a requisição passar',
    level: 10,
    tactics: ['Initial Access'],
    techniques: ['T1190'],
  },
} as const satisfies Record<WafInsightsRuleId, WafInsightsRule>;
