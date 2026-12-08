import { type FindingSource, WAF_IOC_JA4_RULE } from '@verax/shared';

/**
 * As regras de detecção por cliente (`DetectionRule`, `@verax/shared` `detection-rules.ts`), do lado do achado: um ID e
 * um título fixos por tipo, na faixa 990600 a 990699. O que é do cliente (o nome da regra, a rota, o limite, a lista) fica
 * no evento (`eventName`) e na evidência, nunca no título; a regra que gerou o achado vai no recurso
 * (`detection:<id da regra>`), e é ele que separa os casos e as exceções de uma regra das de outra.
 *
 * - 990600: o limite de requisições numa rota (`route_rate`), nos logs de acesso do ALB;
 * - 990601: um endereço de uma lista de IOCs (`ioc_match`) no tráfego do ALB;
 * - 990602: um endereço de uma lista de IOCs como origem de um alerta de outra fonte (o achado acompanha o alerta, com a
 *   fonte de log dele);
 * - 990603: uma impressão JA4 de uma lista de IOCs (`ja4`) no log do WAF lido de passagem (`waf-insights/`).
 *
 * O nível de cada achado é o da regra do cliente (de 5 a 12) e a técnica do MITRE, a dela (opcional): nada fixo aqui.
 */
export const TENANT_RULES = {
  '990600': { title: 'Limite de requisições numa rota ultrapassado', kind: 'route_rate' },
  '990601': { title: 'Endereço da lista de IOCs no tráfego do balanceador', kind: 'ioc_match' },
  '990602': { title: 'Endereço da lista de IOCs em outro alerta', kind: 'ioc_match' },
  [WAF_IOC_JA4_RULE]: { title: 'Impressão JA4 da lista de IOCs no log do WAF', kind: 'ioc_match' },
} as const;
export type TenantRuleId = keyof typeof TENANT_RULES;

export const ROUTE_RATE_RULE = '990600' satisfies TenantRuleId;
export const IOC_ALB_RULE = '990601' satisfies TenantRuleId;
export const IOC_FINDING_RULE = '990602' satisfies TenantRuleId;
export const IOC_JA4_RULE = WAF_IOC_JA4_RULE satisfies TenantRuleId;
export const TENANT_RULE_IDS: ReadonlySet<string> = new Set(Object.keys(TENANT_RULES));

/**
 * As fontes dos alertas em que o endereço de origem é procurado nas listas de IOCs (990602): as de detecção, em que o IP é
 * de quem agiu. Ficam de fora o ALB (o tráfego dele já é procurado inteiro, 990601) e os achados de postura e de
 * vulnerabilidade (Security Hub, Inspector, Access Analyzer), em que o IP não é de um atacante.
 */
export const IOC_FINDING_SOURCES = [
  'cloudtrail',
  'guardduty',
  'waf',
  'vpc_flow',
  'cloudwatch_logs',
  'gcp_audit',
  'cloudflare_audit',
  'cloudflare_waf',
  'wazuh_agent',
] as const satisfies readonly FindingSource[];

/** O recurso dos achados de uma regra do cliente. */
export const detectionResource = (ruleId: string): string => `detection:${ruleId}`;
