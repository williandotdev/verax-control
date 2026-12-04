import type { WafEntryKind, WafListOrigin, WafListUsage, WafReadState } from '@verax/shared';

export const WAF_USAGE_LABELS: Readonly<Record<WafListUsage, string>> = {
  block: 'Bloqueio',
  allow: 'Liberação',
  challenge: 'Desafio',
  count: 'Só contagem',
  unused: 'Sem uso',
};

export const WAF_ORIGIN_LABELS: Readonly<Record<WafListOrigin, string>> = {
  customer_automation: 'Automação do cliente',
  customer_manual: 'Manual do cliente',
  verax: 'Verax',
};

export const WAF_KIND_LABELS: Readonly<Record<WafEntryKind, string>> = {
  ip: 'IP ou faixa',
  ja4: 'JA4',
  ja3: 'JA3',
};

export const WAF_READ_STATE_LABELS: Readonly<Record<WafReadState, string>> = {
  ok: 'Lida',
  partial: 'Lida em parte',
  permission_missing: 'Pilha desatualizada',
  failed: 'Última leitura falhou',
  pending: 'Ainda não lida',
};
