import type {
  WafBlockGuard,
  WafEntryKind,
  WafListOrigin,
  WafListUsage,
  WafReadState,
  WafStep,
} from '@verax/shared';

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

export const WAF_GUARD_LABELS: Readonly<Record<WafBlockGuard, string>> = {
  node_enabled: 'Recurso ligado no servidor',
  tenant_enabled: 'Bloqueio ligado para este cliente',
  blocker_ready: 'Pilha do bloqueio criada na conta',
  rule_present: 'Regra da Verax na Web ACL',
  single_ip_alert: 'Alerta com um IP único',
  single_address: 'Endereço único (/32 ou /128)',
  public_address: 'Endereço público (não privado nem reservado)',
  not_customer_allowed: 'Fora das listas de liberação do cliente',
  not_protected_list: 'Fora das listas "não bloquear"',
  not_cdn: 'Fora das faixas de CDN (CloudFront, Cloudflare)',
  not_never_list: 'Fora da lista "nunca bloquear" (saída da Verax, health checks)',
  not_trusted_source: 'Fora das fontes confiáveis do cliente',
  capacity: 'Lista da Verax abaixo do teto',
  not_shared: 'Sem sinal de IP compartilhado',
};

export const WAF_STEP_LABELS: Readonly<Record<WafStep, string>> = {
  count: 'Contar: o IP entra na lista e a regra só conta as requisições',
  challenge: 'Desafiar: a regra desafia o IP',
  block: 'Bloquear: a regra barra o IP',
};
