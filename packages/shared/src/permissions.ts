/**
 * Papéis e matriz de permissões (T2.4). Fonte única para a API (que nega por padrão) e para o painel (que
 * esconde o que o usuário não pode fazer). Esconder no painel é conforto; quem decide é a API.
 */
export const ROLES = ['admin_verax', 'admin_cliente', 'analista_cliente', 'leitura'] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_LABELS: Readonly<Record<Role, string>> = {
  admin_verax: 'Administrador Verax',
  admin_cliente: 'Administrador',
  analista_cliente: 'Analista',
  leitura: 'Somente leitura',
};

const ALL: readonly Role[] = ROLES;
const VERAX: readonly Role[] = ['admin_verax'];
const ADMINS: readonly Role[] = ['admin_verax', 'admin_cliente'];
const OPERATORS: readonly Role[] = ['admin_verax', 'admin_cliente', 'analista_cliente'];

/** `recurso:ação` → papéis autorizados. Uma permissão nova entra aqui antes de ser usada numa rota. */
export const PERMISSIONS = {
  // Cadastros (E3)
  'tenants:read': VERAX,
  'tenants:write': VERAX,
  'users:read': ADMINS,
  'users:write': ADMINS,
  'cloud_accounts:read': ALL,
  'cloud_accounts:write': ADMINS,
  // Colar, trocar e remover a credencial de leitura de uma conta (token do Cloudflare; fase 2, decisão D-4).
  'cloud_credentials:write': ADMINS,
  'protected_resources:read': ALL,
  'protected_resources:write': ADMINS,
  'alert_exceptions:read': ALL,
  'alert_exceptions:write': OPERATORS,
  // Dados (E5) e telas (E7)
  'tower:read': ALL,
  'reports:read': ALL,
  'findings:read': ALL,
  'findings:triage': OPERATORS,
  'incidents:read': ALL,
  'incidents:write': OPERATORS,
  'posture:read': ALL,
  'assets:read': ALL,
  'audit:read': ADMINS,
  // Agentes do Wazuh nas instâncias do cliente: todos veem a lista e as instruções; a senha de registro, só quem
  // administra.
  'agents:read': ALL,
  'agents:enroll': ADMINS,
  // Plano do nó e uso do cliente (fase 2, PR-18): só leitura, para quem administra.
  'plan:read': ADMINS,
  // Preferência de aviso por e-mail da própria pessoa (fase 2, PR-17'): todos leem a sua; mudar é de quem recebe os
  // avisos de incidente (administradores e analistas). A equipe da Verax passa pela matriz, mas a API responde que ela
  // não recebe avisos dos clientes.
  'notification_preferences:read': ALL,
  'notification_preferences:write': OPERATORS,
  // Contato de escalonamento do próprio cliente (D8): quem administra o cliente lê, troca e pede a confirmação de novo.
  // A equipe da Verax também muda pelo cadastro de clientes (`tenants:write`).
  'escalation_contact:read': ADMINS,
  'escalation_contact:write': ADMINS,
  // Só o histórico do plano (fase 2, PR-20): os filtros de período de achados e relatórios são de todos os papéis.
  'plan_history:read': ALL,
  // Exclusivas da Verax
  'session:switch_tenant': VERAX,
  'unowned_alerts:read': VERAX,
} as const satisfies Record<string, readonly Role[]>;

export type Permission = keyof typeof PERMISSIONS;

/**
 * Plano de correções e aceite de risco (08/12/2026; `remediation.ts`): quem faz o quê. Fica fora de `PERMISSIONS` de
 * propósito: uma permissão nova iria no `/v1/me`, cuja lista é um enum fechado no painel de antes. As rotas pedem
 * `posture:read` (todos os papéis leem o plano e os aceites), e o service confere o papel por esta tabela.
 */
export const REMEDIATION_ROLES = {
  /** Criar a ação (a partir de uma origem), priorizar, dar prazo e mês, editar o texto e cancelar: a Verax. */
  plan: VERAX,
  /** Definir o responsável: o administrador do cliente. */
  assign: ['admin_cliente'],
  /** Atualizar o status de qualquer ação do cliente, inclusive cancelar. */
  status: ['admin_cliente'],
  /** Atualizar o status (menos cancelar) das ações em que é o responsável. */
  ownStatus: ['admin_cliente', 'analista_cliente'],
  /** Aceitar um risco e revogar o aceite: o cliente decide, pelo administrador. */
  acceptRisk: ['admin_cliente'],
} as const satisfies Record<string, readonly Role[]>;

export type RemediationAbility = keyof typeof REMEDIATION_ROLES;

export function canRemediation(role: Role, ability: RemediationAbility): boolean {
  return (REMEDIATION_ROLES[ability] as readonly Role[]).includes(role);
}

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return PERMISSIONS[permission].includes(role);
}

export function permissionsOf(role: Role): Permission[] {
  return (Object.keys(PERMISSIONS) as Permission[]).filter((permission) => hasPermission(role, permission));
}
