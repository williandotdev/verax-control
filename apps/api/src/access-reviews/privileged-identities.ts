import {
  type AccessIdentityKind,
  type AccessReason,
  type AccessReviewGap,
  ACCESS_IDENTITY_KINDS,
  ACCESS_REASONS,
  assetSchemas,
  awsAccountIdSchema,
  findingChangeSchema,
  inventoryRootSchema,
  MAX_ACCESS_REVIEW_ITEMS,
  parseInventoryError,
} from '@verax/shared';

/**
 * As identidades privilegiadas de um cliente, a partir do que o produto já lê, com as permissões que já tem (o produto só
 * lê e nunca remove acesso):
 *
 * - **root de cada conta AWS** (o retrato mais recente do inventário): sempre entra; com os motivos de risco do retrato
 *   (sem MFA, com chave) e "usada nos últimos 90 dias" quando há alerta do CloudTrail com a identidade `Root`;
 * - **usuários do IAM** do retrato com risco de acesso: console sem MFA, chave com mais de 90 dias ou sem uso;
 * - **usuários, papéis e grupos do IAM que receberam acesso de administrador ou IAM total**, vistos nos alertas do
 *   CloudTrail (a alteração reduzida do alerta, `Finding.change`): o papel de leitura não lê as políticas do IAM, então
 *   é só o que foi concedido desde que a Verax lê a trilha (lacuna `iam_policies_not_read`);
 * - **membros da Cloudflare que receberam papel de administrador**, vistos na auditoria (regra do produto 990313, de
 *   `cloudflare/cloudflare-rules.ts`): os membros não são listados (lacuna `cloudflare_members_not_read`);
 * - **administradores do painel** (`admin_cliente` ativos), com "sem MFA" quando for o caso.
 *
 * Fica só o mínimo da identidade (tipo, conta, ARN ou nome e os motivos), nunca o evento do log.
 */

export interface AccountSnapshot {
  accountId: string;
  snapshot: { root: unknown; items: unknown; errors: readonly string[]; truncated: boolean } | null;
}

export interface AdminGrantFinding {
  accountId: string;
  change: unknown;
}

export interface CloudflareGrantFinding {
  accountId: string;
  resource: string | null;
}

export interface PanelAdmin {
  name: string;
  email: string;
  twoFactorEnabled: boolean;
}

export interface PrivilegedSources {
  awsAccounts: readonly AccountSnapshot[];
  /** Contas AWS com alerta do CloudTrail feito pela root na janela de uso. */
  rootUsedIn: ReadonlySet<string>;
  adminGrants: readonly AdminGrantFinding[];
  cloudflareAccounts: number;
  cloudflareGrants: readonly CloudflareGrantFinding[];
  panelAdmins: readonly PanelAdmin[];
}

export interface PrivilegedIdentity {
  kind: AccessIdentityKind;
  accountId: string | null;
  identifier: string;
  label: string;
  reasons: AccessReason[];
}

/** A regra do produto (não do motor) da concessão de administrador a um membro da conta Cloudflare. */
export const CLOUDFLARE_ADMIN_GRANT_RULE = '990313';

/** As chamadas do IAM cuja alteração reduzida diz se foi concedido acesso de administrador (`Finding.change`). */
export const ADMIN_GRANT_EVENTS = [
  'AttachUserPolicy',
  'AttachRolePolicy',
  'AttachGroupPolicy',
  'PutUserPolicy',
  'PutRolePolicy',
  'PutGroupPolicy',
] as const;

const ADMIN_POLICY = /^arn:aws[a-z-]*:iam::aws:policy\/AdministratorAccess$/;
const IAM_FULL_POLICY = /^arn:aws[a-z-]*:iam::aws:policy\/IAMFullAccess$/;
const MAX_TEXT = 256;

const KIND_ORDER = new Map(ACCESS_IDENTITY_KINDS.map((kind, index) => [kind, index]));
const REASON_ORDER = new Map(ACCESS_REASONS.map((reason, index) => [reason, index]));

function clip(value: string, max = MAX_TEXT): string {
  return value.length > max ? value.slice(0, max) : value;
}

/** O que a alteração do alerta concedeu, e a quem; `null` quando não foi acesso de administrador. */
export function adminGrantOf(
  grant: AdminGrantFinding,
): { kind: 'iam_user' | 'iam_role' | 'iam_group'; name: string; reason: AccessReason } | null {
  const parsed = findingChangeSchema.safeParse(grant.change);
  if (!parsed.success) return null;
  const change = parsed.data;
  if (change.failed === true || change.eventSource !== 'iam.amazonaws.com') return null;
  const target = change.target;
  if (target === undefined || target.name === undefined) return null;
  if (target.kind !== 'iam_user' && target.kind !== 'iam_role' && target.kind !== 'iam_group') return null;
  const policyArn = change.values?.['policyArn'];
  let reason: AccessReason | null = null;
  if (change.eventName.startsWith('Attach') && typeof policyArn === 'string') {
    if (ADMIN_POLICY.test(policyArn)) reason = 'admin_granted';
    else if (IAM_FULL_POLICY.test(policyArn)) reason = 'iam_full_granted';
  } else if (change.eventName.startsWith('Put') && change.values?.['grantsEverything'] === true) {
    reason = 'admin_granted';
  }
  return reason === null ? null : { kind: target.kind, name: target.name, reason };
}

const ARN_TYPE = { iam_user: 'user', iam_role: 'role', iam_group: 'group' } as const;

/** A conta tem o formato da AWS (12 dígitos): só então o ARN é montado. */
function isAwsAccount(accountId: string): boolean {
  return awsAccountIdSchema.safeParse(accountId).success;
}

function iamArn(accountId: string, kind: keyof typeof ARN_TYPE, name: string): string {
  return isAwsAccount(accountId)
    ? `arn:aws:iam::${accountId}:${ARN_TYPE[kind]}/${name}`
    : `${ARN_TYPE[kind]}/${name}`;
}

/** As identidades privilegiadas e o que a foto não alcançou. */
export function privilegedIdentities(sources: PrivilegedSources): {
  items: PrivilegedIdentity[];
  gaps: AccessReviewGap[];
} {
  const found = new Map<string, PrivilegedIdentity>();
  const gaps: AccessReviewGap[] = [];
  const add = (identity: PrivilegedIdentity) => {
    const key = `${identity.kind}|${identity.identifier}`;
    const known = found.get(key);
    if (known === undefined) found.set(key, { ...identity, reasons: [...new Set(identity.reasons)] });
    else known.reasons = [...new Set([...known.reasons, ...identity.reasons])];
  };
  /** Usuário do IAM do retrato, pela conta e pelo nome: a concessão vista no alerta cai nele. */
  const usersByName = new Map<string, { arn: string; userName: string }>();

  if (sources.awsAccounts.length > 0) {
    gaps.push({ code: 'iam_policies_not_read', accountId: null });
    gaps.push({ code: 'credential_report_not_read', accountId: null });
  }

  for (const { accountId, snapshot } of sources.awsAccounts) {
    const rootReasons: AccessReason[] = ['root_account'];
    if (sources.rootUsedIn.has(accountId)) rootReasons.push('root_used');
    if (snapshot === null) {
      gaps.push({ code: 'aws_inventory_missing', accountId });
    } else {
      const sections = new Set(
        snapshot.errors.flatMap((value) => {
          const parsed = parseInventoryError(value);
          return parsed === null ? [] : [parsed.section];
        }),
      );
      if (sections.has('iam') || sections.has('root')) gaps.push({ code: 'aws_iam_refused', accountId });
      const root = inventoryRootSchema.safeParse(snapshot.root);
      if (root.success) {
        if (root.data.reasons.includes('root_without_mfa')) rootReasons.push('root_without_mfa');
        if (root.data.reasons.includes('root_access_keys')) rootReasons.push('root_access_keys');
      }
      const items = (snapshot.items ?? {}) as Record<string, unknown>;
      const users = Array.isArray(items['users']) ? items['users'] : [];
      const keys = Array.isArray(items['keys']) ? items['keys'] : [];
      if (snapshot.truncated && users.length >= 1000) gaps.push({ code: 'aws_iam_truncated', accountId });
      const keyReasons = new Map<string, AccessReason[]>();
      for (const raw of keys) {
        const key = assetSchemas.keys.safeParse(raw);
        if (!key.success || key.data.status !== 'Active') continue;
        const reasons = key.data.reasons.filter(
          (reason): reason is 'old_access_key' | 'unused_access_key' =>
            reason === 'old_access_key' || reason === 'unused_access_key',
        );
        if (reasons.length > 0) {
          keyReasons.set(key.data.userName, [...(keyReasons.get(key.data.userName) ?? []), ...reasons]);
        }
      }
      for (const raw of users) {
        const user = assetSchemas.users.safeParse(raw);
        if (!user.success) continue;
        usersByName.set(`${accountId}|${user.data.userName}`, user.data);
        const reasons: AccessReason[] = [...(keyReasons.get(user.data.userName) ?? [])];
        if (user.data.reasons.includes('console_without_mfa')) reasons.push('console_without_mfa');
        if (reasons.length === 0) continue;
        add({
          kind: 'iam_user',
          accountId,
          identifier: clip(user.data.arn, 512),
          label: clip(user.data.userName),
          reasons,
        });
      }
    }
    add({
      kind: 'aws_root',
      accountId,
      identifier: isAwsAccount(accountId) ? `arn:aws:iam::${accountId}:root` : `root:${accountId}`,
      label: `Root da conta ${accountId}`,
      reasons: rootReasons,
    });
  }

  for (const grant of sources.adminGrants) {
    const granted = adminGrantOf(grant);
    if (granted === null) continue;
    const known =
      granted.kind === 'iam_user' ? usersByName.get(`${grant.accountId}|${granted.name}`) : undefined;
    add({
      kind: granted.kind,
      accountId: grant.accountId,
      identifier: clip(known?.arn ?? iamArn(grant.accountId, granted.kind, granted.name), 512),
      label: clip(granted.name),
      reasons: [granted.reason],
    });
  }

  if (sources.cloudflareAccounts > 0) gaps.push({ code: 'cloudflare_members_not_read', accountId: null });
  for (const grant of sources.cloudflareGrants) {
    const resource = grant.resource?.trim() ?? '';
    if (resource === '') continue;
    add({
      kind: 'cloudflare_member',
      accountId: grant.accountId,
      identifier: clip(resource, 512),
      label: clip(resource),
      reasons: ['cloudflare_admin_granted'],
    });
  }

  for (const admin of sources.panelAdmins) {
    add({
      kind: 'panel_admin',
      accountId: null,
      identifier: clip(admin.email, 512),
      label: clip(admin.name),
      reasons: admin.twoFactorEnabled ? ['panel_admin'] : ['panel_admin', 'panel_without_mfa'],
    });
  }

  const items = [...found.values()]
    .map((item) => ({
      ...item,
      reasons: [...item.reasons].sort((a, b) => (REASON_ORDER.get(a) ?? 0) - (REASON_ORDER.get(b) ?? 0)),
    }))
    .sort(
      (a, b) =>
        (KIND_ORDER.get(a.kind) ?? 0) - (KIND_ORDER.get(b.kind) ?? 0) ||
        (a.accountId ?? '').localeCompare(b.accountId ?? '') ||
        a.label.localeCompare(b.label),
    );
  if (items.length > MAX_ACCESS_REVIEW_ITEMS) gaps.push({ code: 'items_truncated', accountId: null });
  return { items: items.slice(0, MAX_ACCESS_REVIEW_ITEMS), gaps };
}
