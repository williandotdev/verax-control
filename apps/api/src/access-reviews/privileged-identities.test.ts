import { describe, expect, it } from 'vitest';
import { adminGrantOf, privilegedIdentities, type PrivilegedSources } from './privileged-identities.js';

const ACCOUNT = '111111111111';
const OTHER = '222222222222';

const user = (userName: string, reasons: string[], mfaEnabled = true) => ({
  accountId: ACCOUNT,
  risk: reasons.length > 0 ? 'high' : 'none',
  reasons,
  userName,
  arn: `arn:aws:iam::${ACCOUNT}:user/time/${userName}`,
  createdAt: null,
  consoleAccess: true,
  mfaEnabled,
  activeKeys: 1,
});

const key = (userName: string, reasons: string[], status: 'Active' | 'Inactive' = 'Active') => ({
  accountId: ACCOUNT,
  risk: reasons.length > 0 ? 'medium' : 'none',
  reasons,
  id: 'AKIAEXEMPLO00000001',
  userName,
  status,
  createdAt: null,
  lastUsedAt: null,
});

const change = (eventName: string, target: object, values: object) => ({
  version: 1,
  eventSource: 'iam.amazonaws.com',
  eventName,
  target,
  values,
});

const empty: PrivilegedSources = {
  awsAccounts: [],
  rootUsedIn: new Set(),
  adminGrants: [],
  cloudflareAccounts: 0,
  cloudflareGrants: [],
  panelAdmins: [],
};

describe('identidades privilegiadas da revisão de acessos', () => {
  it('sem conta nem administrador: nada na foto e nenhuma lacuna', () => {
    expect(privilegedIdentities(empty)).toEqual({ items: [], gaps: [] });
  });

  it('a root de cada conta sempre entra, com o risco do retrato e o uso visto nos alertas', () => {
    const { items, gaps } = privilegedIdentities({
      ...empty,
      awsAccounts: [
        {
          accountId: ACCOUNT,
          snapshot: {
            root: {
              mfaEnabled: false,
              accessKeysPresent: true,
              risk: 'critical',
              reasons: ['root_without_mfa', 'root_access_keys'],
            },
            items: { users: [], keys: [] },
            errors: [],
            truncated: false,
          },
        },
        { accountId: OTHER, snapshot: null },
      ],
      rootUsedIn: new Set([ACCOUNT]),
    });
    expect(items).toEqual([
      {
        kind: 'aws_root',
        accountId: ACCOUNT,
        identifier: `arn:aws:iam::${ACCOUNT}:root`,
        label: `Root da conta ${ACCOUNT}`,
        reasons: ['root_account', 'root_used', 'root_without_mfa', 'root_access_keys'],
      },
      {
        kind: 'aws_root',
        accountId: OTHER,
        identifier: `arn:aws:iam::${OTHER}:root`,
        label: `Root da conta ${OTHER}`,
        reasons: ['root_account'],
      },
    ]);
    expect(gaps).toEqual([
      { code: 'iam_policies_not_read', accountId: null },
      { code: 'credential_report_not_read', accountId: null },
      { code: 'aws_inventory_missing', accountId: OTHER },
    ]);
  });

  it('usuários do IAM só com risco de acesso: console sem MFA e chave ativa antiga ou sem uso', () => {
    const { items } = privilegedIdentities({
      ...empty,
      awsAccounts: [
        {
          accountId: ACCOUNT,
          snapshot: {
            root: null,
            items: {
              users: [
                user('ana', ['console_without_mfa'], false),
                user('deploy', []),
                user('tranquilo', []),
                user('desligada', []),
              ],
              keys: [
                key('deploy', ['old_access_key', 'unused_access_key']),
                key('desligada', ['old_access_key'], 'Inactive'),
              ],
            },
            errors: ['iam:AccessDenied'],
            truncated: false,
          },
        },
      ],
    });
    const users = items.filter((item) => item.kind === 'iam_user');
    expect(users.map((item) => [item.label, item.reasons])).toEqual([
      ['ana', ['console_without_mfa']],
      ['deploy', ['old_access_key', 'unused_access_key']],
    ]);
    expect(users[0]?.identifier).toBe(`arn:aws:iam::${ACCOUNT}:user/time/ana`);
  });

  it('acesso de administrador e IAM total vistos nos alertas; a concessão a um usuário do retrato usa o ARN dele', () => {
    const { items } = privilegedIdentities({
      ...empty,
      awsAccounts: [
        {
          accountId: ACCOUNT,
          snapshot: {
            root: null,
            items: { users: [user('ana', [])], keys: [] },
            errors: [],
            truncated: false,
          },
        },
      ],
      adminGrants: [
        {
          accountId: ACCOUNT,
          change: change(
            'AttachUserPolicy',
            { kind: 'iam_user', name: 'ana' },
            { policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
          ),
        },
        {
          accountId: ACCOUNT,
          change: change(
            'AttachRolePolicy',
            { kind: 'iam_role', name: 'Ops' },
            { policyArn: 'arn:aws:iam::aws:policy/IAMFullAccess' },
          ),
        },
        {
          accountId: ACCOUNT,
          change: change('PutGroupPolicy', { kind: 'iam_group', name: 'Admins' }, { grantsEverything: true }),
        },
        // Política que não dá acesso de administrador, chamada recusada e alteração fora do formato: ficam de fora.
        {
          accountId: ACCOUNT,
          change: change(
            'AttachUserPolicy',
            { kind: 'iam_user', name: 'leitor' },
            { policyArn: 'arn:aws:iam::aws:policy/ReadOnlyAccess' },
          ),
        },
        {
          accountId: ACCOUNT,
          change: {
            ...change(
              'AttachUserPolicy',
              { kind: 'iam_user', name: 'recusado' },
              { policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
            ),
            failed: true,
          },
        },
        { accountId: ACCOUNT, change: { qualquer: 'coisa' } },
      ],
    });
    expect(items.filter((item) => item.kind !== 'aws_root')).toEqual([
      {
        kind: 'iam_user',
        accountId: ACCOUNT,
        identifier: `arn:aws:iam::${ACCOUNT}:user/time/ana`,
        label: 'ana',
        reasons: ['admin_granted'],
      },
      {
        kind: 'iam_role',
        accountId: ACCOUNT,
        identifier: `arn:aws:iam::${ACCOUNT}:role/Ops`,
        label: 'Ops',
        reasons: ['iam_full_granted'],
      },
      {
        kind: 'iam_group',
        accountId: ACCOUNT,
        identifier: `arn:aws:iam::${ACCOUNT}:group/Admins`,
        label: 'Admins',
        reasons: ['admin_granted'],
      },
    ]);
  });

  it('a mesma identidade vista duas vezes vira uma linha só, com os motivos juntos', () => {
    const grant = (policy: string) => ({
      accountId: ACCOUNT,
      change: change('AttachRolePolicy', { kind: 'iam_role', name: 'Ops' }, { policyArn: policy }),
    });
    const { items } = privilegedIdentities({
      ...empty,
      adminGrants: [
        grant('arn:aws:iam::aws:policy/IAMFullAccess'),
        grant('arn:aws:iam::aws:policy/AdministratorAccess'),
      ],
    });
    expect(items).toHaveLength(1);
    expect(items[0]?.reasons).toEqual(['admin_granted', 'iam_full_granted']);
  });

  it('Cloudflare: a concessão de administrador vista na auditoria e a lacuna dos membros', () => {
    const { items, gaps } = privilegedIdentities({
      ...empty,
      cloudflareAccounts: 1,
      cloudflareGrants: [
        { accountId: 'a'.repeat(32), resource: 'members:0123abcd' },
        { accountId: 'a'.repeat(32), resource: null },
      ],
    });
    expect(items).toEqual([
      {
        kind: 'cloudflare_member',
        accountId: 'a'.repeat(32),
        identifier: 'members:0123abcd',
        label: 'members:0123abcd',
        reasons: ['cloudflare_admin_granted'],
      },
    ]);
    expect(gaps).toEqual([{ code: 'cloudflare_members_not_read', accountId: null }]);
  });

  it('administradores do painel, com "sem MFA" quando for o caso', () => {
    const { items } = privilegedIdentities({
      ...empty,
      panelAdmins: [
        { name: 'Bruna', email: 'bruna@exemplo.com.br', twoFactorEnabled: true },
        { name: 'Carlos', email: 'carlos@exemplo.com.br', twoFactorEnabled: false },
      ],
    });
    expect(items.map((item) => [item.kind, item.identifier, item.reasons])).toEqual([
      ['panel_admin', 'bruna@exemplo.com.br', ['panel_admin']],
      ['panel_admin', 'carlos@exemplo.com.br', ['panel_admin', 'panel_without_mfa']],
    ]);
  });

  it('a foto tem teto, e o excesso vira lacuna', () => {
    const panelAdmins = Array.from({ length: 501 }, (_, index) => ({
      name: `Pessoa ${String(index).padStart(3, '0')}`,
      email: `p${index}@exemplo.com.br`,
      twoFactorEnabled: true,
    }));
    const { items, gaps } = privilegedIdentities({ ...empty, panelAdmins });
    expect(items).toHaveLength(500);
    expect(gaps).toEqual([{ code: 'items_truncated', accountId: null }]);
  });

  it('adminGrantOf ignora o que não é do IAM', () => {
    expect(
      adminGrantOf({
        accountId: ACCOUNT,
        change: {
          ...change('AttachUserPolicy', { kind: 'iam_user', name: 'x' }, {}),
          eventSource: 's3.amazonaws.com',
        },
      }),
    ).toBeNull();
  });
});
