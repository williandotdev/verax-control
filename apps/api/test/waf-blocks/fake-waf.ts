import type { DiscoveryClientFactory } from '../../src/aws/discovery/clients.js';
import type { WafClients } from '../../src/waf-blocks/waf-read.js';
import { awsError } from '../inventory/fake-aws.js';

/**
 * Um WAF fictício para os testes dos bloqueios: Web ACLs com regras e IP sets por região e escopo, atendidos pelo nome
 * da classe do comando (`ListWebACLsCommand`, `GetWebACLCommand`, `ListIPSetsCommand`, `GetIPSetCommand`), com
 * paginação de verdade (`NextMarker`, de `pageSize` em `pageSize`). Toda chamada fica registrada; nada sai para a rede.
 * A conta é a fictícia `111111111111`, e os endereços são os de documentação (RFC 5737 e 3849).
 */

export const ACCOUNT = '111111111111';

export interface FakeRule {
  Name: string;
  Priority: number;
  Action?: Record<string, object>;
  OverrideAction?: Record<string, object>;
  Statement: Record<string, unknown>;
}

export interface FakeWebAcl {
  name: string;
  id: string;
  defaultAction?: 'allow' | 'block';
  rules: FakeRule[];
}

export interface FakeIpSet {
  name: string;
  id: string;
  description?: string;
  version?: 'IPV4' | 'IPV6';
  addresses: string[];
}

export interface FakeScope {
  webAcls: FakeWebAcl[];
  ipSets: FakeIpSet[];
}

export interface FakeWafAccount {
  /** Por `REGIONAL:<região>` ou `CLOUDFRONT:us-east-1`. */
  scopes: Record<string, FakeScope>;
  /** O erro de um comando (pelo nome) em toda região, ou numa (`GetWebACLCommand@sa-east-1`). */
  errors?: Record<string, Error>;
  pageSize?: number;
}

export function ipSetArn(region: string, scope: 'REGIONAL' | 'CLOUDFRONT', name: string, id: string): string {
  return `arn:aws:wafv2:${region}:${ACCOUNT}:${scope === 'CLOUDFRONT' ? 'global' : 'regional'}/ipset/${name}/${id}`;
}

export function webAclArn(
  region: string,
  scope: 'REGIONAL' | 'CLOUDFRONT',
  name: string,
  id: string,
): string {
  return `arn:aws:wafv2:${region}:${ACCOUNT}:${scope === 'CLOUDFRONT' ? 'global' : 'regional'}/webacl/${name}/${id}`;
}

/** A declaração de uma regra que usa um IP set. */
export function ipSetRef(
  region: string,
  name: string,
  id: string,
  scope: 'REGIONAL' | 'CLOUDFRONT' = 'REGIONAL',
) {
  return { IPSetReferenceStatement: { ARN: ipSetArn(region, scope, name, id) } };
}

/** A declaração que compara a impressão digital JA4 (como a AWS devolve: o texto em bytes). */
export function ja4Match(value: string) {
  return {
    ByteMatchStatement: {
      SearchString: new TextEncoder().encode(value),
      FieldToMatch: { JA4Fingerprint: { FallbackBehavior: 'NO_MATCH' } },
      TextTransformations: [{ Priority: 0, Type: 'NONE' }],
      PositionalConstraint: 'EXACTLY',
    },
  };
}

/**
 * O WAF de um cliente como o do caso real que motivou a tela (com nomes e endereços fictícios): uma liberação do
 * escritório primeiro, um bloqueio manual, a lista da automação (IPs com prazo de 24 h), a regra de JA4 da automação,
 * uma lista "não bloquear" da CDN e as liberações por região no fim.
 */
export function customerWaf(region = 'us-east-1'): FakeScope {
  return {
    webAcls: [
      {
        name: 'Api-Prod-Acl',
        id: 'aaaaaaaa-0000-4000-8000-000000000001',
        rules: [
          {
            Name: 'Allow-Office',
            Priority: 0,
            Action: { Allow: {} },
            Statement: ipSetRef(region, 'Office-Allowlist', 'bbbbbbbb-0000-4000-8000-000000000001'),
          },
          {
            Name: 'BloquearIPs',
            Priority: 1,
            Action: { Block: {} },
            Statement: ipSetRef(region, 'BloquearNaApi', 'bbbbbbbb-0000-4000-8000-000000000002'),
          },
          {
            Name: 'BloquearAuto',
            Priority: 5,
            Action: { Block: {} },
            Statement: ipSetRef(region, 'BloquerAuto', 'bbbbbbbb-0000-4000-8000-000000000003'),
          },
          {
            Name: 'Block-AutoJA4',
            Priority: 6,
            Action: { Block: {} },
            Statement: {
              OrStatement: {
                Statements: [
                  ja4Match('t13d1516h2_8daaf6152771_b186095e22b6'),
                  ja4Match('t13d1517h2_8daaf6152771_b1ff8ab2d16f'),
                ],
              },
            },
          },
          {
            Name: 'Limite-Por-IP',
            Priority: 8,
            Action: { Block: {} },
            Statement: {
              RateBasedStatement: {
                Limit: 1000,
                AggregateKeyType: 'IP',
                ScopeDownStatement: {
                  NotStatement: {
                    Statement: ipSetRef(
                      region,
                      'CloudFront-Voucher-Origins',
                      'bbbbbbbb-0000-4000-8000-000000000004',
                    ),
                  },
                },
              },
            },
          },
          {
            Name: 'AWS-Common',
            Priority: 9,
            OverrideAction: { None: {} },
            Statement: {
              ManagedRuleGroupStatement: { VendorName: 'AWS', Name: 'AWSManagedRulesCommonRuleSet' },
            },
          },
          {
            Name: 'Allow-Americas',
            Priority: 20,
            Action: { Allow: {} },
            Statement: { GeoMatchStatement: { CountryCodes: ['BR', 'US'] } },
          },
        ],
        defaultAction: 'block',
      },
    ],
    ipSets: [
      {
        name: 'Office-Allowlist',
        id: 'bbbbbbbb-0000-4000-8000-000000000001',
        addresses: ['198.51.100.10/32', '198.51.100.11/32'],
      },
      {
        name: 'BloquearNaApi',
        id: 'bbbbbbbb-0000-4000-8000-000000000002',
        addresses: ['203.0.113.0/24', '192.0.2.77/32'],
      },
      {
        name: 'BloquerAuto',
        id: 'bbbbbbbb-0000-4000-8000-000000000003',
        addresses: ['192.0.2.10/32', '192.0.2.11/32'],
      },
      {
        name: 'CloudFront-Voucher-Origins',
        id: 'bbbbbbbb-0000-4000-8000-000000000004',
        description: 'CloudFront origin IPs for voucher CDN. Do not auto-block.',
        addresses: ['198.51.100.200/32'],
      },
      {
        name: 'Sem-Uso',
        id: 'bbbbbbbb-0000-4000-8000-000000000005',
        version: 'IPV6',
        addresses: ['2001:DB8:0:0::1/128'],
      },
    ],
  };
}

export function fakeWaf(account: FakeWafAccount) {
  const calls: { region: string; command: string; input: Record<string, unknown> }[] = [];
  const pageSize = account.pageSize ?? 100;

  function page<T>(items: T[], marker: unknown): { items: T[]; next: string | undefined } {
    const start = typeof marker === 'string' ? Number(marker) : 0;
    const slice = items.slice(start, start + pageSize);
    const end = start + slice.length;
    return { items: slice, next: end < items.length ? String(end) : undefined };
  }

  function client(region: string) {
    const send = (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
      const name = command.constructor.name;
      const input = command.input;
      calls.push({ region, command: name, input });
      const error = account.errors?.[`${name}@${region}`] ?? account.errors?.[name];
      if (error !== undefined) return Promise.reject(error);
      const scope = input['Scope'] as 'REGIONAL' | 'CLOUDFRONT';
      const data = account.scopes[`${scope}:${region}`] ?? { webAcls: [], ipSets: [] };
      switch (name) {
        case 'ListWebACLsCommand': {
          const { items, next } = page(data.webAcls, input['NextMarker']);
          return Promise.resolve({
            WebACLs: items.map((acl) => ({
              Name: acl.name,
              Id: acl.id,
              ARN: webAclArn(region, scope, acl.name, acl.id),
            })),
            NextMarker: next,
          });
        }
        case 'GetWebACLCommand': {
          const acl = data.webAcls.find((item) => item.id === input['Id'] && item.name === input['Name']);
          if (acl === undefined) return Promise.reject(awsError('WAFNonexistentItemException'));
          return Promise.resolve({
            WebACL: {
              Name: acl.name,
              Id: acl.id,
              ARN: webAclArn(region, scope, acl.name, acl.id),
              DefaultAction: acl.defaultAction === 'block' ? { Block: {} } : { Allow: {} },
              Rules: acl.rules,
            },
            LockToken: 'token-de-leitura',
          });
        }
        case 'ListIPSetsCommand': {
          const { items, next } = page(data.ipSets, input['NextMarker']);
          return Promise.resolve({
            IPSets: items.map((set) => ({
              Name: set.name,
              Id: set.id,
              ARN: ipSetArn(region, scope, set.name, set.id),
              Description: set.description,
              LockToken: 'token-de-leitura',
            })),
            NextMarker: next,
          });
        }
        case 'GetIPSetCommand': {
          const set = data.ipSets.find((item) => item.id === input['Id'] && item.name === input['Name']);
          if (set === undefined) return Promise.reject(awsError('WAFNonexistentItemException'));
          return Promise.resolve({
            IPSet: {
              Name: set.name,
              Id: set.id,
              ARN: ipSetArn(region, scope, set.name, set.id),
              Description: set.description,
              IPAddressVersion: set.version ?? 'IPV4',
              Addresses: set.addresses,
            },
            LockToken: 'token-de-leitura',
          });
        }
        default:
          return Promise.reject(new Error(`comando inesperado no WAF falso: ${name}`));
      }
    };
    return { send };
  }

  const clients: WafClients = { wafv2: (region) => client(region) as never };
  /** A fábrica que a tarefa recebe: só o WAF (os outros serviços não são chamados). */
  const factory: DiscoveryClientFactory = () =>
    ({
      wafv2: (region: string) => client(region),
    }) as unknown as ReturnType<DiscoveryClientFactory>;
  return { clients, factory, calls, commands: () => calls.map((call) => call.command) };
}
