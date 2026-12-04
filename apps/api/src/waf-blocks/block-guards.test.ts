import { describe, expect, it } from 'vitest';
import { evaluateGuards, type GuardFacts, guardsPass, hostEntry, singleAddress } from './block-guards.js';

const facts = (overrides: Partial<GuardFacts> = {}): GuardFacts => ({
  nodeEnabled: true,
  tenantEnabled: true,
  blockerReady: true,
  rules: [
    {
      webAclName: 'Api-Prod-Acl',
      region: 'us-east-1',
      scope: 'REGIONAL',
      ruleName: 'Verax-Bloqueio',
      priority: 3,
      action: 'count',
      mode: 'block',
      step: 'count',
      allowRulesAfter: [],
      broadAllowsBefore: [],
    },
  ],
  ip: '198.51.100.50',
  ruleId: '990405',
  allowedBy: [],
  protectedBy: [],
  cdn: null,
  neverCidrs: [],
  trustedCidrs: [],
  openEntries: 0,
  maxEntries: 500,
  shared: { suspected: false, reasons: [] },
  confirmShared: false,
  ...overrides,
});

const failing = (overrides: Partial<GuardFacts>) =>
  evaluateGuards(facts(overrides))
    .filter((result) => !result.ok)
    .map((result) => result.guard);

describe('travas do bloqueio de um IP', () => {
  it('tudo certo: todas passam', () => {
    expect(guardsPass(evaluateGuards(facts()))).toBe(true);
  });

  it('só um endereço único (/32 ou /128), nunca faixa', () => {
    expect(failing({ ip: '198.51.100.0/24' })).toEqual(['single_address', 'public_address']);
    expect(singleAddress('198.51.100.0/24')).toBeNull();
    const v6 = singleAddress('2001:DB8::1');
    expect(v6 && hostEntry(v6)).toBe('2001:db8::1/128');
    const v4 = singleAddress('198.51.100.50');
    expect(v4 && hostEntry(v4)).toBe('198.51.100.50/32');
  });

  it.each([
    ['10.1.2.3', '10.0.0.0/8'],
    ['172.20.0.1', '172.16.0.0/12'],
    ['192.168.0.10', '192.168.0.0/16'],
    ['100.64.0.1', '100.64.0.0/10'],
    ['127.0.0.1', '127.0.0.0/8'],
    ['169.254.169.254', '169.254.0.0/16'],
    ['224.0.0.1', '224.0.0.0/4'],
    ['0.0.0.0', '0.0.0.0/8'],
    ['::1', '::1/128'],
    ['fe80::1', 'fe80::/10'],
    ['fd00::1', 'fc00::/7'],
  ])('recusa o endereço reservado %s', (ip, range) => {
    const results = evaluateGuards(facts({ ip }));
    expect(results.find((result) => result.guard === 'public_address')).toEqual({
      guard: 'public_address',
      ok: false,
      detail: range,
    });
  });

  it('nunca bloqueia liberações do cliente, listas "não bloquear", CDN, a lista do nó e as fontes confiáveis', () => {
    expect(failing({ allowedBy: ['Office-Allowlist'] })).toEqual(['not_customer_allowed']);
    expect(failing({ protectedBy: ['CloudFront-Voucher-Origins'] })).toEqual(['not_protected_list']);
    expect(failing({ cdn: 'cloudfront' })).toEqual(['not_cdn']);
    expect(failing({ neverCidrs: ['198.51.100.0/24'] })).toEqual(['not_never_list']);
    expect(failing({ trustedCidrs: ['198.51.100.50/32'] })).toEqual(['not_trusted_source']);
    // Uma faixa de outra versão não conta.
    expect(failing({ neverCidrs: ['2001:db8::/32'] })).toEqual([]);
  });

  it('o ataque distribuído e o alerta sem IP não têm bloqueio', () => {
    expect(failing({ ruleId: '990407' })).toEqual(['single_ip_alert']);
    expect(failing({ ip: null })).toEqual(['single_ip_alert', 'single_address', 'public_address']);
  });

  it('o teto da lista da Verax, a regra na Web ACL, a pilha e os interruptores', () => {
    expect(failing({ openEntries: 500 })).toEqual(['capacity']);
    expect(failing({ rules: [] })).toEqual(['rule_present']);
    expect(failing({ blockerReady: false, nodeEnabled: false, tenantEnabled: false })).toEqual([
      'node_enabled',
      'tenant_enabled',
      'blocker_ready',
    ]);
  });

  it('o IP compartilhado só passa com a confirmação explícita', () => {
    const shared = { suspected: true, reasons: ['3 usuários distintos'] };
    expect(failing({ shared })).toEqual(['not_shared']);
    expect(failing({ shared, confirmShared: true })).toEqual([]);
  });
});
