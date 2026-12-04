import type { WafWebAclSummary } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { suggestedPriority, veraxRulesOf } from './verax-rules.js';

const rule = (
  name: string,
  priority: number,
  action: 'allow' | 'block' | 'count',
  ipSets: string[] = [],
) => ({
  name,
  priority,
  action,
  ipSets: ipSets.map((set) => ({ name: set, negated: false })),
  fingerprints: 0,
  rateBased: false,
  ruleGroup: false,
});

const acl = (rules: WafWebAclSummary['rules']): WafWebAclSummary => ({
  name: 'Api-Prod-Acl',
  region: 'us-east-1',
  scope: 'REGIONAL',
  defaultAction: 'block',
  rules,
  readAt: '2026-12-03T12:00:00.000Z',
});

describe('a regra da Verax na Web ACL', () => {
  it('o degrau e a posição certa: depois da liberação por lista, antes da liberação por país', () => {
    const rules = veraxRulesOf([
      acl([
        rule('Allow-Office', 0, 'allow', ['Office-Allowlist']),
        rule('BloquearIPs', 1, 'block', ['BloquearNaApi']),
        rule('Verax-Bloqueio', 2, 'count', ['verax-bloqueio-v4', 'verax-bloqueio-v6']),
        rule('Verax-Desafio', 3, 'count', ['verax-desafio-v4']),
        rule('Allow-Americas', 20, 'allow'),
      ]),
    ]);
    expect(rules).toEqual([
      expect.objectContaining({
        ruleName: 'Verax-Bloqueio',
        mode: 'block',
        step: 'count',
        allowRulesAfter: [],
        broadAllowsBefore: [],
      }),
      expect.objectContaining({ ruleName: 'Verax-Desafio', mode: 'challenge', step: 'count' }),
    ]);
  });

  it('a posição errada: antes da liberação do escritório, ou depois da liberação ampla', () => {
    const [early] = veraxRulesOf([
      acl([
        rule('Verax-Bloqueio', 0, 'block', ['verax-bloqueio-v4']),
        rule('Allow-Office', 1, 'allow', ['Office-Allowlist']),
      ]),
    ]);
    expect(early).toMatchObject({ step: 'block', allowRulesAfter: ['Allow-Office'] });
    const [late] = veraxRulesOf([
      acl([rule('Allow-Americas', 0, 'allow'), rule('Verax-Bloqueio', 5, 'block', ['verax-bloqueio-v4'])]),
    ]);
    expect(late).toMatchObject({ broadAllowsBefore: ['Allow-Americas'] });
  });

  it('a prioridade sugerida: a primeira livre depois da última liberação por lista', () => {
    expect(
      suggestedPriority(
        acl([
          rule('Allow-Office', 0, 'allow', ['Office-Allowlist']),
          rule('BloquearIPs', 1, 'block', ['B']),
          rule('Allow-Americas', 20, 'allow'),
        ]),
      ),
    ).toBe(2);
    expect(suggestedPriority(acl([]))).toBe(0);
  });
});
