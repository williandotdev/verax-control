import { describe, expect, it } from 'vitest';
import {
  AUTOMATION_CHURN,
  diffEntries,
  isProtectedList,
  listOrigin,
  listUsage,
  type WafListUse,
} from './waf-classify.js';

const use = (action: WafListUse['action'], negated = false, priority = 1): WafListUse => ({
  webAcl: 'Api-Prod-Acl',
  webAclArn: 'arn:aws:wafv2:us-east-1:111111111111:regional/webacl/Api-Prod-Acl/x',
  rule: `Regra-${action}`,
  priority,
  action,
  negated,
});

describe('classificação das listas do WAF', () => {
  it('o uso pelas regras: liberação, bloqueio, desafio, contagem ou sem uso', () => {
    expect(listUsage([use('block')])).toBe('block');
    expect(listUsage([use('allow')])).toBe('allow');
    expect(listUsage([use('count')])).toBe('count');
    expect(listUsage([use('challenge')])).toBe('challenge');
    expect(listUsage([use('captcha')])).toBe('challenge');
    expect(listUsage([])).toBe('unused');
    expect(listUsage([use('none')])).toBe('unused');
  });

  it('o NOT inverte: Block com a lista negada é liberação; Allow negado não conta', () => {
    expect(listUsage([use('block', true)])).toBe('allow');
    expect(listUsage([use('allow', true)])).toBe('unused');
  });

  it('usos diferentes: vale o mais conservador (um IP liberado nunca é tratado como contido)', () => {
    expect(listUsage([use('block'), use('allow')])).toBe('allow');
    expect(listUsage([use('count'), use('block')])).toBe('block');
    expect(listUsage([use('count'), use('challenge')])).toBe('challenge');
  });

  it('a origem: Verax pelo prefixo, automação pelo nome, pela descrição ou pelo giro, e o resto manual', () => {
    expect(listOrigin('verax-bloqueio-v4', null, 0)).toBe('verax');
    expect(listOrigin('BloquerAuto', null, 0)).toBe('customer_automation');
    expect(listOrigin('Block-AutoJA4', null, 0)).toBe('customer_automation');
    expect(listOrigin('Lista', 'Preenchida pela automação de bloqueio', 0)).toBe('customer_automation');
    expect(listOrigin('BloquearNaApi', null, 0)).toBe('customer_manual');
    expect(listOrigin('BloquearNaApi', null, AUTOMATION_CHURN)).toBe('customer_automation');
    // "Do not auto-block" não é automação: é um pedido para não bloquear.
    expect(listOrigin('CloudFront-Voucher-Origins', 'CloudFront origin IPs. Do not auto-block.', 0)).toBe(
      'customer_manual',
    );
  });

  it('a lista que pede para não ser bloqueada', () => {
    expect(isProtectedList('CloudFront origin IPs for voucher CDN. Do not auto-block.')).toBe(true);
    expect(isProtectedList('Never block: health checks')).toBe(true);
    expect(isProtectedList('Não bloquear: parceiros')).toBe(true);
    expect(isProtectedList('IPs bloqueados manualmente')).toBe(false);
    expect(isProtectedList(null)).toBe(false);
  });

  it('a diferença entre leituras: entraram e saíram, sem repetição', () => {
    const active = [
      { id: 'a', value: '192.0.2.10/32' },
      { id: 'b', value: '192.0.2.11/32' },
    ];
    const diff = diffEntries(active, [
      { kind: 'ip', value: '192.0.2.11/32' },
      { kind: 'ip', value: '192.0.2.12/32' },
      { kind: 'ip', value: '192.0.2.12/32' },
    ]);
    expect(diff.added).toEqual([{ kind: 'ip', value: '192.0.2.12/32' }]);
    expect(diff.removed).toEqual(['a']);
    expect(diffEntries([], [])).toEqual({ added: [], removed: [] });
  });
});
