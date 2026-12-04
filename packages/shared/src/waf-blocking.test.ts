import { describe, expect, it } from 'vitest';
import {
  awsBlockerRoleArn,
  canApproveWafBlock,
  parseBlockerSetsTag,
  wafBlockDurationMinutes,
  wafStepOf,
  wafVeraxRuleJson,
  wafVeraxSetArn,
} from './waf-blocking.js';

const IDS = [
  'a1b2c3d4-0000-4000-8000-000000000001',
  'a1b2c3d4-0000-4000-8000-000000000002',
  'a1b2c3d4-0000-4000-8000-000000000003',
  'a1b2c3d4-0000-4000-8000-000000000004',
];

describe('bloqueio no WAF com aprovação: o contrato', () => {
  it('o prazo escalonado: 15 min, 1 h e 24 h para o reincidente; com IP compartilhado, 15 min', () => {
    expect([0, 1, 2, 3, 10].map((previous) => wafBlockDurationMinutes(previous, false))).toEqual([
      15, 60, 1440, 1440, 1440,
    ]);
    expect(wafBlockDurationMinutes(5, true)).toBe(15);
    expect(wafBlockDurationMinutes(-1, false)).toBe(15);
  });

  it('quem aprova: a equipe da Verax e o administrador do cliente', () => {
    expect(canApproveWafBlock('admin_verax')).toBe(true);
    expect(canApproveWafBlock('admin_cliente')).toBe(true);
    expect(canApproveWafBlock('analista_cliente')).toBe(false);
    expect(canApproveWafBlock('leitura')).toBe(false);
  });

  it('a etiqueta das listas da pilha, e o que não tem o formato é recusado', () => {
    const tag = `sa-east-1 REGIONAL ${IDS.join(' ')}`;
    const sets = parseBlockerSetsTag(tag);
    expect(sets).toEqual({
      region: 'sa-east-1',
      scope: 'REGIONAL',
      block: { IPV4: IDS[0], IPV6: IDS[1] },
      challenge: { IPV4: IDS[2], IPV6: IDS[3] },
    });
    for (const bad of [
      null,
      undefined,
      '',
      `sa-east-1 REGIONAL ${IDS.slice(0, 3).join(' ')}`,
      `sa-east-1 GLOBAL ${IDS.join(' ')}`,
      `../x REGIONAL ${IDS.join(' ')}`,
      `sa-east-1 REGIONAL ${IDS.join(' ')} extra`,
      `sa-east-1 REGIONAL ${IDS.slice(0, 3).join(' ')} ID$(x)`,
    ]) {
      expect(parseBlockerSetsTag(bad)).toBeNull();
    }
    if (sets === null) return;
    expect(wafVeraxSetArn('111111111111', sets, 'block', 'IPV4')).toBe(
      `arn:aws:wafv2:sa-east-1:111111111111:regional/ipset/verax-bloqueio-v4/${IDS[0]}`,
    );
    const cloudfront = parseBlockerSetsTag(`us-east-1 CLOUDFRONT ${IDS.join(' ')}`);
    expect(cloudfront && wafVeraxSetArn('111111111111', cloudfront, 'challenge', 'IPV6')).toBe(
      `arn:aws:wafv2:us-east-1:111111111111:global/ipset/verax-desafio-v6/${IDS[3]}`,
    );
    expect(awsBlockerRoleArn('111111111111')).toBe(
      'arn:aws:iam::111111111111:role/verax/verax-control-blocker',
    );
  });

  it('a regra para colar começa contando, com as duas listas de bloqueio', () => {
    const json = JSON.parse(wafVeraxRuleJson({ IPV4: 'arn:v4', IPV6: 'arn:v6' }, 3)) as Record<
      string,
      unknown
    >;
    expect(json).toMatchObject({
      Name: 'Verax-Bloqueio',
      Priority: 3,
      Action: { Count: {} },
      Statement: {
        OrStatement: {
          Statements: [
            { IPSetReferenceStatement: { ARN: 'arn:v4' } },
            { IPSetReferenceStatement: { ARN: 'arn:v6' } },
          ],
        },
      },
    });
    expect(JSON.parse(wafVeraxRuleJson({ IPV4: 'a', IPV6: 'b' }, 1, 'Block'))).toMatchObject({
      Action: { Block: {} },
    });
  });

  it('o degrau pela ação da regra', () => {
    expect(wafStepOf('count')).toBe('count');
    expect(wafStepOf('block')).toBe('block');
    expect(wafStepOf('challenge')).toBe('challenge');
    expect(wafStepOf('captcha')).toBe('challenge');
    expect(wafStepOf('allow')).toBeNull();
    expect(wafStepOf('none')).toBeNull();
  });
});
