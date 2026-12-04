import { describe, expect, it } from 'vitest';
import { DiscoveryRunClients } from '../../src/aws/discovery/clients.js';
import { ReadOnlyViolation } from '../../src/aws/discovery/read-only.js';
import { parseIpSetArn, readRule, scanWaf } from '../../src/waf-blocks/waf-read.js';
import { awsError } from '../inventory/fake-aws.js';
import { customerWaf, fakeWaf, ipSetArn } from './fake-waf.js';

describe('leitura do WAF (só leitura, pelo papel)', () => {
  it('lê as Web ACLs, as regras na ordem, as listas e as impressões digitais', async () => {
    const waf = fakeWaf({ scopes: { 'REGIONAL:us-east-1': customerWaf() } });
    const scan = await scanWaf(waf.clients, ['us-east-1']);
    expect(scan.deniedAction).toBeNull();
    expect(scan.failures).toEqual([]);
    expect([...scan.complete].sort()).toEqual(['CLOUDFRONT:us-east-1', 'REGIONAL:us-east-1']);
    const [acl] = scan.webAcls;
    expect(acl?.name).toBe('Api-Prod-Acl');
    expect(acl?.defaultAction).toBe('block');
    expect(acl?.rules.map((rule) => [rule.name, rule.priority, rule.action])).toEqual([
      ['Allow-Office', 0, 'allow'],
      ['BloquearIPs', 1, 'block'],
      ['BloquearAuto', 5, 'block'],
      ['Block-AutoJA4', 6, 'block'],
      ['Limite-Por-IP', 8, 'block'],
      ['AWS-Common', 9, 'none'],
      ['Allow-Americas', 20, 'allow'],
    ]);
    const ja4 = acl?.rules.find((rule) => rule.name === 'Block-AutoJA4');
    expect(ja4?.fingerprints).toEqual([
      { kind: 'ja4', value: 't13d1516h2_8daaf6152771_b186095e22b6' },
      { kind: 'ja4', value: 't13d1517h2_8daaf6152771_b1ff8ab2d16f' },
    ]);
    const rate = acl?.rules.find((rule) => rule.name === 'Limite-Por-IP');
    expect(rate?.rateBased).toBe(true);
    expect(rate?.ipSets).toEqual([
      {
        arn: ipSetArn(
          'us-east-1',
          'REGIONAL',
          'CloudFront-Voucher-Origins',
          'bbbbbbbb-0000-4000-8000-000000000004',
        ),
        name: 'CloudFront-Voucher-Origins',
        negated: true,
      },
    ]);
    expect(acl?.rules.find((rule) => rule.name === 'AWS-Common')?.ruleGroup).toBe(true);
    expect(scan.ipSets.map((set) => [set.name, set.addresses])).toEqual([
      ['Office-Allowlist', ['198.51.100.10/32', '198.51.100.11/32']],
      ['BloquearNaApi', ['192.0.2.77/32', '203.0.113.0/24']],
      ['BloquerAuto', ['192.0.2.10/32', '192.0.2.11/32']],
      ['CloudFront-Voucher-Origins', ['198.51.100.200/32']],
    ]);
    // A lista que nenhuma regra usa não é lida (não barra nem libera nada).
    expect(scan.ipSets.find((set) => set.name === 'Sem-Uso')).toBeUndefined();
    // Só leitura: nenhum comando fora de List e Get.
    expect(new Set(waf.commands())).toEqual(
      new Set(['ListWebACLsCommand', 'GetWebACLCommand', 'GetIPSetCommand']),
    );
  });

  it('segue a paginação (NextMarker) das Web ACLs, e lê uma lista usada por duas regras uma vez só', async () => {
    const scope = customerWaf();
    const [first] = scope.webAcls;
    if (first === undefined) throw new Error('Web ACL ausente');
    scope.webAcls.push(
      { ...first, name: 'Api-Hml-Acl', id: 'aaaaaaaa-0000-4000-8000-000000000002' },
      { ...first, name: 'Api-Dev-Acl', id: 'aaaaaaaa-0000-4000-8000-000000000003' },
    );
    const waf = fakeWaf({ scopes: { 'REGIONAL:us-east-1': scope }, pageSize: 2 });
    const scan = await scanWaf(waf.clients, ['us-east-1']);
    expect(scan.webAcls.map((acl) => acl.name)).toEqual(['Api-Prod-Acl', 'Api-Hml-Acl', 'Api-Dev-Acl']);
    expect(
      waf.calls.filter((call) => call.command === 'ListWebACLsCommand' && call.input['Scope'] === 'REGIONAL'),
    ).toHaveLength(2);
    expect(waf.calls.filter((call) => call.command === 'GetIPSetCommand')).toHaveLength(4);
    expect(scan.ipSets).toHaveLength(4);
  });

  it('a pilha anterior ao modelo 5 (GetWebACL recusado): permission_missing com a ação', async () => {
    const waf = fakeWaf({
      scopes: { 'REGIONAL:us-east-1': customerWaf() },
      // O papel do modelo 4 só tem ListWebACLs: GetWebACL e GetIPSet são recusados.
      errors: {
        GetWebACLCommand: awsError('AccessDeniedException'),
        GetIPSetCommand: awsError('AccessDeniedException'),
      },
    });
    const scan = await scanWaf(waf.clients, ['us-east-1']);
    expect(scan.deniedAction).toBe('wafv2:GetWebACL');
    // O escopo CLOUDFRONT sem Web ACL não chega a pedir o GetWebACL: só ele fica lido.
    expect([...scan.complete]).toEqual(['CLOUDFRONT:us-east-1']);
    expect(scan.ipSets).toEqual([]);
  });

  it('uma região com falha deixa a leitura parcial; a região não habilitada não', async () => {
    const waf = fakeWaf({
      scopes: { 'REGIONAL:us-east-1': customerWaf(), 'REGIONAL:sa-east-1': customerWaf('sa-east-1') },
      errors: {
        'ListWebACLsCommand@sa-east-1': awsError('WAFInternalErrorException', 500),
        'ListWebACLsCommand@ap-east-1': awsError('UnrecognizedClientException'),
      },
    });
    const scan = await scanWaf(waf.clients, ['us-east-1', 'sa-east-1', 'ap-east-1']);
    expect(scan.failures).toEqual(['WAFInternalErrorException']);
    expect(scan.complete.has('REGIONAL:us-east-1')).toBe(true);
    expect(scan.complete.has('REGIONAL:sa-east-1')).toBe(false);
    expect(scan.complete.has('REGIONAL:ap-east-1')).toBe(false);
  });

  it('a trava de só leitura dos clientes da descoberta recusa uma escrita antes da rede', async () => {
    const waf = fakeWaf({ scopes: {} });
    const run = new DiscoveryRunClients(
      waf.factory(() => Promise.reject(new Error('x')), 'us-east-1'),
      'us-east-1',
      new AbortController().signal,
    );
    const { UpdateIPSetCommand } = await import('@aws-sdk/client-wafv2');
    expect(() =>
      run
        .wafv2('us-east-1')
        .send(
          new UpdateIPSetCommand({ Name: 'x', Id: 'y', Scope: 'REGIONAL', Addresses: [], LockToken: 'z' }),
        ),
    ).toThrow(ReadOnlyViolation);
    expect(waf.calls).toEqual([]);
  });

  it('o ARN do IP set e uma regra sem nome', () => {
    expect(parseIpSetArn('arn:aws:wafv2:us-east-1:111111111111:global/ipset/Lista/abc-123')).toEqual({
      region: 'us-east-1',
      accountId: '111111111111',
      scope: 'CLOUDFRONT',
      name: 'Lista',
      id: 'abc-123',
    });
    expect(parseIpSetArn('arn:aws:wafv2:us-east-1:111111111111:regional/webacl/Lista/abc')).toBeNull();
    expect(parseIpSetArn('arn:aws:s3:::bucket')).toBeNull();
    expect(readRule({ Name: undefined, Priority: 1, Statement: {}, VisibilityConfig: undefined })).toBeNull();
  });
});
