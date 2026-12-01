import { describe, expect, it } from 'vitest';
import { awsAlertTitle } from '../../src/alerts/aws-rule-titles.js';
import { parseCloudWatchAlert } from '../../src/alerts/cloudwatch-alert.js';
import {
  type FindingDraft,
  toCloudWatchFindingDraft,
  toFindingDraft,
} from '../../src/alerts/finding-draft.js';
import { parseWazuhAlert, WAF_INJECTION_RULES, type WazuhAwsAlert } from '../../src/alerts/wazuh-alert.js';
import { caseKeyOf, type CaseKeyInput } from '../../src/cases/case-key.js';
import { compileDetections } from '../../src/detection-rules/compile.js';
import { companionOf, IocWatch } from '../../src/detection-rules/ioc-findings.js';
import { ALFA, cloudWatchAlert, wafAlert } from './fixtures.js';

const INJECTION_RULE = {
  id: '100510',
  level: 8,
  description: 'Verax Control: Ataque de injeção barrado pelo WAF (203.0.113.50).',
  groups: ['verax_aws_waf', 'aws_waf', 'aws_waf_block', 'verax_waf_injection'],
  mitre: { id: ['T1190'], tactic: ['Initial Access'], technique: ['Exploit Public-Facing Application'] },
};
const BURST_RULE = {
  ...INJECTION_RULE,
  id: '100512',
  level: 12,
  description:
    'Verax Control: Ataques de injeção repetidos barrados pelo WAF vindos do mesmo IP (203.0.113.50).',
};

function injection(
  rule: Record<string, unknown>,
  options: Parameters<typeof wafAlert>[0] = {},
): WazuhAwsAlert {
  const document = { ...wafAlert(options), rule: { firedtimes: 1, mail: false, ...rule } };
  const parsed = parseWazuhAlert(document);
  if (!parsed.ok) throw new Error(parsed.reason);
  return parsed.alert;
}
const owner = { owned: true as const, tenantId: ALFA.tenantId, accountId: ALFA.accountId };
const HOUR = new Date(Math.floor(1793527200000 / 3_600_000) * 3_600_000).toISOString();

describe('injeção barrada pelo WAF (100510 a 100512)', () => {
  it('a identidade é a Web ACL e o IP, com a versão na hora cheia do registro', () => {
    expect(WAF_INJECTION_RULES).toEqual(['100510', '100511', '100512']);
    const alert = injection(INJECTION_RULE);
    expect(alert).toMatchObject({
      nativeId: 'painel/0000/203.0.113.50',
      findingId: 'painel/0000/203.0.113.50',
      lastSeenAt: HOUR,
      eventName: 'BLOCK:AWS-AWSManagedRulesCommonRuleSet',
    });
    const draft = toFindingDraft(alert, owner);
    const key = `wazuh/${ALFA.accountId}/waf:painel/0000/203.0.113.50:100510`;
    expect(draft).toMatchObject({
      sourceEventId: key,
      title: 'Ataque de injeção barrado pelo WAF',
      severity: 'medium',
      logSource: 'waf',
      sourceIp: '203.0.113.50',
      mitreTechniques: ['T1190'],
      recurrence: { lastSeenAt: HOUR, chainKey: key, sourceEventId: `${key}@${HOUR}` },
    });
  });

  it('a requisição seguinte do mesmo IP na mesma hora cai no mesmo achado; outro IP, outra Web ACL e a rajada, não', () => {
    const key = (alert: WazuhAwsAlert) => toFindingDraft(alert, owner).sourceEventId;
    const first = key(injection(INJECTION_RULE));
    expect(key(injection(INJECTION_RULE, { loggedAt: 1793527200000 + 60_000 }))).toBe(first);
    expect(key(injection(INJECTION_RULE, { clientIp: '203.0.113.51' }))).not.toBe(first);
    expect(
      key(
        injection(INJECTION_RULE, {
          webaclId: `arn:aws:wafv2:sa-east-1:${ALFA.accountId}:regional/webacl/outra/0001`,
        }),
      ),
    ).not.toBe(first);
    expect(toFindingDraft(injection(BURST_RULE), owner)).toMatchObject({
      severity: 'critical',
      title: 'Ataques de injeção repetidos barrados pelo WAF vindos do mesmo IP',
    });
  });

  it('sem a Web ACL no formato, vale a identidade da requisição (e a 80443 continua como era)', () => {
    const loose = injection(INJECTION_RULE, {
      webaclId: null,
      requestId: '1-00000000-000000000000000000000000',
    });
    expect(loose.nativeId).toBe('1793527200000/203.0.113.50/1-00000000-000000000000000000000000');
    expect(loose.lastSeenAt).toBeUndefined();
    const burst = parseWazuhAlert(wafAlert({ requestId: '1-00000000-000000000000000000000001' }));
    if (!burst.ok) throw new Error(burst.reason);
    expect(burst.alert.nativeId).toBe('1793527200000/203.0.113.50/1-00000000-000000000000000000000001');
  });
});

describe('logs das aplicações pelo CloudWatch Logs (100500 a 100504)', () => {
  it('o título do achado é o fixo da regra da Verax; o das regras do Wazuh segue a descrição', () => {
    const sql = parseCloudWatchAlert(
      cloudWatchAlert({
        level: 12,
        rule: {
          id: '100500',
          description: 'Verax Control: Erro de sintaxe SQL no log da aplicação (possível injeção de SQL).',
        },
        data: { level: 'error', msg: 'falha' },
      }),
    );
    if (!sql.ok) throw new Error(sql.reason);
    expect(toCloudWatchFindingDraft(sql.alert, owner)).toMatchObject({
      title: 'Erro de sintaxe SQL no log da aplicação',
      severity: 'critical',
      logSource: 'cloudwatch_logs',
      sourceIp: null,
    });
    expect(awsAlertTitle({ id: '100503', description: 'x' })).toBe(
      'Rajada de rejeições de promessa não tratadas no log da aplicação',
    );
    const generic = parseCloudWatchAlert(cloudWatchAlert());
    if (!generic.ok) throw new Error(generic.reason);
    expect(toCloudWatchFindingDraft(generic.alert, owner).title).toBe(
      'sshd: brute force trying to get access to the system.',
    );
  });
});

describe('endereço de uma lista de IOCs num alerta (990602)', () => {
  const RULE = '0193b7a4-6f1c-7a00-8000-0000000000d1';
  const LIST = '0193b7a4-6f1c-7a00-8000-0000000000d2';
  const NOW = new Date('2026-11-01T10:30:00.000Z');
  const [ioc] = compileDetections(
    [
      {
        id: RULE,
        kind: 'ioc_match',
        name: 'Endereços do incidente',
        spec: { specVersion: 1, listIds: [LIST], albTraffic: false, findings: true },
        level: 12,
        mitre: 'T1078',
        mode: 'alert',
        observeUntil: null,
      },
    ],
    new Map([[LIST, { kind: 'ip_cidr', purpose: 'ioc', values: ['198.51.100.0/24'] }]]),
    NOW,
  ).iocs;
  const original: FindingDraft = {
    tenantId: ALFA.tenantId,
    accountId: ALFA.accountId,
    source: 'wazuh',
    sourceEventId: `wazuh/${ALFA.accountId}/cloudtrail:evento:80254`,
    rawEventId: '1793527200.000001',
    occurredAt: '2026-11-01T10:07:31.000Z',
    severity: 'low',
    ruleId: '80254',
    ruleLevel: 5,
    title: 'Login no console com falha',
    logSource: 'cloudtrail',
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    resource: null,
    actorUser: 'arn:aws:iam::111111111111:user/dev',
    actorType: 'IAMUser',
    accessKeyId: null,
    sourceIp: '198.51.100.23',
    mitreTactics: [],
    mitreTechniques: [],
  };

  it('o achado acompanha o alerta: a conta, a fonte de log, o evento bruto e o endereço; a regra do cliente no recurso', () => {
    if (ioc === undefined) throw new Error('regra não compilada');
    const companion = companionOf(original, ioc, '198.51.100.23');
    expect(companion).toMatchObject({
      accountId: ALFA.accountId,
      source: 'wazuh',
      rawEventId: '1793527200.000001',
      ruleId: '990602',
      ruleLevel: 12,
      severity: 'critical',
      title: 'Endereço da lista de IOCs em outro alerta',
      logSource: 'cloudtrail',
      eventName: 'Endereços do incidente (alerta da regra 80254)',
      resource: `detection:${RULE}`,
      sourceIp: '198.51.100.23',
      mitreTechniques: ['T1078'],
    });
    expect(companion.sourceEventId).toMatch(/^detection\/ioc:[0-9a-f]{40}$/);
    expect(companion.recurrence).toEqual({
      lastSeenAt: '2026-11-01T10:00:00.000Z',
      chainKey: companion.sourceEventId,
      sourceEventId: `${companion.sourceEventId}@2026-11-01T10:00:00.000Z`,
    });
    // O mesmo endereço em outro alerta da mesma fonte cai na mesma chave; de outra fonte, em outra.
    expect(companionOf({ ...original, ruleId: '80255' }, ioc, '198.51.100.23').sourceEventId).toBe(
      companion.sourceEventId,
    );
    expect(companionOf({ ...original, logSource: 'waf' }, ioc, '198.51.100.23').sourceEventId).not.toBe(
      companion.sourceEventId,
    );
  });

  it('só os alertas de detecção com endereço entram na procura, e nunca os das regras por cliente', () => {
    expect(IocWatch.watches(original)).toBe(true);
    expect(IocWatch.watches({ ...original, sourceIp: null })).toBe(false);
    expect(IocWatch.watches({ ...original, logSource: 'alb' })).toBe(false);
    expect(IocWatch.watches({ ...original, logSource: 'inspector' })).toBe(false);
    expect(IocWatch.watches({ ...original, ruleId: '990602' })).toBe(false);
  });

  it('o caso: a regra do cliente e a rede, venha o endereço do ALB ou de outra fonte', () => {
    if (ioc === undefined) throw new Error('regra não compilada');
    const input = (draft: FindingDraft): CaseKeyInput => ({ ...draft, caseGroup: null });
    const fromTrail = caseKeyOf(input(companionOf(original, ioc, '198.51.100.23')));
    const fromAlb = caseKeyOf(
      input({ ...companionOf(original, ioc, '198.51.100.99'), ruleId: '990601', logSource: 'alb' }),
    );
    expect(fromTrail).toMatchObject({ family: 'ioc', queue: 'detection', tier: 'hc' });
    expect(fromTrail.parts).toEqual([
      { name: 'resource', value: `detection:${RULE}` },
      { name: 'network', value: 'ipv4:198.51.100.0/24' },
    ]);
    expect(fromAlb.groupKey).toBe(fromTrail.groupKey);
    const otherRule = caseKeyOf(
      input({ ...companionOf(original, ioc, '198.51.100.23'), resource: 'detection:outra' }),
    );
    expect(otherRule.groupKey).not.toBe(fromTrail.groupKey);
    // A injeção barrada pelo WAF separa por rede, como a rajada genérica.
    const waf = caseKeyOf(input(toFindingDraft(injection(BURST_RULE), owner)));
    expect(waf.parts.map((part) => part.name)).toEqual(['rule', 'resource', 'network']);
  });
});
