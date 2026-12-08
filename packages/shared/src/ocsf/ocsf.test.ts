import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { CLOSE_REASONS, FINDING_SEVERITIES, FINDING_STATUSES } from '../findings.js';
import { CLOSE_REASONS_BY_STATUS } from '../finding-triage.js';
import { INCIDENT_STATUSES, incidentTitleOf } from '../incidents.js';
import { validateJsonSchema, UnsupportedKeywordError } from './json-schema.js';
import {
  findingToOcsf,
  incidentToOcsf,
  ocsfAttacks,
  type OcsfContext,
  type OcsfFindingInput,
  type OcsfIncidentInput,
  type OcsfRecord,
} from './ocsf-convert.js';
import {
  OCSF_ACCOUNT_TYPES,
  OCSF_ANALYTIC_RULE,
  OCSF_CLOSE_REASON,
  OCSF_FINDING_STATUS,
  OCSF_INCIDENT_STATUS,
  OCSF_INCIDENT_VERDICT,
  OCSF_OBSERVABLE_TYPES,
  OCSF_SEVERITY,
  OCSF_VERSION,
  ocsfActivityOf,
} from './ocsf-enums.js';
import { OCSF_EXPORT_PAGE, ocsfExportQuerySchema } from './ocsf-export.js';

type JsonSchema = { [keyword: string]: unknown };

/** O recorte do esquema oficial (`schema/README.md`). */
const schema = (file: string): JsonSchema =>
  JSON.parse(readFileSync(new URL(`./schema/${file}`, import.meta.url), 'utf8')) as JsonSchema;

const SCHEMAS = {
  detection: schema('detection_finding.json'),
  detectionCloud: schema('detection_finding.cloud.json'),
  vulnerability: schema('vulnerability_finding.json'),
  vulnerabilityCloud: schema('vulnerability_finding.cloud.json'),
  incident: schema('incident_finding.json'),
};

/** O esquema da classe e dos perfis que o registro declara. */
function schemaOf(record: OcsfRecord): JsonSchema {
  const cloud = record.metadata.profiles?.includes('cloud') === true;
  switch (record.class_uid) {
    case 2004:
      return cloud ? SCHEMAS.detectionCloud : SCHEMAS.detection;
    case 2002:
      return cloud ? SCHEMAS.vulnerabilityCloud : SCHEMAS.vulnerability;
    case 2005:
      if (cloud) throw new Error('incidente não leva o perfil cloud');
      return SCHEMAS.incident;
  }
}

/** Confere o registro como o SIEM o recebe (a linha em JSON) contra o esquema oficial e as regras do OCSF fora dele. */
function expectValidOcsf(record: OcsfRecord): void {
  const line = JSON.parse(JSON.stringify(record)) as OcsfRecord;
  expect(validateJsonSchema(schemaOf(line), line)).toEqual([]);
  // Regras do OCSF que o JSON Schema não carrega.
  expect(line.type_uid).toBe(line.class_uid * 100 + line.activity_id);
  expect(line.category_uid).toBe(2);
  expect(line.metadata.version).toBe(OCSF_VERSION);
  expect('cloud' in line).toBe(line.metadata.profiles?.includes('cloud') === true);
  // O nome do observável aponta um atributo do próprio registro, com o valor lá (o OCSF o define como ponteiro).
  for (const item of line.observables ?? [])
    expect(valuesAt(line, item.name), item.name).toContain(item.value);
  // Nada de log bruto, em lugar nenhum do registro.
  expect(JSON.stringify(line)).not.toMatch(/"raw_data|"rawEvent|"raw_event/);
}

/** Os valores no caminho (`evidences.src_endpoint.ip`), atravessando as listas, como o consumidor do OCSF resolve. */
function valuesAt(node: unknown, path: string): unknown[] {
  let nodes: unknown[] = [node];
  for (const key of path.split('.')) {
    nodes = nodes.flatMap((item) => {
      const value =
        item !== null && typeof item === 'object' ? (item as Record<string, unknown>)[key] : undefined;
      if (value === undefined) return [];
      return Array.isArray(value) ? (value as unknown[]) : [value];
    });
  }
  return nodes;
}

const T0 = new Date('2026-11-30T12:00:00.000Z');
const minutes = (n: number) => new Date(T0.getTime() + n * 60_000);
const CONTEXT: OcsfContext = {
  tenantId: '0193a1b2-0000-7000-8000-0000000000aa',
  panelOrigin: 'https://painel.example.com',
};

function finding(overrides: Partial<OcsfFindingInput> = {}): OcsfFindingInput {
  return {
    id: '0193a1b2-0000-7000-8000-000000000001',
    accountId: '111111111111',
    logSource: 'cloudtrail',
    occurredAt: T0,
    lastSeenAt: null,
    createdAt: minutes(2),
    updatedAt: minutes(2),
    triagedAt: null,
    severity: 'high',
    status: 'new',
    closeReason: null,
    title: 'AWS CloudTrail: trilha desligada',
    ruleId: '80202',
    eventName: 'StopLogging',
    region: 'sa-east-1',
    resource: 'arn:aws:cloudtrail:sa-east-1:111111111111:trail/principal',
    actorUser: 'deploy-bot',
    actorType: 'IAMUser',
    accessKeyId: 'DEMOKEY0000000000001',
    sourceIp: '203.0.113.10',
    mitreTactics: ['Defense Evasion'],
    mitreTechniques: ['T1562.008'],
    incidentId: null,
    vulnerability: false,
    ...overrides,
  };
}

function incident(overrides: Partial<OcsfIncidentInput> = {}): OcsfIncidentInput {
  return {
    id: '0193a1b2-0000-7000-8000-0000000000f1',
    severity: 'critical',
    status: 'open',
    riskScore: 87,
    findingCount: 2,
    firstSeenAt: T0,
    lastSeenAt: minutes(30),
    resolvedAt: null,
    createdAt: minutes(40),
    updatedAt: minutes(40),
    keys: ['ip:203.0.113.10', 'user:deploy-bot', 'key:DEMOKEY0000000000001', 'resource:arn:aws:s3:::dados'],
    accounts: ['111111111111', '222222222222', 'agent:001'],
    resources: ['arn:aws:s3:::dados'],
    mitreTactics: ['Defense Evasion', 'Impact'],
    mitreTechniques: ['T1562.008', 'T1485'],
    assignee: { id: 'usr_analista', name: 'Analista Demo' },
    confirmed: true,
    findings: [finding(), finding({ id: '0193a1b2-0000-7000-8000-000000000002', occurredAt: minutes(30) })],
    ...overrides,
  };
}

describe('tabela única: Verax → OCSF', () => {
  it('cobre toda severidade, status e desfecho da Verax', () => {
    for (const severity of FINDING_SEVERITIES) expect(OCSF_SEVERITY[severity]).toBeDefined();
    for (const status of FINDING_STATUSES) expect(OCSF_FINDING_STATUS[status]).toBeDefined();
    for (const status of INCIDENT_STATUSES) expect(OCSF_INCIDENT_STATUS[status]).toBeDefined();
    for (const reason of CLOSE_REASONS) expect(OCSF_CLOSE_REASON[reason]).toBeDefined();
  });

  it('a severidade tem o mesmo nome nos dois lados, do mais grave ao mais leve', () => {
    expect(Object.fromEntries(FINDING_SEVERITIES.map((s) => [s, OCSF_SEVERITY[s]]))).toEqual({
      critical: { id: 5, caption: 'Critical' },
      high: { id: 4, caption: 'High' },
      medium: { id: 3, caption: 'Medium' },
      low: { id: 2, caption: 'Low' },
    });
  });

  it('o status do alerta vira New, In Progress, Suppressed e Resolved, com a atividade do registro', () => {
    expect(OCSF_FINDING_STATUS).toEqual({
      new: { status: { id: 1, caption: 'New' }, activity: 'create' },
      investigating: { status: { id: 2, caption: 'In Progress' }, activity: 'update' },
      legitimate: { status: { id: 3, caption: 'Suppressed' }, activity: 'close' },
      resolved: { status: { id: 4, caption: 'Resolved' }, activity: 'close' },
    });
    expect(OCSF_INCIDENT_STATUS).toEqual({
      open: { status: { id: 1, caption: 'New' }, activity: 'create' },
      investigating: { status: { id: 2, caption: 'In Progress' }, activity: 'update' },
      resolved: { status: { id: 4, caption: 'Resolved' }, activity: 'close' },
    });
  });

  it('o desfecho: o legítimo fica suprimido e o resolvido, resolvido, com o veredito de cada motivo', () => {
    expect(
      Object.fromEntries(CLOSE_REASONS.map((reason) => [reason, OCSF_CLOSE_REASON[reason].verdict.caption])),
    ).toEqual({
      false_positive: 'False Positive',
      expected: 'Benign',
      duplicate: 'Duplicate',
      true_positive: 'True Positive',
      contained: 'True Positive',
    });
    for (const reason of CLOSE_REASONS_BY_STATUS.legitimate) {
      const record = findingToOcsf(finding({ status: 'legitimate', closeReason: reason }), CONTEXT);
      expect([record.status_id, record.status_code]).toEqual([3, `legitimate/${reason}`]);
      expect(record.status_detail).toBe(OCSF_CLOSE_REASON[reason].detail);
    }
    for (const reason of CLOSE_REASONS_BY_STATUS.resolved) {
      const record = findingToOcsf(finding({ status: 'resolved', closeReason: reason }), CONTEXT);
      expect([record.status_id, record.status_code]).toEqual([4, `resolved/${reason}`]);
    }
  });

  it('Create só no item que nunca mudou depois de gravado; o que mudou (reaberto, versão nova) é Update', () => {
    const item = { createdAt: T0, updatedAt: T0 };
    expect(ocsfActivityOf('create', item)).toBe('create');
    expect(ocsfActivityOf('create', { ...item, triagedAt: null })).toBe('create');
    expect(ocsfActivityOf('create', { ...item, updatedAt: minutes(1) })).toBe('update');
    expect(ocsfActivityOf('create', { ...item, triagedAt: T0 })).toBe('update');
    expect(ocsfActivityOf('update', item)).toBe('update');
    expect(ocsfActivityOf('close', { ...item, updatedAt: minutes(1) })).toBe('close');
  });

  it('todo número da tabela existe na lista do esquema oficial', () => {
    const enumOf = (schemaJson: JsonSchema, ...path: string[]): unknown[] => {
      let node: unknown = schemaJson;
      for (const key of path) node = (node as Record<string, unknown>)[key];
      return (node as { enum: unknown[] }).enum;
    };
    for (const cls of [SCHEMAS.detectionCloud, SCHEMAS.vulnerabilityCloud, SCHEMAS.incident]) {
      for (const severity of Object.values(OCSF_SEVERITY)) {
        expect(enumOf(cls, 'properties', 'severity_id')).toContain(severity.id);
      }
    }
    for (const cls of [SCHEMAS.detectionCloud, SCHEMAS.vulnerabilityCloud]) {
      for (const { status } of Object.values(OCSF_FINDING_STATUS)) {
        expect(enumOf(cls, 'properties', 'status_id')).toContain(status.id);
      }
    }
    for (const { status } of Object.values(OCSF_INCIDENT_STATUS)) {
      expect(enumOf(SCHEMAS.incident, 'properties', 'status_id')).toContain(status.id);
    }
    for (const { verdict } of Object.values(OCSF_CLOSE_REASON)) {
      expect(enumOf(SCHEMAS.incident, 'properties', 'verdict_id')).toContain(verdict.id);
    }
    expect(enumOf(SCHEMAS.incident, 'properties', 'verdict_id')).toContain(OCSF_INCIDENT_VERDICT.id);
    for (const type of Object.values(OCSF_OBSERVABLE_TYPES)) {
      expect(enumOf(SCHEMAS.detectionCloud, '$defs', 'observable', 'properties', 'type_id')).toContain(
        type.id,
      );
    }
    for (const type of Object.values(OCSF_ACCOUNT_TYPES)) {
      expect(enumOf(SCHEMAS.detectionCloud, '$defs', 'account', 'properties', 'type_id')).toContain(type.id);
    }
    expect(enumOf(SCHEMAS.detectionCloud, '$defs', 'analytic', 'properties', 'type_id')).toContain(
      OCSF_ANALYTIC_RULE.id,
    );
  });
});

describe('alerta → Detection Finding (2004)', () => {
  it('a trilha da AWS sai completa e válida no esquema oficial', () => {
    const record = findingToOcsf(
      finding({ lastSeenAt: minutes(5), incidentId: '0193a1b2-0000-7000-8000-0000000000f1' }),
      CONTEXT,
    );
    expectValidOcsf(record);
    expect(record).toMatchObject({
      class_uid: 2004,
      class_name: 'Detection Finding',
      activity_id: 1,
      type_uid: 200401,
      type_name: 'Detection Finding: Create',
      time: minutes(2).getTime(),
      severity_id: 4,
      severity: 'High',
      status_id: 1,
      status: 'New',
      status_code: 'new',
      is_alert: true,
      message: 'AWS CloudTrail: trilha desligada',
      metadata: {
        version: '1.10.0',
        profiles: ['cloud'],
        product: { name: 'Verax Control', vendor_name: 'Verax' },
        tenant_uid: CONTEXT.tenantId,
      },
      cloud: {
        provider: 'AWS',
        account: { uid: '111111111111', type_id: 10, type: 'AWS Account' },
        region: 'sa-east-1',
      },
      unmapped: { incident_uid: '0193a1b2-0000-7000-8000-0000000000f1' },
    });
    expect(record.finding_info).toEqual({
      uid: '0193a1b2-0000-7000-8000-000000000001',
      title: 'AWS CloudTrail: trilha desligada',
      data_sources: ['cloudtrail'],
      analytic: { type_id: 1, type: 'Rule', uid: '80202' },
      attacks: [
        { tactic: { uid: 'TA0005', name: 'Defense Evasion' } },
        { technique: { uid: 'T1562' }, sub_technique: { uid: 'T1562.008' } },
      ],
      created_time: minutes(2).getTime(),
      modified_time: minutes(2).getTime(),
      first_seen_time: T0.getTime(),
      last_seen_time: minutes(5).getTime(),
      src_url: 'https://painel.example.com/?alerta=0193a1b2-0000-7000-8000-000000000001',
    });
    expect(record.class_uid === 2004 && record.evidences).toEqual([
      {
        api: { operation: 'StopLogging' },
        actor: {
          user: { name: 'deploy-bot', type_id: 99, type: 'IAMUser', credential_uid: 'DEMOKEY0000000000001' },
        },
        src_endpoint: { ip: '203.0.113.10' },
      },
    ]);
    expect(record.resources).toEqual([
      { uid: 'arn:aws:cloudtrail:sa-east-1:111111111111:trail/principal', region: 'sa-east-1' },
    ]);
    expect(record.observables?.map((item) => [item.type, item.name, item.value])).toEqual([
      ['IP Address', 'evidences.src_endpoint.ip', '203.0.113.10'],
      ['User Name', 'evidences.actor.user.name', 'deploy-bot'],
      ['User Credential ID', 'evidences.actor.user.credential_uid', 'DEMOKEY0000000000001'],
      ['Resource UID', 'resources.uid', 'arn:aws:cloudtrail:sa-east-1:111111111111:trail/principal'],
      ['Account Object: uid', 'cloud.account.uid', '111111111111'],
    ]);
  });

  it('em análise é Update; fechado é Close, com a hora da última mudança e sem sinal de alerta', () => {
    const investigating = findingToOcsf(finding({ status: 'investigating', updatedAt: minutes(9) }), CONTEXT);
    expectValidOcsf(investigating);
    expect(investigating).toMatchObject({
      activity_id: 2,
      type_uid: 200402,
      time: minutes(9).getTime(),
      is_alert: true,
    });
    const closed = findingToOcsf(
      finding({ status: 'resolved', closeReason: 'contained', updatedAt: minutes(20) }),
      CONTEXT,
    );
    expectValidOcsf(closed);
    expect(closed).toMatchObject({
      activity_id: 3,
      type_uid: 200403,
      type_name: 'Detection Finding: Close',
      time: minutes(20).getTime(),
      status: 'Resolved',
      status_code: 'resolved/contained',
      status_detail: 'Ataque contido antes de causar dano',
      is_alert: false,
    });
    // Fechado antes do motivo existir: o status sozinho.
    const old = findingToOcsf(finding({ status: 'legitimate', closeReason: null }), CONTEXT);
    expectValidOcsf(old);
    expect(old.status_code).toBe('legitimate');
    expect('status_detail' in old).toBe(false);
  });

  it('o alerta reaberto sai como Update, com a hora da reabertura depois da do Close', () => {
    // Fechado pela pessoa aos 20 min; reaberto por ela aos 30 min (volta a "novo", com a triagem já marcada).
    const closed = findingToOcsf(
      finding({
        status: 'legitimate',
        closeReason: 'expected',
        triagedAt: minutes(20),
        updatedAt: minutes(20),
      }),
      CONTEXT,
    );
    const reopened = findingToOcsf(
      finding({ status: 'new', triagedAt: minutes(20), updatedAt: minutes(30) }),
      CONTEXT,
    );
    expectValidOcsf(reopened);
    expect(reopened).toMatchObject({
      activity_id: 2,
      type_uid: 200402,
      type_name: 'Detection Finding: Update',
      time: minutes(30).getTime(),
      status_id: 1,
      status: 'New',
      is_alert: true,
    });
    expect(reopened.time).toBeGreaterThan(closed.time);
    expect(reopened.finding_info.modified_time).toBe(minutes(30).getTime());
    // Nascido legítimo pela exceção ampla e reaberto pelo sistema (versão nova fora dela): nunca triado, mas mudou.
    const bySystem = findingToOcsf(finding({ status: 'new', updatedAt: minutes(30) }), CONTEXT);
    expect([bySystem.activity_id, bySystem.time]).toEqual([2, minutes(30).getTime()]);
    // Só o que nunca mudou depois de gravado é Create, com a hora da criação.
    const fresh = findingToOcsf(finding(), CONTEXT);
    expect([fresh.activity_id, fresh.time]).toEqual([1, minutes(2).getTime()]);
  });

  it('o GuardDuty leva o tipo do achado; a GCP leva o projeto; o Cloudflare, a conta como Other', () => {
    const guardDuty = findingToOcsf(
      finding({
        logSource: 'guardduty',
        eventName: 'Recon:EC2/PortProbeUnprotectedPort',
        actorUser: null,
        accessKeyId: null,
      }),
      CONTEXT,
    );
    expectValidOcsf(guardDuty);
    expect(guardDuty.finding_info.types).toEqual(['Recon:EC2/PortProbeUnprotectedPort']);
    expect(guardDuty.class_uid === 2004 && guardDuty.evidences).toEqual([
      { src_endpoint: { ip: '203.0.113.10' } },
    ]);

    const gcp = findingToOcsf(
      finding({
        logSource: 'gcp_audit',
        accountId: 'projeto-demo-123',
        eventName: 'SetIamPolicy',
        region: null,
      }),
      CONTEXT,
    );
    expectValidOcsf(gcp);
    expect(gcp.cloud).toEqual({
      provider: 'GCP',
      account: { uid: 'projeto-demo-123', type_id: 11, type: 'GCP Project' },
      project_uid: 'projeto-demo-123',
    });
    expect(gcp.class_uid === 2004 && gcp.evidences?.[0]?.api).toEqual({ operation: 'SetIamPolicy' });

    const cloudflare = findingToOcsf(
      finding({
        logSource: 'cloudflare_waf',
        accountId: '0123456789abcdef0123456789abcdef',
        eventName: '120 requisições bloqueadas em 15 min',
        actorUser: null,
        actorType: null,
        accessKeyId: null,
        region: null,
        resource: null,
      }),
      CONTEXT,
    );
    expectValidOcsf(cloudflare);
    expect(cloudflare.cloud?.account).toEqual({
      uid: '0123456789abcdef0123456789abcdef',
      type_id: 99,
      type: 'Cloudflare Account',
    });
    // Texto livre do evento não vira tipo nem operação de API.
    expect(cloudflare.finding_info.types).toBeUndefined();
    expect(cloudflare.class_uid === 2004 && cloudflare.evidences).toEqual([
      { src_endpoint: { ip: '203.0.113.10' } },
    ]);
  });

  it('o alerta do agente numa instância sai sem o perfil cloud, com o agente como recurso', () => {
    const record = findingToOcsf(
      finding({
        logSource: 'wazuh_agent',
        accountId: 'agent:001',
        eventName: 'sshd',
        region: null,
        resource: null,
        actorUser: 'root',
        actorType: null,
        accessKeyId: null,
        sourceIp: '198.51.100.7',
        mitreTactics: ['Credential Access', 'Tática nova do ATT&CK'],
        mitreTechniques: ['T1110', 'não é técnica'],
      }),
      CONTEXT,
    );
    expectValidOcsf(record);
    expect(record.metadata.profiles).toBeUndefined();
    expect(record.resources).toEqual([{ uid: 'agent:001', type: 'Host agent' }]);
    expect(record.finding_info.attacks).toEqual([
      { tactic: { uid: 'TA0006', name: 'Credential Access' } },
      { tactic: { name: 'Tática nova do ATT&CK' } },
      { technique: { uid: 'T1110' } },
    ]);
    expect(record.class_uid === 2004 && record.evidences).toEqual([
      { actor: { user: { name: 'root' } }, src_endpoint: { ip: '198.51.100.7' } },
    ]);
  });

  it('sem usuário, IP, recurso nem MITRE: só o que é obrigatório e o que o alerta tem', () => {
    const record = findingToOcsf(
      finding({
        logSource: 'vpc_flow',
        eventName: null,
        region: null,
        resource: null,
        actorUser: null,
        actorType: null,
        accessKeyId: 'DEMOKEY0000000000002',
        sourceIp: null,
        mitreTactics: [],
        mitreTechniques: [],
      }),
      { tenantId: CONTEXT.tenantId },
    );
    expectValidOcsf(record);
    expect(record.class_uid === 2004 && record.evidences).toBeUndefined();
    expect(record.resources).toBeUndefined();
    expect(record.finding_info.attacks).toBeUndefined();
    expect(record.finding_info.src_url).toBeUndefined();
    // A chave sem o nome do usuário não cabe na evidência (o usuário do OCSF pede nome, ID ou conta): vai em
    // `unmapped`, e o observável aponta para lá.
    expect(record.observables?.map((item) => [item.type, item.name])).toEqual([
      ['User Credential ID', 'unmapped.credential_uid'],
      ['Account Object: uid', 'cloud.account.uid'],
    ]);
    expect(record.unmapped).toEqual({ credential_uid: 'DEMOKEY0000000000002' });
  });

  it('não copia campo que não é da entrada (o evento bruto, se viesse junto, fica de fora)', () => {
    const withRaw = { ...finding(), rawEvent: { full_log: 'senha=segredo' }, rawEventId: '1793527200.abc' };
    const record = findingToOcsf(withRaw, CONTEXT);
    expectValidOcsf(record);
    expect(JSON.stringify(record)).not.toContain('segredo');
    expect(JSON.stringify(record)).not.toContain('1793527200.abc');
  });

  it('a mesma entrada dá sempre o mesmo registro', () => {
    expect(JSON.stringify(findingToOcsf(finding(), CONTEXT))).toBe(
      JSON.stringify(findingToOcsf(finding(), CONTEXT)),
    );
  });

  it('o link do painel sai sem barra dobrada, e sem a origem não há link', () => {
    const link = (panelOrigin?: string) =>
      findingToOcsf(finding(), { ...CONTEXT, panelOrigin }).finding_info.src_url;
    expect(link('https://painel.example.com//')).toBe(
      'https://painel.example.com/?alerta=0193a1b2-0000-7000-8000-000000000001',
    );
    expect(link(`https://painel.example.com${'/'.repeat(10_000)}`)).toBe(link('https://painel.example.com'));
    expect(link(undefined)).toBeUndefined();
  });
});

describe('vulnerabilidade → Vulnerability Finding (2002)', () => {
  const inspector = (overrides: Partial<OcsfFindingInput>) =>
    finding({
      logSource: 'inspector',
      ruleId: '990511',
      title: 'Vulnerabilidade em pacote: CVE-2026-12345 - openssl',
      eventName: 'CVE-2026-12345',
      resource: 'arn:aws:ec2:sa-east-1:111111111111:instance/i-0123456789abcdef0',
      actorUser: null,
      actorType: null,
      accessKeyId: null,
      sourceIp: null,
      mitreTactics: [],
      mitreTechniques: [],
      vulnerability: true,
      ...overrides,
    });

  it('a CVE do Inspector vai em vulnerabilities[].cve, sem sinal de alerta', () => {
    const record = findingToOcsf(inspector({ severity: 'critical' }), CONTEXT);
    expectValidOcsf(record);
    expect(record).toMatchObject({
      class_uid: 2002,
      class_name: 'Vulnerability Finding',
      type_uid: 200201,
      severity_id: 5,
      vulnerabilities: [
        { cve: { uid: 'CVE-2026-12345' }, title: 'Vulnerabilidade em pacote: CVE-2026-12345 - openssl' },
      ],
    });
    expect('is_alert' in record).toBe(false);
    expect('evidences' in record).toBe(false);
    expect(record.observables?.at(-1)).toEqual({
      name: 'vulnerabilities.cve.uid',
      type_id: 18,
      type: 'CVE Object: uid',
      value: 'CVE-2026-12345',
    });
  });

  it('o detector do agente acha a CVE no título; o boletim sem CVE vai como advisory', () => {
    const agent = findingToOcsf(
      inspector({
        logSource: 'wazuh_agent',
        accountId: 'agent:002',
        ruleId: '23505',
        title: 'CVE-2025-0001 afeta o pacote curl',
        eventName: 'vulnerability-detector',
        resource: null,
        region: null,
      }),
      CONTEXT,
    );
    expectValidOcsf(agent);
    expect(agent.class_uid === 2002 && agent.vulnerabilities).toEqual([
      { cve: { uid: 'CVE-2025-0001' }, title: 'CVE-2025-0001 afeta o pacote curl' },
    ]);
    expect(agent.metadata.profiles).toBeUndefined();

    const advisory = findingToOcsf(
      inspector({
        title: 'Vulnerabilidade em pacote: lodash',
        eventName: 'GHSA-abcd-1234-efgh',
        status: 'investigating',
      }),
      CONTEXT,
    );
    expectValidOcsf(advisory);
    expect(advisory.class_uid === 2002 && advisory.vulnerabilities).toEqual([
      { advisory: { uid: 'GHSA-abcd-1234-efgh' }, title: 'Vulnerabilidade em pacote: lodash' },
    ]);
  });

  it('sem CVE nem boletim (detector de código), sai como Detection Finding, sem sinal de alerta', () => {
    const record = findingToOcsf(
      inspector({
        ruleId: '990513',
        title: 'Vulnerabilidade no código',
        eventName: 'python/sql-injection@v1.0',
      }),
      CONTEXT,
    );
    expectValidOcsf(record);
    expect(record.class_uid).toBe(2004);
    // Vulnerabilidade é risco mapeado, não alerta, com ou sem identificador (regra de 28/11/2026).
    expect(record.class_uid === 2004 && record.is_alert).toBe(false);
  });

  it('o IP, o usuário e a chave, que a classe 2002 não tem onde pôr, vão em unmapped, e o observável aponta para lá', () => {
    const record = findingToOcsf(
      inspector({ sourceIp: '198.51.100.9', actorUser: 'scanner', accessKeyId: 'DEMOKEY0000000000003' }),
      CONTEXT,
    );
    expectValidOcsf(record);
    expect(record.class_uid).toBe(2002);
    expect(record.unmapped).toEqual({
      src_ip: '198.51.100.9',
      user_name: 'scanner',
      credential_uid: 'DEMOKEY0000000000003',
    });
    expect(record.observables?.slice(0, 3).map((item) => item.name)).toEqual([
      'unmapped.src_ip',
      'unmapped.user_name',
      'unmapped.credential_uid',
    ]);
  });

  it('o alerta que não é vulnerabilidade nunca vira 2002, mesmo com CVE no título', () => {
    const record = findingToOcsf(
      finding({ title: 'Exploração de CVE-2026-12345 vista no WAF', logSource: 'waf' }),
      CONTEXT,
    );
    expect(record.class_uid).toBe(2004);
  });
});

describe('incidente → Incident Finding (2005)', () => {
  it('sai com os alertas, o responsável, o veredito e os observáveis, válido no esquema oficial', () => {
    const record = incidentToOcsf(incident(), CONTEXT);
    expectValidOcsf(record);
    expect(record).toMatchObject({
      class_uid: 2005,
      class_name: 'Incident Finding',
      activity_id: 1,
      type_uid: 200501,
      time: minutes(40).getTime(),
      severity_id: 5,
      status_id: 1,
      status: 'New',
      status_code: 'open',
      message: 'Atividade suspeita com a chave de acesso DEMOKEY0000000000001',
      desc: 'Atividade suspeita com a chave de acesso DEMOKEY0000000000001',
      start_time: T0.getTime(),
      end_time: minutes(30).getTime(),
      verdict_id: 2,
      verdict: 'True Positive',
      assignee: { uid: 'usr_analista', name: 'Analista Demo' },
      assignee_group: { uid: CONTEXT.tenantId, type: 'Tenant' },
      src_url: 'https://painel.example.com/?incidente=0193a1b2-0000-7000-8000-0000000000f1',
      unmapped: { incident_uid: '0193a1b2-0000-7000-8000-0000000000f1', risk_score: 87, finding_count: 2 },
    });
    expect(record.metadata.profiles).toBeUndefined();
    expect(record.finding_info_list.map((info) => info.uid)).toEqual([
      '0193a1b2-0000-7000-8000-000000000001',
      '0193a1b2-0000-7000-8000-000000000002',
    ]);
    expect(record.attacks).toHaveLength(4);
    expect(record.observables?.map((item) => `${item.type}=${item.value}`)).toEqual([
      'IP Address=203.0.113.10',
      'User Name=deploy-bot',
      'User Credential ID=DEMOKEY0000000000001',
      'Resource UID=arn:aws:s3:::dados',
      'Account Object: uid=111111111111',
      'Account Object: uid=222222222222',
    ]);
    // A classe 2005 não tem `evidences`, `resources` nem `cloud`: as entidades vão em `unmapped.entities`, e o nome de
    // cada observável aponta para lá (o agente fica de fora das contas).
    expect(record.observables?.map((item) => item.name)).toEqual([
      'unmapped.entities.ip',
      'unmapped.entities.user_name',
      'unmapped.entities.credential_uid',
      'unmapped.entities.resource_uid',
      'unmapped.entities.account_uid',
      'unmapped.entities.account_uid',
    ]);
    expect(record.unmapped?.['entities']).toEqual({
      ip: ['203.0.113.10'],
      user_name: ['deploy-bot'],
      credential_uid: ['DEMOKEY0000000000001'],
      resource_uid: ['arn:aws:s3:::dados'],
      account_uid: ['111111111111', '222222222222'],
    });
  });

  it('reaberto sai como Update, com a hora da reabertura depois da do Close', () => {
    const closed = incidentToOcsf(
      incident({ status: 'resolved', resolvedAt: minutes(90), updatedAt: minutes(90) }),
      CONTEXT,
    );
    const reopened = incidentToOcsf(incident({ status: 'open', updatedAt: minutes(120) }), CONTEXT);
    expectValidOcsf(reopened);
    expect(reopened).toMatchObject({
      activity_id: 2,
      type_uid: 200502,
      type_name: 'Incident Finding: Update',
      time: minutes(120).getTime(),
      status_id: 1,
    });
    expect(reopened.time).toBeGreaterThan(closed.time);
    expect('resolved_time' in reopened).toBe(false);
  });

  it('sem quem confirmou registrado (agrupamento automático de antes de 17/11/2026), sai sem veredito', () => {
    const record = incidentToOcsf(incident({ confirmed: false }), CONTEXT);
    expectValidOcsf(record);
    expect('verdict_id' in record).toBe(false);
    expect('verdict' in record).toBe(false);
  });

  it('resolvido, sem responsável: Close com a data da resolução e o grupo do cliente como dono', () => {
    const record = incidentToOcsf(
      incident({
        status: 'resolved',
        resolvedAt: minutes(90),
        updatedAt: minutes(91),
        assignee: null,
        keys: [],
      }),
      CONTEXT,
    );
    expectValidOcsf(record);
    expect(record).toMatchObject({
      activity_id: 3,
      type_uid: 200503,
      time: minutes(91).getTime(),
      status_id: 4,
      resolved_time: minutes(90).getTime(),
      message: 'Incidente confirmado',
    });
    expect('assignee' in record).toBe(false);
  });

  it('o esquema oficial recusa o incidente sem responsável nem grupo (regra da classe)', () => {
    const { assignee_group: _group, ...record } = incidentToOcsf(incident({ assignee: null }), CONTEXT);
    expect(validateJsonSchema(SCHEMAS.incident, JSON.parse(JSON.stringify(record)))).not.toEqual([]);
  });

  it('o título é o mesmo do painel', () => {
    expect(incidentTitleOf(['user:root'])).toBe('Atividade suspeita do usuário root');
    expect(incidentTitleOf(['resource:bucket', 'ip:203.0.113.9'])).toBe('Ataque a partir do IP 203.0.113.9');
  });
});

describe('MITRE ATT&CK', () => {
  it('cada tática e cada técnica num item, sem repetir e sem par inventado', () => {
    expect(ocsfAttacks(['Impact', 'Impact', ''], ['T1485', 'T1485', 'T1078.004'])).toEqual([
      { tactic: { uid: 'TA0040', name: 'Impact' } },
      { technique: { uid: 'T1485' } },
      { technique: { uid: 'T1078' }, sub_technique: { uid: 'T1078.004' } },
    ]);
  });
});

describe('validador do esquema (o teste só vale se ele recusar o que o esquema recusa)', () => {
  const valid = () =>
    JSON.parse(JSON.stringify(findingToOcsf(finding(), CONTEXT))) as Record<string, unknown>;

  it('recusa obrigatório faltando, valor fora da lista, atributo fora do esquema e tipo errado', () => {
    const missing = valid();
    delete (missing['finding_info'] as Record<string, unknown>)['uid'];
    expect(validateJsonSchema(SCHEMAS.detectionCloud, missing)).toContainEqual({
      path: '$.finding_info.uid',
      message: 'obrigatório',
    });
    expect(validateJsonSchema(SCHEMAS.detectionCloud, { ...valid(), severity_id: 7 })).not.toEqual([]);
    expect(validateJsonSchema(SCHEMAS.detectionCloud, { ...valid(), raw_data: 'log' })).toContainEqual({
      path: '$.raw_data',
      message: 'atributo fora do esquema',
    });
    expect(validateJsonSchema(SCHEMAS.detectionCloud, { ...valid(), time: '2026-11-30' })).not.toEqual([]);
    expect(validateJsonSchema(SCHEMAS.detectionCloud, { ...valid(), class_uid: 2005 })).not.toEqual([]);
    // Sem o perfil cloud, o `cloud` não existe na classe.
    expect(validateJsonSchema(SCHEMAS.detection, valid())).toContainEqual({
      path: '$.cloud',
      message: 'atributo fora do esquema',
    });
  });

  it('recusa as regras anyOf e oneOf do OCSF', () => {
    const emptyAttack = valid();
    (emptyAttack['finding_info'] as Record<string, unknown>)['attacks'] = [{}];
    expect(validateJsonSchema(SCHEMAS.detectionCloud, emptyAttack)).not.toEqual([]);
    const both = JSON.parse(
      JSON.stringify(
        findingToOcsf(
          finding({
            logSource: 'inspector',
            title: 'CVE-2026-1111',
            eventName: 'CVE-2026-1111',
            vulnerability: true,
          }),
          CONTEXT,
        ),
      ),
    ) as Record<string, unknown>;
    expect(validateJsonSchema(SCHEMAS.vulnerabilityCloud, both)).toEqual([]);
    (both['vulnerabilities'] as Record<string, unknown>[])[0]!['advisory'] = { uid: 'GHSA-x' };
    expect(validateJsonSchema(SCHEMAS.vulnerabilityCloud, both)).not.toEqual([]);
  });

  it('para com palavra-chave que não conhece, em vez de passar sem conferir', () => {
    expect(() => validateJsonSchema({ type: 'string', pattern: '^a' }, 'b')).toThrow(UnsupportedKeywordError);
  });
});

describe('consulta da exportação', () => {
  it('aceita o tipo, o intervalo e o cursor; recusa parâmetro desconhecido, intervalo pela metade e página grande', () => {
    expect(ocsfExportQuerySchema.safeParse({ type: 'findings' }).success).toBe(true);
    expect(
      ocsfExportQuerySchema.safeParse({
        type: 'incidents',
        from: '2026-11-01T00:00:00.000Z',
        to: '2026-11-30T23:59:59.999Z',
        cursor: 'MTc2NDUwNTYwMDAwMA',
        limit: String(OCSF_EXPORT_PAGE.incidents.max),
      }).success,
    ).toBe(true);
    expect(ocsfExportQuerySchema.safeParse({ type: 'findings', tenantId: 'x' }).success).toBe(false);
    expect(ocsfExportQuerySchema.safeParse({ type: 'alerts' }).success).toBe(false);
    expect(
      ocsfExportQuerySchema.safeParse({ type: 'findings', from: '2026-11-01T00:00:00.000Z' }).success,
    ).toBe(false);
    expect(
      ocsfExportQuerySchema.safeParse({
        type: 'incidents',
        limit: String(OCSF_EXPORT_PAGE.incidents.max + 1),
      }).success,
    ).toBe(false);
    expect(ocsfExportQuerySchema.safeParse({ type: 'findings', cursor: 'a b' }).success).toBe(false);
  });
});
