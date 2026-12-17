import { describe, expect, it } from 'vitest';
import type { FindingDetail } from './findings.js';
import {
  INCIDENT_EXPORT_MAX_REMEDIATIONS,
  INCIDENT_EXPORT_VERSION,
  type IncidentExport,
  type IncidentExportFinding,
  incidentExportSchema,
} from './incident-export.js';
import type { RemediationAction } from './remediation.js';

const INCIDENT = '018f2c1e-0000-7000-8000-0000000a0001';
const FIRST = '018f2c1e-0000-7000-8000-000000001001';
const SECOND = '018f2c1e-0000-7000-8000-000000001002';
const ANA = { id: 'u-ana', name: 'Ana Souza' };

const detail = (id: string, occurredAt: string, change: Partial<FindingDetail> = {}): FindingDetail => ({
  id,
  accountId: '111111111111',
  occurredAt,
  severity: 'high',
  status: 'investigating',
  title: 'Chave de acesso usada de um IP fora da rede',
  source: 'cloudtrail',
  eventName: 'CreateAccessKey',
  region: 'sa-east-1',
  resource: 'arn:aws:iam::111111111111:user/deploy-bot',
  actor: { user: 'deploy-bot', type: 'IAMUser', accessKeyId: 'AKIAIOSFODNN7EXAMPLE', ip: '203.0.113.10' },
  mitreTactics: ['Persistence'],
  incidentId: INCIDENT,
  commentCount: 1,
  ruleId: '80255',
  ruleLevel: 8,
  mitreTechniques: ['T1098'],
  comments: [
    {
      id: '018f2c1e-0000-7000-8000-00000000c001',
      author: ANA,
      body: 'Chave desativada.',
      createdAt: occurredAt,
    },
  ],
  rawEvent: { rule: { id: '80255' }, data: { aws: { eventName: 'CreateAccessKey' } } },
  ...change,
});

const exported = (id: string, occurredAt: string): IncidentExportFinding => ({
  detail: detail(id, occurredAt),
  evidence: { evidence: null, samplesPurgedAt: null },
  change: { change: null, previous: null, repeats: { days: 30, count: 2 } },
  assessment: { severity: 'high', baseSeverity: 'high', reasons: [], closeReason: null },
});

const remediation: RemediationAction = {
  id: '018f2c1e-0000-7000-8000-00000000d001',
  title: 'Trocar a chave do deploy-bot',
  description: 'Desativar a chave usada no incidente e criar outra no cofre de segredos.',
  priority: 'high',
  origin: {
    kind: 'incident',
    id: INCIDENT,
    label: 'Atividade suspeita com a chave de acesso AKIAIOSFODNN7EXAMPLE',
  },
  assignee: ANA,
  dueDate: '2026-12-20',
  targetMonth: '2026-12',
  status: 'todo',
  overdue: false,
  completedAt: null,
  createdBy: { id: 'u-verax', name: 'Equipe Verax' },
  createdAt: '2026-12-15T10:00:00.000Z',
  updatedAt: '2026-12-15T10:00:00.000Z',
};

const document = (change: Partial<IncidentExport> = {}): IncidentExport => {
  const findings = [detail(FIRST, '2026-12-15T09:00:00.000Z'), detail(SECOND, '2026-12-15T09:30:00.000Z')];
  return {
    version: INCIDENT_EXPORT_VERSION,
    generatedAt: '2026-12-17T12:00:00.000Z',
    incident: {
      id: INCIDENT,
      severity: 'critical',
      status: 'resolved',
      riskScore: 92,
      findingCount: 2,
      firstSeenAt: '2026-12-15T09:00:00.000Z',
      lastSeenAt: '2026-12-15T09:30:00.000Z',
      keys: ['key:AKIAIOSFODNN7EXAMPLE', 'ip:203.0.113.10'],
      accounts: ['111111111111'],
      resources: ['arn:aws:iam::111111111111:user/deploy-bot'],
      mitreTactics: ['Persistence'],
      assignee: ANA,
      mitreTechniques: ['T1098'],
      createdBy: ANA,
      findings: findings.map(
        ({ ruleId: _r, ruleLevel: _l, mitreTechniques: _t, comments: _c, rawEvent: _e, ...finding }) =>
          finding,
      ),
    },
    history: {
      items: [
        {
          id: '018f2c1e-0000-7000-8000-00000000e001',
          kind: 'resolved',
          at: '2026-12-16T10:00:00.000Z',
          actor: ANA,
          changes: [{ field: 'status', from: 'investigating', to: 'resolved' }],
          note: 'Chave apagada e MFA ligado.',
          findingCount: null,
          bulk: false,
          derived: false,
        },
      ],
      truncated: false,
      resolution: {
        at: '2026-12-16T10:00:00.000Z',
        by: ANA,
        note: 'Chave apagada e MFA ligado.',
        bulk: false,
      },
    },
    guidance: {
      incidentId: INCIDENT,
      startedAt: '2026-12-15T09:05:00.000Z',
      dueAt: '2026-12-15T13:05:00.000Z',
      doneAt: '2026-12-15T10:00:00.000Z',
      note: 'Apaguem a chave.',
      by: { id: 'u-verax', name: 'Equipe Verax' },
    },
    remediations: { items: [remediation], total: 1 },
    findings: [exported(FIRST, '2026-12-15T09:00:00.000Z'), exported(SECOND, '2026-12-15T09:30:00.000Z')],
    omittedFindings: 0,
    ...change,
  };
};

describe('exportação do incidente', () => {
  it('o documento inteiro passa como veio, com o evento do alerta e os comentários', () => {
    const valid = document();
    expect(incidentExportSchema.parse(valid)).toEqual(valid);
    expect(incidentExportSchema.parse(valid).findings[0]?.detail.rawEvent).toEqual({
      rule: { id: '80255' },
      data: { aws: { eventName: 'CreateAccessKey' } },
    });
  });

  it('sem orientação, sem correção e sem o alerta que saiu do banco no meio da leitura', () => {
    const valid = document({
      guidance: null,
      remediations: { items: [], total: 0 },
      findings: [exported(SECOND, '2026-12-15T09:30:00.000Z')],
      omittedFindings: 1,
    });
    expect(incidentExportSchema.parse(valid)).toEqual(valid);
  });

  it('o número de alertas fora do documento é inteiro e não negativo', () => {
    expect(incidentExportSchema.safeParse(document({ omittedFindings: -1 })).success).toBe(false);
    expect(incidentExportSchema.safeParse(document({ omittedFindings: 1.5 })).success).toBe(false);
    const { omittedFindings: _omitted, ...withoutCount } = document();
    expect(incidentExportSchema.safeParse(withoutCount).success).toBe(false);
  });

  it('estrito: campo a mais, outra versão ou parte faltando é recusado', () => {
    expect(incidentExportSchema.safeParse({ ...document(), extra: true }).success).toBe(false);
    expect(incidentExportSchema.safeParse({ ...document(), version: 2 }).success).toBe(false);
    const { history: _history, ...withoutHistory } = document();
    expect(incidentExportSchema.safeParse(withoutHistory).success).toBe(false);
    const [first] = document().findings;
    if (!first) throw new Error('sem alerta');
    const { assessment: _assessment, ...partial } = first;
    expect(
      incidentExportSchema.safeParse(document({ findings: [partial as IncidentExportFinding] })).success,
    ).toBe(false);
    expect(
      incidentExportSchema.safeParse(
        document({ findings: [{ ...first, detail: { ...first.detail, extra: 1 } as FindingDetail }] }),
      ).success,
    ).toBe(false);
  });

  it('os alertas detalhados são os da linha do tempo, na ordem dela e sem repetir', () => {
    const [first, second] = document().findings;
    if (!first || !second) throw new Error('sem alerta');
    const outside = exported('018f2c1e-0000-7000-8000-000000009999', '2026-12-15T09:10:00.000Z');
    for (const findings of [
      [second, first],
      [first, first],
      [first, outside],
    ]) {
      const result = incidentExportSchema.safeParse(document({ findings }));
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toBe('alerta fora da linha do tempo do incidente');
    }
  });

  it('a orientação é a do próprio incidente, e o total de correções não fica abaixo da lista', () => {
    const guidance = document().guidance;
    if (!guidance) throw new Error('sem orientação');
    expect(
      incidentExportSchema.safeParse(
        document({ guidance: { ...guidance, incidentId: '018f2c1e-0000-7000-8000-0000000a0002' } }),
      ).success,
    ).toBe(false);
    expect(
      incidentExportSchema.safeParse(document({ remediations: { items: [remediation], total: 0 } })).success,
    ).toBe(false);
    const many = Array.from({ length: INCIDENT_EXPORT_MAX_REMEDIATIONS + 1 }, () => remediation);
    expect(
      incidentExportSchema.safeParse(document({ remediations: { items: many, total: many.length } })).success,
    ).toBe(false);
  });
});
