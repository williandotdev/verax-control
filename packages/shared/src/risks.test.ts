import { describe, expect, it } from 'vitest';
import {
  postureCategory,
  riskCells,
  riskCreateSchema,
  riskLevel,
  riskReviewChanges,
  riskReviewStatus,
  risksByLevel,
  type RiskSnapshot,
  riskUpdateSchema,
  suggestRiskFromPosture,
} from './risks.js';

const DAY = 24 * 60 * 60 * 1000;

describe('nível do risco (matriz 5×5)', () => {
  it('probabilidade × impacto: até 4 baixo, até 9 médio, até 16 alto, acima crítico', () => {
    expect(riskLevel(1, 1)).toBe('low');
    expect(riskLevel(2, 2)).toBe('low');
    expect(riskLevel(1, 5)).toBe('medium');
    expect(riskLevel(3, 3)).toBe('medium');
    expect(riskLevel(2, 5)).toBe('high');
    expect(riskLevel(4, 4)).toBe('high');
    expect(riskLevel(4, 5)).toBe('critical');
    expect(riskLevel(5, 5)).toBe('critical');
  });

  it('as células com risco que não foi encerrado e a contagem por nível', () => {
    const risks = [
      { probability: 5, impact: 5, status: 'open' as const },
      { probability: 5, impact: 5, status: 'in_treatment' as const },
      { probability: 1, impact: 2, status: 'monitoring' as const },
      { probability: 3, impact: 3, status: 'closed' as const },
    ];
    expect(riskCells(risks)).toEqual([
      { probability: 5, impact: 5, count: 2 },
      { probability: 1, impact: 2, count: 1 },
    ]);
    expect(risksByLevel(risks)).toEqual({ low: 1, medium: 0, high: 0, critical: 2 });
  });
});

describe('contrato do risco', () => {
  const valid = {
    title: 'Conta root sem MFA',
    category: 'access',
    probability: 4,
    impact: 5,
    owner: 'TI',
    treatment: 'mitigate',
  };

  it('aceita o risco com o mínimo e põe os padrões', () => {
    const parsed = riskCreateSchema.parse(valid);
    expect(parsed.status).toBe('open');
    expect(parsed.description).toBe('');
  });

  it('recusa escala fora de 1 a 5, tratamento desconhecido e campo a mais', () => {
    expect(riskCreateSchema.safeParse({ ...valid, probability: 0 }).success).toBe(false);
    expect(riskCreateSchema.safeParse({ ...valid, impact: 6 }).success).toBe(false);
    expect(riskCreateSchema.safeParse({ ...valid, treatment: 'ignore' }).success).toBe(false);
    expect(riskCreateSchema.safeParse({ ...valid, tenantId: 'x' }).success).toBe(false);
  });

  it('a edição pede ao menos um campo', () => {
    expect(riskUpdateSchema.safeParse({}).success).toBe(false);
    expect(riskUpdateSchema.safeParse({ status: 'closed' }).success).toBe(true);
  });
});

describe('sugestão a partir da postura', () => {
  it('crítico vira 4 × 5 e alto 3 × 4, com tratamento "mitigar" e a categoria pelo serviço', () => {
    const critical = suggestRiskFromPosture({
      checkId: 'iam_root_mfa_enabled',
      title: 'Conta root sem MFA',
      severity: 'critical',
      failures: 1,
      accounts: 1,
      risk: 'Quem tiver a senha entra sem segundo fator.',
    });
    expect(critical.suggested).toMatchObject({
      probability: 4,
      impact: 5,
      treatment: 'mitigate',
      category: 'access',
    });
    expect(critical.suggested.description).toBe(
      'Achado da postura cloud em 1 recurso (1 conta). Quem tiver a senha entra sem segundo fator.',
    );
    const high = suggestRiskFromPosture({
      checkId: 's3_bucket_public_access',
      title: 'Bucket público',
      severity: 'high',
      failures: 3,
      accounts: 2,
      risk: null,
    });
    expect(high.suggested).toMatchObject({ probability: 3, impact: 4, category: 'data' });
    expect(high.suggested.description).toBe('Achado da postura cloud em 3 recursos (2 contas).');
    expect(postureCategory('ec2_securitygroup_allow_ingress')).toBe('cloud');
    expect(postureCategory('elbv2_listener_https')).toBe('application');
  });
});

describe('revisão trimestral', () => {
  const now = new Date('2026-12-08T12:00:00Z');

  it('vence 90 dias depois da última revisão', () => {
    const recent = riskReviewStatus(new Date(now.getTime() - 30 * DAY), null, now);
    expect(recent.overdue).toBe(false);
    expect(recent.dueAt).toBe(new Date(now.getTime() + 60 * DAY).toISOString());
    expect(riskReviewStatus(new Date(now.getTime() - 91 * DAY), null, now).overdue).toBe(true);
  });

  it('sem revisão, conta do primeiro risco; sem risco, nada vence', () => {
    expect(riskReviewStatus(null, new Date(now.getTime() - 100 * DAY), now)).toMatchObject({
      lastReviewedAt: null,
      overdue: true,
    });
    expect(riskReviewStatus(null, null, now)).toEqual({ lastReviewedAt: null, dueAt: null, overdue: false });
  });

  it('o que mudou: o risco novo, o que saiu e os campos alterados', () => {
    const base: RiskSnapshot = {
      id: '018f2c1e-0000-7000-8000-000000000001',
      title: 'Root sem MFA',
      probability: 4,
      impact: 5,
      owner: 'TI',
      treatment: 'mitigate',
      status: 'open',
    };
    const gone: RiskSnapshot = { ...base, id: '018f2c1e-0000-7000-8000-000000000002', title: 'Antigo' };
    const added: RiskSnapshot = { ...base, id: '018f2c1e-0000-7000-8000-000000000003', title: 'Novo' };
    const changes = riskReviewChanges(
      [base, gone],
      [{ ...base, probability: 2, status: 'in_treatment' }, added],
    );
    expect(changes).toEqual([
      {
        riskId: base.id,
        title: 'Root sem MFA',
        change: 'updated',
        fields: [
          { field: 'probability', before: 4, after: 2 },
          { field: 'status', before: 'open', after: 'in_treatment' },
        ],
      },
      { riskId: added.id, title: 'Novo', change: 'added', fields: [] },
      { riskId: gone.id, title: 'Antigo', change: 'removed', fields: [] },
    ]);
    expect(riskReviewChanges([base], [base])).toEqual([]);
  });
});
