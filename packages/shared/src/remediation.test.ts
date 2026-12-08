import { describe, expect, it } from 'vitest';
import { canRemediation, REMEDIATION_ROLES, ROLES } from './permissions.js';
import {
  addMonths,
  isRemediationOverdue,
  monthsFrom,
  postureFindingKey,
  remediationActionCreateSchema,
  remediationCurrentMonth,
  remediationToday,
  riskAcceptanceCreateSchema,
  riskAcceptanceState,
} from './remediation.js';

describe('plano de correções', () => {
  it('conta "hoje" e o mês no horário de Brasília', () => {
    // 02:30 UTC de 1º de janeiro ainda é 31 de dezembro em Brasília.
    const now = new Date('2027-01-01T02:30:00Z');
    expect(remediationToday(now)).toBe('2026-12-31');
    expect(remediationCurrentMonth(now)).toBe('2026-12');
  });

  it('soma meses e lista os 12 do plano, virando o ano', () => {
    expect(addMonths('2026-12', 1)).toBe('2027-01');
    expect(addMonths('2026-01', -1)).toBe('2025-12');
    const months = monthsFrom('2026-12');
    expect(months).toHaveLength(12);
    expect(months[0]).toBe('2026-12');
    expect(months[11]).toBe('2027-11');
  });

  it('só a ação aberta com o prazo antes de hoje está atrasada', () => {
    const today = '2026-12-08';
    expect(isRemediationOverdue({ status: 'todo', dueDate: '2026-12-07' }, today)).toBe(true);
    expect(isRemediationOverdue({ status: 'in_progress', dueDate: '2026-12-07' }, today)).toBe(true);
    expect(isRemediationOverdue({ status: 'todo', dueDate: '2026-12-08' }, today)).toBe(false);
    expect(isRemediationOverdue({ status: 'done', dueDate: '2026-12-01' }, today)).toBe(false);
    expect(isRemediationOverdue({ status: 'cancelled', dueDate: '2026-12-01' }, today)).toBe(false);
  });

  it('a chave do achado da postura não muda entre varreduras (conta, checagem, região e recurso)', () => {
    const finding = { accountId: '111111111111', checkId: 'iam_root_mfa', region: 'global', resource: null };
    expect(postureFindingKey(finding)).toBe('111111111111|iam_root_mfa|global|');
    expect(postureFindingKey({ ...finding, resource: 'arn:aws:s3:::site' })).toBe(
      '111111111111|iam_root_mfa|global|arn:aws:s3:::site',
    );
  });

  it('a origem manual vem sem id; as outras, com o id', () => {
    const base = { title: 'Ativar o MFA', priority: 'high', dueDate: '2026-12-31' } as const;
    expect(remediationActionCreateSchema.safeParse({ ...base, origin: { kind: 'manual' } }).success).toBe(
      true,
    );
    expect(
      remediationActionCreateSchema.safeParse({ ...base, origin: { kind: 'manual', id: 'x' } }).success,
    ).toBe(false);
    expect(remediationActionCreateSchema.safeParse({ ...base, origin: { kind: 'incident' } }).success).toBe(
      false,
    );
    const parsed = remediationActionCreateSchema.parse({ ...base, origin: { kind: 'risk', id: 'r-1' } });
    expect(parsed.description).toBe('');
  });

  it('o aceite vale 6 meses se não informado, no máximo 12, e exige a justificativa', () => {
    const subject = { kind: 'posture_finding', id: 'k', label: 'Bucket público' } as const;
    expect(riskAcceptanceCreateSchema.parse({ subject, justification: 'Site público' }).validityMonths).toBe(
      6,
    );
    expect(
      riskAcceptanceCreateSchema.safeParse({ subject, justification: 'x', validityMonths: 13 }).success,
    ).toBe(false);
    expect(riskAcceptanceCreateSchema.safeParse({ subject, justification: '  ' }).success).toBe(false);
  });

  it('o aceite vencido ou revogado deixa de valer', () => {
    const now = new Date('2026-12-08T12:00:00Z');
    expect(riskAcceptanceState({ expiresAt: '2027-06-08T12:00:00Z', revokedAt: null }, now)).toBe('active');
    expect(riskAcceptanceState({ expiresAt: '2026-12-08T11:00:00Z', revokedAt: null }, now)).toBe('expired');
    expect(
      riskAcceptanceState({ expiresAt: '2027-06-08T12:00:00Z', revokedAt: '2026-12-01T00:00:00Z' }, now),
    ).toBe('revoked');
  });

  it('quem faz o quê: a Verax planeja, o cliente decide; leitura só vê', () => {
    expect(REMEDIATION_ROLES.plan).toEqual(['admin_verax']);
    expect(canRemediation('admin_cliente', 'assign')).toBe(true);
    expect(canRemediation('admin_cliente', 'acceptRisk')).toBe(true);
    expect(canRemediation('admin_verax', 'acceptRisk')).toBe(false);
    expect(canRemediation('analista_cliente', 'ownStatus')).toBe(true);
    expect(canRemediation('analista_cliente', 'status')).toBe(false);
    for (const ability of Object.keys(REMEDIATION_ROLES) as (keyof typeof REMEDIATION_ROLES)[]) {
      expect(canRemediation('leitura', ability)).toBe(false);
    }
    for (const role of ROLES) expect(typeof canRemediation(role, 'plan')).toBe('boolean');
  });
});
