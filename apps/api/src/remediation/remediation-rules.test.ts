import { describe, expect, it } from 'vitest';
import {
  addDays,
  addValidity,
  changesOf,
  endOfDayInBrasilia,
  lastDayOf,
  parsePostureFindingKey,
  remediationAllowed,
  startOfMonthInBrasilia,
} from './remediation-rules.js';

describe('quem muda o quê numa ação de correção', () => {
  const status = (from: 'todo' | 'cancelled' | 'done', to: 'todo' | 'in_progress' | 'done' | 'cancelled') =>
    ({ kind: 'status', from, to, assigneeId: 'ana' }) as const;

  it('a Verax planeja; o cliente não', () => {
    expect(remediationAllowed('admin_verax', 'v', { kind: 'plan' })).toBe(true);
    for (const role of ['admin_cliente', 'analista_cliente', 'leitura'] as const) {
      expect(remediationAllowed(role, 'x', { kind: 'plan' })).toBe(false);
    }
  });

  it('só o administrador do cliente define o responsável', () => {
    expect(remediationAllowed('admin_cliente', 'm', { kind: 'assign' })).toBe(true);
    for (const role of ['admin_verax', 'analista_cliente', 'leitura'] as const) {
      expect(remediationAllowed(role, 'x', { kind: 'assign' })).toBe(false);
    }
  });

  it('o administrador muda qualquer status; a Verax só cancela ou reabre a cancelada', () => {
    expect(remediationAllowed('admin_cliente', 'm', status('todo', 'done'))).toBe(true);
    expect(remediationAllowed('admin_cliente', 'm', status('todo', 'cancelled'))).toBe(true);
    expect(remediationAllowed('admin_verax', 'v', status('todo', 'cancelled'))).toBe(true);
    expect(remediationAllowed('admin_verax', 'v', status('cancelled', 'todo'))).toBe(true);
    expect(remediationAllowed('admin_verax', 'v', status('todo', 'done'))).toBe(false);
    expect(remediationAllowed('admin_verax', 'v', status('done', 'todo'))).toBe(false);
  });

  it('o analista muda só o status das dele, sem cancelar; leitura nunca', () => {
    expect(remediationAllowed('analista_cliente', 'ana', status('todo', 'in_progress'))).toBe(true);
    expect(remediationAllowed('analista_cliente', 'ana', status('todo', 'done'))).toBe(true);
    expect(remediationAllowed('analista_cliente', 'joao', status('todo', 'done'))).toBe(false);
    expect(remediationAllowed('analista_cliente', 'ana', status('todo', 'cancelled'))).toBe(false);
    expect(remediationAllowed('analista_cliente', 'ana', status('cancelled', 'todo'))).toBe(false);
    expect(remediationAllowed('leitura', 'ana', status('todo', 'done'))).toBe(false);
  });
});

describe('histórico e datas', () => {
  it('registra só o que mudou', () => {
    expect(
      changesOf(
        { title: 'A', priority: 'high', status: 'todo' },
        { title: 'A', priority: 'low', status: 'todo' },
      ),
    ).toEqual([{ field: 'priority', from: 'high', to: 'low' }]);
    expect(changesOf({}, { assignee: 'Ana' })).toEqual([{ field: 'assignee', from: null, to: 'Ana' }]);
  });

  it('o mês e o dia em Brasília', () => {
    expect(lastDayOf('2026-02')).toBe('2026-02-28');
    expect(lastDayOf('2028-02')).toBe('2028-02-29');
    expect(lastDayOf('2026-12')).toBe('2026-12-31');
    expect(addDays('2026-12-31', 1)).toBe('2027-01-01');
    expect(startOfMonthInBrasilia('2026-12').toISOString()).toBe('2026-12-01T03:00:00.000Z');
    expect(endOfDayInBrasilia('2026-12-31').toISOString()).toBe('2027-01-01T03:00:00.000Z');
  });

  it('separa a chave do achado da postura, com o recurso inteiro', () => {
    expect(parsePostureFindingKey('111111111111|s3_public|us-east-1|arn:aws:s3:::a|b')).toEqual({
      accountId: '111111111111',
      checkId: 's3_public',
      region: 'us-east-1',
      resource: 'arn:aws:s3:::a|b',
    });
    expect(parsePostureFindingKey('111111111111|iam_root_mfa|global|')).toMatchObject({ resource: null });
    expect(parsePostureFindingKey('sem-partes')).toBeNull();
  });

  it('a validade soma meses e fica no último dia do mês quando o dia não existe', () => {
    expect(addValidity(new Date('2026-12-08T15:00:00Z'), 6).toISOString()).toBe('2027-06-08T15:00:00.000Z');
    expect(addValidity(new Date('2026-08-31T15:00:00Z'), 6).toISOString()).toBe('2027-02-28T15:00:00.000Z');
    expect(addValidity(new Date('2026-12-08T15:00:00Z'), 12).toISOString()).toBe('2027-12-08T15:00:00.000Z');
  });
});
