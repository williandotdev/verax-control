import { canRemediation, type RemediationChange, type RemediationStatus, type Role } from '@verax/shared';

/** O que a sessão quer fazer numa ação de correção. */
export type RemediationIntent =
  | { kind: 'plan' }
  | { kind: 'assign' }
  | { kind: 'status'; from: RemediationStatus; to: RemediationStatus; assigneeId: string | null };

/**
 * Quem pode o quê (`REMEDIATION_ROLES`): a Verax planeja (e cancela ou reabre o que cancelou); o administrador do
 * cliente define o responsável e muda qualquer status; o analista muda o status das ações em que é o responsável, menos
 * cancelar. `leitura` só vê.
 */
export function remediationAllowed(role: Role, userId: string, intent: RemediationIntent): boolean {
  switch (intent.kind) {
    case 'plan':
      return canRemediation(role, 'plan');
    case 'assign':
      return canRemediation(role, 'assign');
    case 'status':
      if (canRemediation(role, 'status')) return true;
      // A Verax só cancela o que planejou, ou devolve ao plano (`todo`) o que tinha cancelado.
      if (canRemediation(role, 'plan')) {
        return intent.to === 'cancelled' || (intent.to === 'todo' && intent.from === 'cancelled');
      }
      // O analista (e o administrador, que já passou acima) muda o status do que é dele, menos cancelar ou reabrir.
      return (
        canRemediation(role, 'ownStatus') &&
        intent.assigneeId === userId &&
        intent.from !== 'cancelled' &&
        intent.to !== 'cancelled'
      );
  }
}

/** As mudanças de um campo a outro, só as que mudaram de fato. */
export function changesOf(
  before: Readonly<Partial<Record<RemediationChange['field'], string | null>>>,
  after: Readonly<Partial<Record<RemediationChange['field'], string | null>>>,
): RemediationChange[] {
  const changes: RemediationChange[] = [];
  for (const [field, to] of Object.entries(after) as [RemediationChange['field'], string | null][]) {
    if (to === undefined) continue;
    const from = before[field] ?? null;
    if (from !== to) changes.push({ field, from, to });
  }
  return changes;
}

/** A data `AAAA-MM-DD` de uma coluna `@db.Date` (meia-noite UTC). */
export function dateOnly(value: Date): string {
  return value.toISOString().slice(0, 10);
}

/** A coluna `@db.Date` de uma data `AAAA-MM-DD`. */
export function toDateColumn(value: string): Date {
  return new Date(`${value}T00:00:00.000Z`);
}

/** O último dia de um mês `AAAA-MM`. */
export function lastDayOf(month: string): string {
  const [year = 0, index = 1] = month.split('-').map(Number);
  const day = new Date(Date.UTC(year, index, 0)).getUTCDate();
  return `${month}-${String(day).padStart(2, '0')}`;
}

/** A data `AAAA-MM-DD` somada de `days` dias. */
export function addDays(date: string, days: number): string {
  return dateOnly(new Date(toDateColumn(date).getTime() + days * 86_400_000));
}

/** O fim do dia `AAAA-MM-DD` em Brasília (UTC-3, sem horário de verão desde 2019), como instante. */
export function endOfDayInBrasilia(date: string): Date {
  return new Date(`${addDays(date, 1)}T03:00:00.000Z`);
}

/** O começo do mês `AAAA-MM` em Brasília, como instante. */
export function startOfMonthInBrasilia(month: string): Date {
  return new Date(`${month}-01T03:00:00.000Z`);
}

/**
 * A chave de um achado da postura (`postureFindingKey`) separada: conta, checagem, região e recurso. O recurso é o
 * resto (um ARN pode ter qualquer caractere); `null` quando a chave não tem as quatro partes.
 */
export function parsePostureFindingKey(
  key: string,
): { accountId: string; checkId: string; region: string; resource: string | null } | null {
  const parts = key.split('|');
  if (parts.length < 4) return null;
  const [accountId = '', checkId = '', region = '', ...rest] = parts;
  if (accountId === '' || checkId === '' || region === '') return null;
  const resource = rest.join('|');
  return { accountId, checkId, region, resource: resource === '' ? null : resource };
}

/** A validade: `months` meses depois de `from`, no mesmo dia e hora (o último dia do mês, se o dia não existir). */
export function addValidity(from: Date, months: number): Date {
  const target = new Date(from.getTime());
  const day = target.getUTCDate();
  target.setUTCDate(1);
  target.setUTCMonth(target.getUTCMonth() + months);
  const last = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(day, last));
  return target;
}
