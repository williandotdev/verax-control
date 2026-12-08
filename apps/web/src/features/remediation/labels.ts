import type {
  RemediationChangeField,
  RemediationOrigin,
  RemediationPriority,
  RemediationStatus,
  RiskAcceptanceState,
} from '@verax/shared';
import type { Tone } from '@/components/ui/status';

export const STATUS_LABELS: Readonly<Record<RemediationStatus, string>> = {
  todo: 'A fazer',
  in_progress: 'Em andamento',
  done: 'Feita',
  cancelled: 'Cancelada',
};

export const STATUS_TONES: Readonly<Record<RemediationStatus, Tone>> = {
  todo: 'idle',
  in_progress: 'low',
  done: 'ok',
  cancelled: 'idle',
};

export const PRIORITY_LABELS: Readonly<Record<RemediationPriority, string>> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Média',
  low: 'Baixa',
};

export const ORIGIN_LABELS: Readonly<Record<RemediationOrigin, string>> = {
  posture_finding: 'Postura',
  incident: 'Incidente',
  risk: 'Mapa de riscos',
  access_review: 'Revisão de acessos',
  manual: 'Manual',
};

export const ACCEPTANCE_STATE_LABELS: Readonly<Record<RiskAcceptanceState, string>> = {
  active: 'Em vigor',
  expired: 'Vencido',
  revoked: 'Revogado',
};

export const CHANGE_FIELD_LABELS: Readonly<Record<RemediationChangeField, string>> = {
  title: 'Título',
  description: 'Descrição',
  priority: 'Prioridade',
  dueDate: 'Prazo',
  targetMonth: 'Mês',
  assignee: 'Responsável',
  status: 'Status',
};

const MONTH_NAMES = [
  'janeiro',
  'fevereiro',
  'março',
  'abril',
  'maio',
  'junho',
  'julho',
  'agosto',
  'setembro',
  'outubro',
  'novembro',
  'dezembro',
];

/** `2026-12` → "dezembro de 2026". */
export function formatMonth(month: string): string {
  const [year, index] = month.split('-').map(Number);
  return `${MONTH_NAMES[(index ?? 1) - 1] ?? month} de ${year ?? ''}`;
}

/** `2026-12-31` → "31/12/2026" (a data, sem fuso). */
export function formatDueDate(date: string): string {
  const [year, month, day] = date.split('-');
  return `${day}/${month}/${year}`;
}

/** O valor de um campo no histórico, como a pessoa lê. */
export function describeChangeValue(field: RemediationChangeField, value: string | null): string {
  if (value === null || value === '') return '—';
  if (field === 'status') return STATUS_LABELS[value as RemediationStatus] ?? value;
  if (field === 'priority') return PRIORITY_LABELS[value as RemediationPriority] ?? value;
  if (field === 'dueDate') return formatDueDate(value);
  if (field === 'targetMonth') return formatMonth(value);
  return value;
}
