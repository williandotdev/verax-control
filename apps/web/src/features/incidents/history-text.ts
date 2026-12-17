import { type IncidentChange, type IncidentEvent, isIncidentStatus } from '@verax/shared';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import { plural } from '@/lib/format';

/** Os textos do histórico do incidente, os mesmos na tela (`incident-history.tsx`) e no PDF da exportação. */

function statusLabel(value: string | null): string {
  return isIncidentStatus(value) ? INCIDENT_STATUS_LABELS[value].label : '—';
}

export function changeText(change: IncidentChange): string {
  return change.field === 'status'
    ? `Status: ${statusLabel(change.from)} → ${statusLabel(change.to)}`
    : `Responsável: ${change.from ?? 'Ninguém'} → ${change.to ?? 'Ninguém'}`;
}

/** O título de cada evento, em português. */
export function eventTitle(event: IncidentEvent): string {
  const count = event.findingCount ?? 0;
  switch (event.kind) {
    case 'created':
      return event.findingCount === null
        ? 'Incidente confirmado'
        : `Incidente confirmado com ${plural(count, 'alerta', 'alertas')}`;
    case 'status':
      return 'Status alterado';
    case 'assigned':
      return 'Responsável alterado';
    case 'findings_added':
      return `${plural(count, 'alerta adicionado', 'alertas adicionados')}${event.bulk ? ' pela triagem em massa' : ''}`;
    case 'findings_removed':
      return `${plural(count, 'alerta removido', 'alertas removidos')}${event.bulk ? ' ao desfazer a triagem em massa' : ''}`;
    case 'comment':
      return 'Comentário';
    case 'resolved':
      if (event.bulk) return 'Incidente concluído ao desfazer a triagem em massa';
      return event.derived
        ? 'Incidente concluído (antes do histórico, sem observação)'
        : 'Incidente concluído';
    case 'reopened':
      return 'Incidente reaberto';
    case 'guidance':
      return 'Orientação da Verax registrada';
  }
}

/** Quem fez: a pessoa, ou o que se sabe dela. */
export function actorText(event: IncidentEvent): string {
  if (event.actor) return event.actor.name;
  return event.derived ? 'Quem fez não ficou registrado' : 'Sistema';
}

/** As mudanças que o evento mostra: na confirmação, o responsável escolhido; no resto, o status e o responsável. */
export function eventChanges(event: IncidentEvent): string[] {
  if (event.kind === 'created') {
    return event.changes
      .filter((change) => change.to !== null)
      .map((change) => `Responsável: ${change.to ?? 'Ninguém'}`);
  }
  return event.changes.map(changeText);
}
