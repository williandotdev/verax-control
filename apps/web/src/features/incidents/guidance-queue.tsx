import { OpenButton } from '@/features/detections/detection-list';
import type { DetectionSelection } from '@/features/detections/url-state';
import { GuidanceBadge } from '@/features/incidents/guidance';
import { useMinuteClock } from '@/features/incidents/guidance-format';
import { useAwaitingGuidance } from '@/features/incidents/incidents-api';
import { incidentTitle } from '@/features/incidents/narrative';
import { formatMinute, plural } from '@/lib/format';

/**
 * "Críticos aguardando orientação" (só a equipe da Verax, na visão Incidentes): os incidentes com prazo, sem orientação
 * e não resolvidos, do prazo mais próximo ao mais distante. Cada um abre o detalhe, onde fica "Registrar orientação".
 */
export function AwaitingGuidancePanel({
  selection,
  onOpen,
}: {
  selection: DetectionSelection;
  onOpen: (selection: NonNullable<DetectionSelection>, opener: HTMLElement) => void;
}) {
  const now = useMinuteClock();
  const awaiting = useAwaitingGuidance(true);
  // Carregando, ou num nó de antes (a rota não existe): a fila não aparece.
  if (!awaiting.data) return null;
  const { items, total } = awaiting.data;
  return (
    <section aria-labelledby="aguardando-orientacao" className="space-y-2 rounded-md border p-3">
      <h2 id="aguardando-orientacao" className="text-sm font-semibold">
        Críticos aguardando orientação ({total})
      </h2>
      {items.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nenhum.</p>
      ) : (
        <ul className="divide-y">
          {items.map(({ incident, guidance }) => {
            const title = incidentTitle(incident);
            return (
              <li key={incident.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <OpenButton
                  selected={selection?.id === incident.id}
                  label={`Abrir o incidente: ${title}`}
                  onOpen={(opener) => onOpen({ kind: 'incident', id: incident.id }, opener)}
                >
                  <span className="break-words">{title}</span>
                </OpenButton>
                <span className="text-xs text-muted-foreground">até {formatMinute(guidance.dueAt)}</span>
                <GuidanceBadge guidance={guidance} now={now} />
              </li>
            );
          })}
        </ul>
      )}
      {total > items.length && (
        <p className="text-xs text-muted-foreground">
          Mostrando os {plural(items.length, 'primeiro', 'primeiros')} pelo prazo.
        </p>
      )}
    </section>
  );
}
