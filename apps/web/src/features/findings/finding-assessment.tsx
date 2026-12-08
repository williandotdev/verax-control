import { compareSeverity, type FindingDetail, type SeverityReason } from '@verax/shared';
import { ArrowDown, ArrowUp, Info, type LucideIcon } from 'lucide-react';
import { SeverityBadge } from '@/components/security/severity-badge';
import { useFindingAssessment } from './findings-api';
import { FindingNovelty } from './finding-novelty';
import { CLOSE_REASON_LABELS } from './labels';

const DIRECTION: Readonly<Record<SeverityReason['direction'], { icon: LucideIcon; label: string }>> = {
  down: { icon: ArrowDown, label: 'Rebaixa' },
  up: { icon: ArrowUp, label: 'Eleva' },
  info: { icon: Info, label: 'Informação' },
};

/** O título da seção: o que o desfecho fez com a severidade da regra. */
function headline(severity: FindingDetail['severity'], base: FindingDetail['severity']): string {
  const delta = compareSeverity(severity, base);
  if (delta < 0) return 'Severidade rebaixada pelo desfecho';
  if (delta > 0) return 'Severidade elevada pelo desfecho';
  return 'Severidade mantida';
}

/**
 * A severidade ajustada pelo desfecho (03/12/2026): a do alerta, a original da regra e o porquê de cada ajuste, e o motivo
 * do fechamento. Só aparece quando há o que dizer; num nó de antes (sem a rota), não aparece.
 */
export function FindingAssessmentSection({ finding }: { finding: FindingDetail }) {
  const { data } = useFindingAssessment(finding.id);
  if (!data || (data.reasons.length === 0 && data.closeReason === null)) return null;
  const changed = data.baseSeverity !== data.severity;
  return (
    <section aria-label="Severidade e desfecho" className="space-y-2 glass rounded-field p-3.5 text-sm">
      {data.reasons.length > 0 && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold">{headline(data.severity, data.baseSeverity)}</h3>
            <SeverityBadge severity={data.severity} />
            {changed && (
              <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                pela regra: <SeverityBadge severity={data.baseSeverity} />
              </span>
            )}
          </div>
          {data.novelty && <FindingNovelty kinds={data.novelty} />}
          <ul className="space-y-1">
            {data.reasons.map((reason) => {
              const { icon: Icon, label } = DIRECTION[reason.direction];
              return (
                <li key={reason.code} className="flex items-start gap-2">
                  <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  <span>
                    <span className="sr-only">{label}: </span>
                    {reason.text}
                  </span>
                </li>
              );
            })}
          </ul>
        </>
      )}
      {data.closeReason !== null && (
        <p>
          <span className="text-muted-foreground">Motivo do fechamento: </span>
          <span className="font-medium">{CLOSE_REASON_LABELS[data.closeReason].label}</span>
        </p>
      )}
    </section>
  );
}
