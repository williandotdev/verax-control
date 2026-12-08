import {
  ACCESS_REVIEW_INTERVAL_DAYS,
  ACCESS_REVIEW_STATE_LABELS,
  type AccessReviewStatusView,
} from '@verax/shared';
import { StatTile } from '@/components/charts/stat-tile';
import { formatCount, formatDate } from '@/lib/format';
import { hasAccessReview } from './access-review';
import { ReportSection } from './report-section';

/** A revisão de acessos privilegiados na tela. Sem a rota ou sem a permissão (só quem administra), a seção não aparece. */
export function AccessReviewSection({ status }: { status: AccessReviewStatusView | null }) {
  if (status === null) return null;
  return (
    <ReportSection
      id="executivo-revisao-acessos"
      title="Revisão de acessos"
      description={`Os acessos privilegiados revistos a cada ${ACCESS_REVIEW_INTERVAL_DAYS} dias. A situação de hoje.`}
    >
      {hasAccessReview(status) ? (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatTile
            label="Situação"
            value={ACCESS_REVIEW_STATE_LABELS[status.state]}
            detail={
              status.lastCompletedAt
                ? `Última em ${formatDate(status.lastCompletedAt)}`
                : 'Nenhuma revisão concluída'
            }
          />
          <StatTile label="Identidades" value={formatCount(status.identities)} detail="Na última revisão" />
          <StatTile label="Para remover" value={formatCount(status.toRemove)} detail="Na última revisão" />
          <StatTile
            label="Próxima"
            value={status.dueAt ? formatDate(status.dueAt) : '—'}
            detail={
              status.inProgress
                ? `Em andamento: ${status.inProgress.decided} de ${status.inProgress.total}`
                : undefined
            }
          />
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">Nenhuma revisão de acessos feita ainda.</p>
      )}
    </ReportSection>
  );
}
