import {
  ACCESS_REVIEW_INTERVAL_DAYS,
  ACCESS_REVIEW_STATE_LABELS,
  type AccessReviewStatusView,
} from '@verax/shared';
import { formatCount, formatDate, plural } from '@/lib/format';
import { hasAccessReview } from './access-review';
import { Cards, type DocumentPage, NumberCard } from './document-parts';

/** A página da revisão de acessos privilegiados no PDF; sem revisão nenhuma, ela não entra. */
export function accessReviewPages(status: AccessReviewStatusView | null): DocumentPage[] {
  if (!hasAccessReview(status)) return [];
  const last = status.lastCompletedAt;
  const progress = status.inProgress;
  return [
    {
      key: 'revisao-de-acessos',
      tone: 'light',
      label: 'Revisão de acessos',
      title: `Acessos privilegiados: ${ACCESS_REVIEW_STATE_LABELS[status.state].toLowerCase()}.`,
      subtitle: [
        last
          ? `Última revisão em ${formatDate(last)}${status.lastCompletedBy ? `, por ${status.lastCompletedBy.name}` : ''}.`
          : 'Nenhuma revisão concluída ainda.',
        `A cada ${ACCESS_REVIEW_INTERVAL_DAYS} dias.`,
        progress
          ? `Uma em andamento: ${progress.decided} de ${plural(progress.total, 'identidade', 'identidades')}.`
          : '',
      ]
        .filter(Boolean)
        .join(' '),
      body: (
        <Cards columns={3}>
          <NumberCard
            label="Identidades"
            value={formatCount(status.identities)}
            caption="Revisadas na última revisão"
          />
          <NumberCard
            label="Para remover"
            value={formatCount(status.toRemove)}
            caption="Acessos que a revisão mandou tirar"
          />
          <NumberCard
            label="Próxima revisão"
            value={status.dueAt ? formatDate(status.dueAt).slice(0, 5) : '—'}
            caption={status.dueAt ? `Até ${formatDate(status.dueAt)}` : 'Depois da primeira concluída'}
          />
        </Cards>
      ),
    },
  ];
}
