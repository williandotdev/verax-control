import {
  ACCESS_DECISION_LABELS,
  ACCESS_IDENTITY_KIND_LABELS,
  ACCESS_REASON_LABELS,
  type AccessDecision,
  accessReviewDecisionInputSchema,
  type AccessReviewItem,
  MAX_ACCESS_REVIEW_JUSTIFICATION,
} from '@verax/shared';
import { useState } from 'react';
import { type Column, DataTable } from '@/components/data-table';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { SelectField } from '@/components/ui/select-field';
import { Tag, ToneBadge } from '@/components/ui/status';
import { TextAreaField } from '@/features/admin/admin-ui';
import { errorMessage } from '@/lib/errors';
import { formatDate } from '@/lib/format';
import { useDecideAccessItem } from './access-review-api';

const PAGE_SIZE = 25;
const FILTERS = [
  { value: '', label: 'Todas' },
  { value: 'pending', label: 'Pendentes' },
  { value: 'keep', label: 'Manter' },
  { value: 'remove', label: 'Remover' },
] as const;
type Filter = (typeof FILTERS)[number]['value'];

export function DecisionBadge({ item }: { item: AccessReviewItem }) {
  if (item.decision === null) return <ToneBadge tone="idle">Pendente</ToneBadge>;
  return (
    <ToneBadge tone={item.decision === 'keep' ? 'ok' : 'high'}>
      {ACCESS_DECISION_LABELS[item.decision]}
    </ToneBadge>
  );
}

/** A justificativa e quem decidiu, embaixo do selo. */
function DecisionDetail({ item }: { item: AccessReviewItem }) {
  if (item.decision === null) return null;
  return (
    <span className="block space-y-0.5 text-xs text-muted-foreground">
      {item.justification && (
        <span className="block wrap-anywhere text-foreground">{item.justification}</span>
      )}
      {item.decidedBy && item.decidedAt && (
        <span className="block">
          {item.decidedBy.name}, {formatDate(item.decidedAt)}
        </span>
      )}
    </span>
  );
}

/**
 * As identidades de uma revisão. Com `editable` (o administrador do cliente, numa revisão em andamento), cada linha tem
 * "Manter" e "Remover"; a decisão pode ser trocada até a conclusão.
 */
export function AccessReviewTable({
  reviewId,
  items,
  editable,
  caption,
}: {
  reviewId: string;
  items: readonly AccessReviewItem[];
  editable: boolean;
  caption: string;
}) {
  const [filter, setFilter] = useState<Filter>('');
  const [page, setPage] = useState(1);
  const [deciding, setDeciding] = useState<{ item: AccessReviewItem; decision: AccessDecision } | null>(null);

  const visible = items.filter((item) =>
    filter === '' ? true : filter === 'pending' ? item.decision === null : item.decision === filter,
  );
  const lastPage = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
  const current = Math.min(page, lastPage);
  const rows = visible.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE);

  const columns: Column<AccessReviewItem>[] = [
    {
      key: 'identidade',
      header: 'Identidade',
      card: 'title',
      cell: (item) => (
        <span className="block min-w-0">
          <span className="block font-medium wrap-anywhere">{item.label}</span>
          {item.identifier !== item.label && (
            <span className="block font-mono text-xs text-muted-foreground break-all">{item.identifier}</span>
          )}
        </span>
      ),
    },
    {
      key: 'tipo',
      header: 'Tipo',
      cell: (item) => (
        <span className="block">
          {ACCESS_IDENTITY_KIND_LABELS[item.kind]}
          {item.accountId && (
            <span className="block text-xs text-muted-foreground break-all">{item.accountId}</span>
          )}
        </span>
      ),
    },
    {
      key: 'motivos',
      header: 'Motivos',
      cell: (item) => (
        <span className="flex flex-wrap gap-1">
          {item.reasons.map((reason) => (
            <Tag key={reason}>{ACCESS_REASON_LABELS[reason]}</Tag>
          ))}
        </span>
      ),
    },
    {
      key: 'decisao',
      header: 'Decisão',
      card: 'status',
      cell: (item) => (
        <span className="block space-y-1">
          <DecisionBadge item={item} />
          <DecisionDetail item={item} />
        </span>
      ),
      cardCell: (item) => <DecisionBadge item={item} />,
      cardDetail: (item) => <DecisionDetail item={item} />,
    },
    ...(editable
      ? [
          {
            key: 'acoes',
            header: 'Ações',
            cell: (item: AccessReviewItem) => (
              <span className="flex flex-wrap gap-2 md:flex-nowrap">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  className="max-sm:h-11"
                  onClick={() => setDeciding({ item, decision: 'keep' })}
                >
                  Manter <span className="sr-only">{item.label}</span>
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  className="max-sm:h-11"
                  onClick={() => setDeciding({ item, decision: 'remove' })}
                >
                  Remover <span className="sr-only">{item.label}</span>
                </Button>
              </span>
            ),
          },
        ]
      : []),
  ];

  return (
    <>
      <DataTable
        caption={caption}
        columns={columns}
        rows={rows}
        rowKey={(item) => item.id}
        page={current}
        pageSize={PAGE_SIZE}
        total={visible.length}
        onPageChange={setPage}
        emptyTitle={items.length === 0 ? 'Nenhuma identidade privilegiada' : 'Nada com este filtro'}
        emptyDescription={
          items.length === 0
            ? 'A foto não encontrou identidade privilegiada nas fontes lidas.'
            : 'Escolha outro filtro.'
        }
        filters={
          <SelectField
            label="Mostrar"
            value={filter}
            onChange={(value) => {
              setFilter(FILTERS.find((option) => option.value === value)?.value ?? '');
              setPage(1);
            }}
            options={FILTERS}
          />
        }
      />
      {deciding && (
        <DecisionDialog
          key={`${deciding.item.id}:${deciding.decision}`}
          reviewId={reviewId}
          item={deciding.item}
          decision={deciding.decision}
          onClose={() => setDeciding(null)}
        />
      )}
    </>
  );
}

function DecisionDialog({
  reviewId,
  item,
  decision,
  onClose,
}: {
  reviewId: string;
  item: AccessReviewItem;
  decision: AccessDecision;
  onClose: () => void;
}) {
  const decide = useDecideAccessItem(reviewId);
  const [text, setText] = useState(item.decision === decision ? (item.justification ?? '') : '');
  const keep = decision === 'keep';
  const input = accessReviewDecisionInputSchema.safeParse({
    decision,
    ...(text.trim() !== '' && { justification: text.trim() }),
  });
  return (
    <ConfirmDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title={keep ? 'Manter o acesso' : 'Remover o acesso'}
      description={
        keep
          ? `${item.label}: diga por que o acesso continua necessário.`
          : `${item.label}: a Verax não remove o acesso; a decisão fica registrada para a correção.`
      }
      confirmLabel={keep ? 'Manter' : 'Marcar para remover'}
      busyLabel="Salvando…"
      danger={!keep}
      busy={decide.isPending}
      error={decide.error ? errorMessage(decide.error) : null}
      confirmDisabled={!input.success}
      onConfirm={() => {
        if (!input.success) return;
        decide.mutate({ itemId: item.id, input: input.data }, { onSuccess: onClose });
      }}
    >
      <TextAreaField
        label={keep ? 'Justificativa' : 'Nota (opcional)'}
        hint={keep ? 'Obrigatória, em poucas palavras.' : undefined}
        value={text}
        onChange={(event) => setText(event.target.value)}
        maxLength={MAX_ACCESS_REVIEW_JUSTIFICATION}
        rows={3}
        required={keep}
      />
    </ConfirmDialog>
  );
}
