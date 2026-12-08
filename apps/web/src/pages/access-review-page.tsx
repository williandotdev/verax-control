import {
  ACCESS_REVIEW_GAP_LABELS,
  ACCESS_REVIEW_STATE_LABELS,
  type AccessReview,
  type AccessReviewGap,
  type AccessReviewState,
  type AccessReviewStatusView,
  type AccessReviewSummary,
} from '@verax/shared';
import { type RefObject, useId, useRef, useState } from 'react';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Card, CardTitle } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Explainer } from '@/components/ui/explainer';
import { Sheet } from '@/components/ui/sheet';
import { Notice, type Tone, ToneBadge } from '@/components/ui/status';
import {
  useAccessReview,
  useAccessReviews,
  useAccessReviewStatus,
  useCompleteAccessReview,
  useStartAccessReview,
} from '@/features/access-review/access-review-api';
import { AccessReviewTable } from '@/features/access-review/access-review-table';
import { AdminShell, FormError } from '@/features/admin/admin-ui';
import { useMe } from '@/features/session/session';
import { errorMessage } from '@/lib/errors';
import { formatDate, formatCount, plural } from '@/lib/format';
import { useClientPage } from '@/lib/use-client-page';

const STATE_TONES: Readonly<Record<AccessReviewState, Tone>> = {
  never: 'medium',
  ok: 'ok',
  due_soon: 'medium',
  overdue: 'high',
};

/**
 * Revisão trimestral dos acessos privilegiados (promessa do playbook). O administrador do cliente inicia a revisão (a
 * API tira a foto das identidades privilegiadas que a Verax já lê), marca cada uma como "manter" ou "remover" e conclui;
 * a próxima vence em 90 dias. A equipe da Verax acompanha, só leitura. A Verax só lê: "remover" é a decisão registrada
 * para a correção, nunca uma ação na conta do cliente.
 */
export function AccessReviewPage() {
  const { data: me } = useMe();
  const hasTenant = me?.scopeTenantId != null;
  return (
    <AdminShell
      title="Revisão de acessos"
      description="A cada trimestre: quem tem acesso privilegiado, manter ou remover."
    >
      {hasTenant && (
        <Explainer about="Revisão de acessos" className="-mt-3">
          <p>
            Ao iniciar, a revisão tira uma foto das identidades privilegiadas que a Verax já lê: a conta root
            e os usuários do IAM com risco (sem MFA, chave antiga ou sem uso), quem recebeu acesso de
            administrador nos alertas da AWS e da Cloudflare e os administradores deste painel.
          </p>
          <p>
            Para cada uma, o administrador marca &quot;manter&quot;, com uma justificativa curta, ou
            &quot;remover&quot;. A Verax só lê e nunca remove acesso: ao concluir, cada &quot;remover&quot;
            vira uma ação no plano de correções, com prazo de 30 dias.
          </p>
          <p>
            Ao concluir, ficam quem concluiu e quando, e a próxima revisão vence em 90 dias. Toda decisão vai
            para a auditoria.
          </p>
        </Explainer>
      )}
      {hasTenant && me && <AccessReviewContent canDecide={me.role === 'admin_cliente'} />}
    </AdminShell>
  );
}

function AccessReviewContent({ canDecide }: { canDecide: boolean }) {
  const status = useAccessReviewStatus();
  const list = useAccessReviews();
  const statusTitle = useRef<HTMLHeadingElement | null>(null);
  const [completed, setCompleted] = useState(false);

  // O nó de antes da revisão responde 404.
  if (status.data === null || list.data === null) {
    return (
      <EmptyState
        title="Esta tela chega com a próxima versão do servidor"
        description="Depois da atualização do servidor deste cliente, a revisão de acessos aparece aqui."
      />
    );
  }
  if (status.isError) return <ErrorState error={status.error} onRetry={() => void status.refetch()} />;
  if (!status.data) return <LoadingState rows={4} label="Carregando a revisão" />;
  const inProgress = status.data.inProgress;

  return (
    <div className="space-y-6">
      {completed && !inProgress && (
        <p role="status" className="text-sm">
          Revisão concluída.
        </p>
      )}
      <StatusCard
        status={status.data}
        canDecide={canDecide}
        titleRef={statusTitle}
        onStarted={() => setCompleted(false)}
      />
      {inProgress && (
        <CurrentReview
          summary={inProgress}
          canDecide={canDecide}
          fallbackFocus={statusTitle}
          onCompleted={() => setCompleted(true)}
        />
      )}
      <History reviews={list.data?.items} error={list.error} onRetry={() => void list.refetch()} />
    </div>
  );
}

function Reminder({ status }: { status: AccessReviewStatusView }) {
  const { state, dueAt, inProgress } = status;
  const next = inProgress ? 'Conclua a revisão em andamento.' : null;
  if (state === 'overdue') {
    return (
      <Notice tone="high" title="Revisão vencida">
        <p>
          Venceu em {dueAt ? formatDate(dueAt) : '—'}. {next}
        </p>
      </Notice>
    );
  }
  if (state === 'never') {
    return (
      <Notice tone="medium" title="Nenhuma revisão concluída">
        {next && <p>{next}</p>}
      </Notice>
    );
  }
  if (state === 'due_soon') {
    return (
      <Notice tone="medium" title="A revisão vence em breve">
        <p>
          Vence em {dueAt ? formatDate(dueAt) : '—'}. {next}
        </p>
      </Notice>
    );
  }
  return null;
}

function StatusCard({
  status,
  canDecide,
  titleRef,
  onStarted,
}: {
  status: AccessReviewStatusView;
  canDecide: boolean;
  titleRef: RefObject<HTMLHeadingElement | null>;
  onStarted: () => void;
}) {
  const start = useStartAccessReview();
  return (
    <Card aria-labelledby="acessos-situacao" className="space-y-3">
      <CardTitle id="acessos-situacao" ref={titleRef} tabIndex={-1}>
        Situação
      </CardTitle>
      {/* Fora do "em dia", o aviso abaixo já diz a situação (e o que fazer). */}
      {status.state === 'ok' && (
        <ToneBadge tone={STATE_TONES[status.state]}>{ACCESS_REVIEW_STATE_LABELS[status.state]}</ToneBadge>
      )}
      <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
        <div>
          <dt className="text-muted-foreground">Última concluída</dt>
          <dd>
            {status.lastCompletedAt
              ? `${formatDate(status.lastCompletedAt)}${status.lastCompletedBy ? `, por ${status.lastCompletedBy.name}` : ''}`
              : '—'}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Próxima até</dt>
          <dd>{status.dueAt ? formatDate(status.dueAt) : '—'}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Identidades revisadas</dt>
          <dd>{formatCount(status.identities)}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Marcadas para remover</dt>
          <dd>{formatCount(status.toRemove)}</dd>
        </div>
      </dl>
      <Reminder status={status} />
      {canDecide && !status.inProgress && (
        <div className="space-y-2">
          <Button
            type="button"
            disabled={start.isPending}
            onClick={() => start.mutate(undefined, { onSuccess: onStarted })}
          >
            {start.isPending ? 'Iniciando…' : 'Iniciar revisão'}
          </Button>
          <FormError error={start.error} />
        </div>
      )}
      {!canDecide && (
        <p className="text-sm text-muted-foreground">
          A Verax acompanha; quem decide é o administrador do cliente.
        </p>
      )}
    </Card>
  );
}

function Gaps({ gaps }: { gaps: readonly AccessReviewGap[] }) {
  if (gaps.length === 0) return null;
  return (
    <Explainer label="O que a revisão não alcança" about="lacunas de dado da revisão">
      <ul className="list-disc space-y-1 pl-5">
        {gaps.map((gap) => (
          <li key={`${gap.code}:${gap.accountId ?? ''}`}>
            {ACCESS_REVIEW_GAP_LABELS[gap.code]}
            {gap.accountId && ` Conta ${gap.accountId}.`}
          </li>
        ))}
      </ul>
    </Explainer>
  );
}

function CurrentReview({
  summary,
  canDecide,
  fallbackFocus,
  onCompleted,
}: {
  summary: AccessReviewSummary;
  canDecide: boolean;
  fallbackFocus: RefObject<HTMLHeadingElement | null>;
  onCompleted: () => void;
}) {
  const query = useAccessReview(summary.id);
  const review = query.data;
  return (
    <section aria-labelledby="acessos-andamento" className="space-y-3">
      <header className="flex flex-wrap items-end justify-between gap-x-4 gap-y-1">
        <div className="space-y-1">
          <h2 id="acessos-andamento" className="text-lg font-semibold">
            Revisão em andamento
          </h2>
          <p className="text-sm text-muted-foreground">
            Iniciada em {formatDate(summary.startedAt)}
            {summary.startedBy ? ` por ${summary.startedBy.name}` : ''}.
          </p>
        </div>
        {review && (
          <p aria-live="polite" className="text-sm font-medium">
            {formatCount(review.decided)} de {formatCount(review.total)} decididas
          </p>
        )}
      </header>
      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : !review ? (
        <LoadingState rows={4} label="Carregando as identidades" />
      ) : (
        <>
          <Gaps gaps={review.gaps} />
          <AccessReviewTable
            reviewId={review.id}
            items={review.items}
            editable={canDecide && review.status === 'in_progress'}
            caption="Identidades da revisão em andamento"
          />
          {canDecide && review.status === 'in_progress' && (
            <CompleteControl review={review} fallbackFocus={fallbackFocus} onCompleted={onCompleted} />
          )}
        </>
      )}
    </section>
  );
}

function CompleteControl({
  review,
  fallbackFocus,
  onCompleted,
}: {
  review: AccessReview;
  fallbackFocus: RefObject<HTMLHeadingElement | null>;
  onCompleted: () => void;
}) {
  const complete = useCompleteAccessReview(review.id);
  const [open, setOpen] = useState(false);
  const pendingId = useId();
  const pending = review.total - review.decided;
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button
        type="button"
        disabled={pending > 0}
        aria-describedby={pending > 0 ? pendingId : undefined}
        onClick={() => setOpen(true)}
      >
        Concluir revisão
      </Button>
      {pending > 0 && (
        <p id={pendingId} className="text-sm text-muted-foreground">
          Falta decidir {plural(pending, 'identidade', 'identidades')}.
        </p>
      )}
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title="Concluir a revisão"
        description="Ficam registrados quem concluiu e quando; a próxima vence em 90 dias."
        confirmLabel="Concluir revisão"
        busyLabel="Concluindo…"
        busy={complete.isPending}
        error={complete.error ? errorMessage(complete.error) : null}
        fallbackFocus={fallbackFocus}
        onConfirm={() =>
          complete.mutate(undefined, {
            onSuccess: () => {
              setOpen(false);
              onCompleted();
            },
          })
        }
      >
        <p>
          {plural(review.keep, 'identidade mantida', 'identidades mantidas')} e{' '}
          {plural(review.remove, 'marcada para remover', 'marcadas para remover')}.
        </p>
        {review.remove > 0 && (
          <p>Cada uma marcada para remover vira uma ação no plano de correções, com prazo de 30 dias.</p>
        )}
      </ConfirmDialog>
    </div>
  );
}

function History({
  reviews,
  error,
  onRetry,
}: {
  reviews: readonly AccessReviewSummary[] | undefined;
  error: unknown;
  onRetry: () => void;
}) {
  const [openId, setOpenId] = useState<string | null>(null);
  const completed = reviews?.filter((review) => review.status === 'completed');
  // As últimas 20 revisões vêm inteiras da API: a página é cortada aqui.
  const paged = useClientPage(completed, { pageSize: 10 });
  const opened = completed?.find((review) => review.id === openId) ?? null;
  const columns: Column<AccessReviewSummary>[] = [
    {
      key: 'concluida',
      header: 'Concluída em',
      card: 'title',
      cell: (review) => (
        <button
          type="button"
          className="min-h-6 rounded font-medium underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring max-sm:min-h-11"
          onClick={() => setOpenId(review.id)}
        >
          <span className="sr-only">Revisão de</span>{' '}
          {review.completedAt ? formatDate(review.completedAt) : '—'}
        </button>
      ),
    },
    {
      key: 'por',
      header: 'Concluída por',
      cell: (review) => review.completedBy?.name ?? '—',
    },
    { key: 'identidades', header: 'Identidades', cell: (review) => formatCount(review.total) },
    { key: 'remover', header: 'Para remover', cell: (review) => formatCount(review.remove) },
  ];
  return (
    <section aria-labelledby="acessos-historico" className="space-y-3">
      <h2 id="acessos-historico" className="text-lg font-semibold">
        Histórico
      </h2>
      <DataTable
        caption="Revisões concluídas"
        columns={columns}
        rowKey={(review) => review.id}
        {...paged}
        loading={reviews === undefined && !error}
        error={error}
        onRetry={onRetry}
        emptyTitle="Histórico vazio"
        emptyDescription="As revisões concluídas ficam aqui, com as decisões de cada identidade."
      />
      <Sheet
        open={opened !== null}
        onOpenChange={(next) => (next ? undefined : setOpenId(null))}
        size="wide"
        title={opened?.completedAt ? `Revisão de ${formatDate(opened.completedAt)}` : 'Revisão'}
        description={
          opened?.completedBy ? `Concluída por ${opened.completedBy.name}. Só leitura.` : 'Só leitura.'
        }
      >
        {opened && <HistoryDetail id={opened.id} />}
      </Sheet>
    </section>
  );
}

function HistoryDetail({ id }: { id: string }) {
  const query = useAccessReview(id);
  if (query.isError) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  if (!query.data) return <LoadingState rows={4} label="Carregando a revisão" />;
  return (
    <div className="space-y-3">
      <Gaps gaps={query.data.gaps} />
      <AccessReviewTable
        reviewId={query.data.id}
        items={query.data.items}
        editable={false}
        caption="Identidades da revisão concluída"
      />
    </div>
  );
}
