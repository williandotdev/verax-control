import {
  type Risk,
  RISK_CATEGORIES,
  RISK_CATEGORY_LABELS,
  RISK_IMPACT_LABELS,
  RISK_LEVEL_LABELS,
  RISK_PROBABILITY_LABELS,
  RISK_REVIEW_FIELD_LABELS,
  RISK_STATUS_LABELS,
  RISK_STATUSES,
  RISK_TREATMENT_LABELS,
  RISK_TREATMENTS,
  type RiskCategory,
  type RiskCreate,
  riskCreateSchema,
  type RiskLevel,
  type RiskReview,
  type RiskReviewChange,
  type RiskStatus,
  type RiskSuggestion,
  type RiskTreatment,
  riskUpdateSchema,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import { Notice, Tag, ToneBadge } from '@/components/ui/status';
import { FormError, SelectInput, TextAreaField } from '@/features/admin/admin-ui';
import { fieldErrors } from '@/features/admin/forms';
import { formatDate, formatMinute, plural } from '@/lib/format';
import { cellKey, type MatrixCell, parseCellKey } from './matrix-cells';
import { RiskMatrix } from './risk-matrix';
import { RiskTreatmentLink } from './risk-treatment';
import {
  isRiskMapUnavailable,
  useCommentRisk,
  useCreateReview,
  useCreateRisk,
  useRiskComments,
  useRiskReviews,
  useRisks,
  useRiskSuggestions,
  useUpdateRisk,
} from './risks-api';

const PAGE_SIZE = 20;
const NEW = 'novo';

const options = <T extends string>(values: readonly T[], labels: Readonly<Record<T, string>>) =>
  values.map((value) => ({ value, label: labels[value] }));
const scaleOptions = (labels: readonly string[]) =>
  labels.map((label, index) => ({ value: String(index + 1), label: `${index + 1} · ${label}` }));

const CATEGORY_OPTIONS = options(RISK_CATEGORIES, RISK_CATEGORY_LABELS);
const TREATMENT_OPTIONS = options(RISK_TREATMENTS, RISK_TREATMENT_LABELS);
const STATUS_OPTIONS = options(RISK_STATUSES, RISK_STATUS_LABELS);
const PROBABILITY_OPTIONS = scaleOptions(RISK_PROBABILITY_LABELS);
const IMPACT_OPTIONS = scaleOptions(RISK_IMPACT_LABELS);

/** O nível do risco: o selo com ícone e o rótulo (nunca só a cor) e a conta. */
export function RiskLevelBadge({ level, score }: { level: RiskLevel; score?: number }) {
  return (
    <ToneBadge tone={level} className="whitespace-nowrap">
      {RISK_LEVEL_LABELS[level]}
      {score !== undefined && <span className="text-muted-foreground"> ({score})</span>}
    </ToneBadge>
  );
}

/** A aba "Mapa": a revisão, a matriz 5×5, a lista, as sugestões da postura e as revisões. */
export function RiskMapTab({ canWrite, canComment }: { canWrite: boolean; canComment: boolean }) {
  const [params, setParams] = useSearchParams();
  const risks = useRisks(true);
  const reviews = useRiskReviews(true);
  const suggestions = useRiskSuggestions(canWrite);
  const [page, setPage] = useState(1);
  const cell = parseCellKey(params.get('celula'));
  const open = params.get('risco');
  const suggestionId = params.get('sugestao');
  const reviewing = params.get('revisao') === 'nova';

  const update = (changes: Record<string, string | null>) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) {
        if (value === null) next.delete(key);
        else next.set(key, value);
      }
      return next;
    });

  if (risks.isPending) return <LoadingState label="Carregando o mapa de riscos" />;
  if (risks.error) {
    if (isRiskMapUnavailable(risks.error)) {
      return (
        <EmptyState
          title="Ainda não disponível"
          description="O mapa de riscos chega com a próxima atualização do nó deste cliente."
        />
      );
    }
    return <ErrorState error={risks.error} onRetry={() => void risks.refetch()} />;
  }

  const all = risks.data.items;
  const filtered = cell
    ? all.filter((risk) => risk.status !== 'closed' && cellKey(risk) === cellKey(cell))
    : all;
  const pageRows = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const selected = all.find((risk) => risk.id === open) ?? null;
  const suggestion = suggestions.data?.items.find((item) => item.checkId === suggestionId) ?? null;
  const status = reviews.data?.status;

  const columns: Column<Risk>[] = [
    {
      key: 'risco',
      card: 'title',
      header: 'Risco',
      className: 'min-w-56',
      cell: (row) => (
        <button
          type="button"
          className="min-h-11 text-left hover:underline md:min-h-0"
          onClick={() => update({ risco: row.id })}
        >
          <span className="block text-sm font-medium">{row.title}</span>
          <span className="block text-xs text-muted-foreground">{RISK_CATEGORY_LABELS[row.category]}</span>
        </button>
      ),
    },
    {
      key: 'nivel',
      card: 'status',
      header: 'Nível',
      cell: (row) => <RiskLevelBadge level={row.level} score={row.score} />,
    },
    { key: 'responsavel', header: 'Responsável', cell: (row) => row.owner },
    { key: 'tratamento', header: 'Tratamento', cell: (row) => RISK_TREATMENT_LABELS[row.treatment] },
    { key: 'situacao', header: 'Situação', cell: (row) => RISK_STATUS_LABELS[row.status] },
  ];

  return (
    <div className="space-y-4">
      {status && <ReviewStatusLine status={status} />}
      {canWrite && (
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => update({ risco: NEW })}>Novo risco</Button>
          <Button variant="secondary" onClick={() => update({ revisao: 'nova' })}>
            Registrar revisão
          </Button>
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,26rem)_minmax(0,1fr)]">
        <Card>
          <CardHeader>
            <div className="space-y-1">
              <CardTitle>Matriz</CardTitle>
              <CardDescription>Riscos em aberto por probabilidade e impacto.</CardDescription>
            </div>
          </CardHeader>
          <RiskMatrix
            risks={all}
            selected={cell}
            onSelect={(next) => {
              setPage(1);
              update({ celula: next ? cellKey(next) : null });
            }}
          />
        </Card>
        <div className="min-w-0 space-y-2">
          {cell && <CellFilter cell={cell} onClear={() => update({ celula: null })} />}
          <DataTable
            caption="Riscos do cliente"
            columns={columns}
            rows={pageRows}
            rowKey={(row) => row.id}
            page={page}
            pageSize={PAGE_SIZE}
            total={filtered.length}
            onPageChange={setPage}
            emptyTitle={cell ? 'Nenhum risco nesta célula' : 'Nenhum risco registrado'}
            emptyDescription={
              cell
                ? undefined
                : canWrite
                  ? 'Registre o primeiro ou confirme uma sugestão da postura.'
                  : 'A Verax monta o mapa no início do acompanhamento.'
            }
          />
        </div>
      </div>
      {canWrite && suggestions.data && suggestions.data.items.length > 0 && (
        <SuggestionList items={suggestions.data.items} onConfirm={(id) => update({ sugestao: id })} />
      )}
      <ReviewHistory reviews={reviews.data?.items} error={reviews.error} />
      <Sheet
        open={open !== null && (open === NEW ? canWrite : selected !== null)}
        onOpenChange={(value) => {
          if (!value) update({ risco: null });
        }}
        title={open === NEW ? 'Novo risco' : (selected?.title ?? '')}
        description={selected ? RISK_CATEGORY_LABELS[selected.category] : undefined}
      >
        {open === NEW ? (
          <RiskForm onDone={() => update({ risco: null })} />
        ) : (
          selected && (
            <RiskDetail
              key={selected.id}
              risk={selected}
              canWrite={canWrite}
              canComment={canComment}
              onDone={() => update({ risco: null })}
            />
          )
        )}
      </Sheet>
      <Sheet
        open={suggestion !== null}
        onOpenChange={(value) => {
          if (!value) update({ sugestao: null });
        }}
        title="Confirmar sugestão"
        description={suggestion?.checkTitle}
      >
        {suggestion && (
          <RiskForm
            key={suggestion.checkId}
            suggestion={suggestion}
            onDone={() => update({ sugestao: null })}
          />
        )}
      </Sheet>
      <Sheet
        open={reviewing && canWrite}
        onOpenChange={(value) => {
          if (!value) update({ revisao: null });
        }}
        title="Registrar revisão"
        description="A revisão trimestral do mapa."
      >
        <ReviewForm onDone={() => update({ revisao: null })} />
      </Sheet>
    </div>
  );
}

function ReviewStatusLine({
  status,
}: {
  status: { lastReviewedAt: string | null; dueAt: string | null; overdue: boolean };
}) {
  if (status.overdue) {
    return (
      <Notice tone="high" title="Revisão vencida" data-testid="revisao-vencida">
        {status.lastReviewedAt
          ? `A última revisão foi em ${formatDate(status.lastReviewedAt)}. A revisão do mapa é a cada 90 dias.`
          : 'O mapa ainda não teve revisão. A revisão do mapa é a cada 90 dias.'}
      </Notice>
    );
  }
  if (status.dueAt === null) return null;
  return (
    <p className="text-sm text-muted-foreground">
      {status.lastReviewedAt ? `Última revisão em ${formatDate(status.lastReviewedAt)}. ` : ''}
      Próxima revisão até {formatDate(status.dueAt)}.
    </p>
  );
}

function CellFilter({ cell, onClear }: { cell: MatrixCell; onClear: () => void }) {
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm">
      Na célula: probabilidade {cell.probability} e impacto {cell.impact}.
      <Button variant="ghost" size="sm" onClick={onClear}>
        Ver todos
      </Button>
    </p>
  );
}

function SuggestionList({
  items,
  onConfirm,
}: {
  items: readonly RiskSuggestion[];
  onConfirm: (id: string) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <div className="space-y-1">
          <CardTitle>Sugestões da postura</CardTitle>
          <CardDescription>Achados críticos e altos que ainda não estão no mapa.</CardDescription>
        </div>
      </CardHeader>
      <ul className="divide-y">
        {items.map((item) => (
          <li key={item.checkId} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <div className="min-w-0 space-y-0.5">
              <p className="text-sm font-medium break-words">{item.checkTitle}</p>
              <p className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <ToneBadge tone={item.severity} className="text-xs">
                  {item.severity === 'critical' ? 'Crítico' : 'Alto'}
                </ToneBadge>
                {plural(item.failures, 'recurso', 'recursos')} · {plural(item.accounts, 'conta', 'contas')}
              </p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              aria-label={`Confirmar: ${item.checkTitle}`}
              onClick={() => onConfirm(item.checkId)}
            >
              Confirmar
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function changeText(change: RiskReviewChange): string {
  if (change.change === 'added') return `Entrou: ${change.title}`;
  if (change.change === 'removed') return `Saiu: ${change.title}`;
  const fields = change.fields.map((field) => {
    const show = (value: string | number) =>
      field.field === 'treatment'
        ? (RISK_TREATMENT_LABELS[value as RiskTreatment] ?? String(value))
        : field.field === 'status'
          ? (RISK_STATUS_LABELS[value as RiskStatus] ?? String(value))
          : String(value);
    return `${RISK_REVIEW_FIELD_LABELS[field.field]} ${show(field.before)} → ${show(field.after)}`;
  });
  return `Mudou: ${change.title} (${fields.join('; ')})`;
}

function ReviewHistory({ reviews, error }: { reviews: readonly RiskReview[] | undefined; error: unknown }) {
  return (
    <Card>
      <CardHeader>
        <div className="space-y-1">
          <CardTitle>Revisões</CardTitle>
          <CardDescription>Quem revisou, quando e o que mudou.</CardDescription>
        </div>
      </CardHeader>
      {error ? (
        isRiskMapUnavailable(error) ? null : (
          <ErrorState error={error} />
        )
      ) : reviews === undefined ? (
        <LoadingState rows={1} label="Carregando as revisões" />
      ) : reviews.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nenhuma revisão registrada.</p>
      ) : (
        <ol className="space-y-3">
          {reviews.map((review) => (
            <li key={review.id} className="space-y-1 border-l-2 pl-3">
              <p className="text-sm font-medium">
                {formatMinute(review.reviewedAt)}
                {review.reviewedBy && (
                  <span className="font-normal text-muted-foreground"> · {review.reviewedBy}</span>
                )}
              </p>
              {review.note && <p className="text-sm">{review.note}</p>}
              {review.changes.length === 0 ? (
                <p className="text-xs text-muted-foreground">Nada mudou desde a anterior.</p>
              ) : (
                <details>
                  <summary className="cursor-pointer text-xs text-muted-foreground">
                    {plural(review.changes.length, 'mudança', 'mudanças')}
                  </summary>
                  <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs">
                    {review.changes.map((change) => (
                      <li key={`${change.riskId}:${change.change}`} className="break-words">
                        {changeText(change)}
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}

function ReviewForm({ onDone }: { onDone: () => void }) {
  const [note, setNote] = useState('');
  const create = useCreateReview();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate({ note: note.trim() || undefined }, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Confira probabilidade, impacto, responsável e tratamento de cada risco antes de registrar. A revisão
        guarda o que mudou desde a anterior.
      </p>
      <TextAreaField
        label="Observação (opcional)"
        value={note}
        onChange={(event) => setNote(event.target.value)}
        maxLength={1000}
      />
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        Registrar revisão
      </Button>
    </form>
  );
}

interface FormValues {
  title: string;
  description: string;
  category: RiskCategory;
  probability: string;
  impact: string;
  owner: string;
  treatment: RiskTreatment;
  status: RiskStatus;
}

function RiskFields({
  values,
  setValues,
  errors,
}: {
  values: FormValues;
  setValues: (values: FormValues) => void;
  errors: Record<string, string>;
}) {
  return (
    <>
      <Field
        label="Título"
        value={values.title}
        maxLength={120}
        onChange={(event) => setValues({ ...values, title: event.target.value })}
        error={errors['title']}
      />
      <TextAreaField
        label="Descrição"
        value={values.description}
        maxLength={1000}
        onChange={(event) => setValues({ ...values, description: event.target.value })}
        error={errors['description']}
      />
      <SelectInput
        label="Categoria"
        value={values.category}
        options={CATEGORY_OPTIONS}
        onChange={(event) => setValues({ ...values, category: event.target.value as RiskCategory })}
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <SelectInput
          label="Probabilidade"
          value={values.probability}
          options={PROBABILITY_OPTIONS}
          onChange={(event) => setValues({ ...values, probability: event.target.value })}
        />
        <SelectInput
          label="Impacto"
          value={values.impact}
          options={IMPACT_OPTIONS}
          onChange={(event) => setValues({ ...values, impact: event.target.value })}
        />
      </div>
      <Field
        label="Responsável"
        hint="Quem responde pelo risco no cliente (nome ou função)."
        value={values.owner}
        maxLength={120}
        onChange={(event) => setValues({ ...values, owner: event.target.value })}
        error={errors['owner']}
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <SelectInput
          label="Tratamento"
          value={values.treatment}
          options={TREATMENT_OPTIONS}
          onChange={(event) => setValues({ ...values, treatment: event.target.value as RiskTreatment })}
        />
        <SelectInput
          label="Situação"
          value={values.status}
          options={STATUS_OPTIONS}
          onChange={(event) => setValues({ ...values, status: event.target.value as RiskStatus })}
        />
      </div>
    </>
  );
}

/** Registrar um risco, do zero ou a partir de uma sugestão da postura (já preenchida, para a Verax ajustar). */
function RiskForm({ suggestion, onDone }: { suggestion?: RiskSuggestion; onDone: () => void }) {
  const [values, setValues] = useState<FormValues>({
    title: suggestion?.suggested.title ?? '',
    description: suggestion?.suggested.description ?? '',
    category: suggestion?.suggested.category ?? 'cloud',
    probability: String(suggestion?.suggested.probability ?? 3),
    impact: String(suggestion?.suggested.impact ?? 3),
    owner: '',
    treatment: suggestion?.suggested.treatment ?? 'mitigate',
    status: 'open',
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateRisk();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input: RiskCreate = {
      ...values,
      probability: Number(values.probability),
      impact: Number(values.impact),
      ...(suggestion ? { postureCheckId: suggestion.checkId } : {}),
    };
    const parsed = riskCreateSchema.safeParse(input);
    if (!parsed.success) {
      setErrors(fieldErrors(parsed.error));
      return;
    }
    setErrors({});
    create.mutate(parsed.data, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <RiskFields values={values} setValues={setValues} errors={errors} />
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        {suggestion ? 'Confirmar risco' : 'Registrar risco'}
      </Button>
    </form>
  );
}

function RiskDetail({
  risk,
  canWrite,
  canComment,
  onDone,
}: {
  risk: Risk;
  canWrite: boolean;
  canComment: boolean;
  onDone: () => void;
}) {
  return (
    <div className="space-y-6">
      {canWrite ? (
        <RiskEdit risk={risk} onDone={onDone} />
      ) : (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          {risk.description && (
            <>
              <dt className="text-muted-foreground">Descrição</dt>
              <dd className="break-words">{risk.description}</dd>
            </>
          )}
          <dt className="text-muted-foreground">Nível</dt>
          <dd>
            <RiskLevelBadge level={risk.level} score={risk.score} />
          </dd>
          <dt className="text-muted-foreground">Probabilidade</dt>
          <dd>
            {risk.probability} · {RISK_PROBABILITY_LABELS[risk.probability - 1]}
          </dd>
          <dt className="text-muted-foreground">Impacto</dt>
          <dd>
            {risk.impact} · {RISK_IMPACT_LABELS[risk.impact - 1]}
          </dd>
          <dt className="text-muted-foreground">Responsável</dt>
          <dd className="break-words">{risk.owner}</dd>
          <dt className="text-muted-foreground">Tratamento</dt>
          <dd>{RISK_TREATMENT_LABELS[risk.treatment]}</dd>
          <dt className="text-muted-foreground">Situação</dt>
          <dd>{RISK_STATUS_LABELS[risk.status]}</dd>
        </dl>
      )}
      {risk.source.kind === 'posture' && <Tag>Da postura cloud</Tag>}
      <RiskTreatmentLink risk={risk} />
      <RiskComments riskId={risk.id} canComment={canComment} />
    </div>
  );
}

function RiskEdit({ risk, onDone }: { risk: Risk; onDone: () => void }) {
  const [values, setValues] = useState<FormValues>({
    title: risk.title,
    description: risk.description,
    category: risk.category,
    probability: String(risk.probability),
    impact: String(risk.impact),
    owner: risk.owner,
    treatment: risk.treatment,
    status: risk.status,
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const update = useUpdateRisk(risk.id);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const parsed = riskUpdateSchema.safeParse({
      ...values,
      probability: Number(values.probability),
      impact: Number(values.impact),
    });
    if (!parsed.success) {
      setErrors(fieldErrors(parsed.error));
      return;
    }
    setErrors({});
    update.mutate(parsed.data, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <p className="text-sm">
        <RiskLevelBadge level={risk.level} score={risk.score} />
      </p>
      <RiskFields values={values} setValues={setValues} errors={errors} />
      <FormError error={update.error} />
      <Button type="submit" disabled={update.isPending}>
        Salvar
      </Button>
    </form>
  );
}

function RiskComments({ riskId, canComment }: { riskId: string; canComment: boolean }) {
  const comments = useRiskComments(riskId);
  const send = useCommentRisk(riskId);
  const [body, setBody] = useState('');
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!body.trim()) return;
    send.mutate({ body: body.trim() }, { onSuccess: () => setBody('') });
  };
  return (
    <section aria-labelledby={`comentarios-${riskId}`} className="space-y-3">
      <h3 id={`comentarios-${riskId}`} className="text-sm font-semibold">
        Comentários
      </h3>
      {comments.isPending ? (
        <LoadingState rows={1} label="Carregando os comentários" />
      ) : comments.error ? (
        <ErrorState error={comments.error} onRetry={() => void comments.refetch()} />
      ) : comments.data.items.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nenhum comentário.</p>
      ) : (
        <ol className="space-y-2">
          {comments.data.items.map((comment) => (
            <li key={comment.id} className="rounded-md border p-2 text-sm">
              <p className="text-xs text-muted-foreground">
                {comment.author}
                {comment.authorSide === 'verax' ? ' (Verax)' : ''} · {formatMinute(comment.createdAt)}
              </p>
              <p className="break-words whitespace-pre-line">{comment.body}</p>
            </li>
          ))}
        </ol>
      )}
      {canComment && (
        <form onSubmit={submit} noValidate className="space-y-2">
          <TextAreaField
            label="Novo comentário"
            value={body}
            maxLength={1000}
            onChange={(event) => setBody(event.target.value)}
          />
          <FormError error={send.error} />
          <Button type="submit" variant="secondary" disabled={send.isPending || !body.trim()}>
            Comentar
          </Button>
        </form>
      )}
    </section>
  );
}
