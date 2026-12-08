import {
  CSF_FUNCTION_LABELS,
  CSF_FUNCTIONS,
  isTacticCovered,
  MATURITY_ASSESSMENT_KIND_LABELS,
  MATURITY_LEVEL_LABELS,
  MATURITY_QUESTIONS,
  type MaturityAssessment,
  maturityAssessmentCreateSchema,
  maturityLevelLabel,
  maturityQuestionsOf,
  type MaturitySuggestion,
  maturitySuggestions,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { useSearchParams } from 'react-router';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Sheet } from '@/components/ui/sheet';
import { FormError, SelectInput, TextAreaField } from '@/features/admin/admin-ui';
import { useDetectionCoverage } from '@/features/detection-coverage/coverage-api';
import { usePostureOverview } from '@/features/posture/posture-api';
import { formatDate } from '@/lib/format';
import { formatScore } from './format';
import { MaturityChart } from './maturity-chart';
import { isRiskMapUnavailable, useCreateAssessment, useMaturityHistory } from './risks-api';

const LEVEL_OPTIONS = MATURITY_LEVEL_LABELS.map((label, level) => ({
  value: String(level),
  label: `${level} · ${label}`,
}));

/** O título de uma avaliação na lista: "Diagnóstico inicial, 08/09/2026". */
const assessmentName = (assessment: MaturityAssessment): string =>
  `${MATURITY_ASSESSMENT_KIND_LABELS[assessment.kind]}, ${formatDate(assessment.assessedAt)}`;

/** A aba "Maturidade": a nota por função da avaliação mais recente, a comparação e as respostas. */
export function MaturityTab({ canWrite }: { canWrite: boolean }) {
  const [params, setParams] = useSearchParams();
  const history = useMaturityHistory(true);
  const assessing = params.get('avaliacao') === 'nova';
  const setAssessing = (value: boolean) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      if (value) next.set('avaliacao', 'nova');
      else next.delete('avaliacao');
      return next;
    });

  if (history.isPending) return <LoadingState label="Carregando o diagnóstico" />;
  if (history.error) {
    if (isRiskMapUnavailable(history.error)) {
      return (
        <EmptyState
          title="Ainda não disponível"
          description="O diagnóstico de maturidade chega com a próxima atualização do nó deste cliente."
        />
      );
    }
    return <ErrorState error={history.error} onRetry={() => void history.refetch()} />;
  }

  const items = history.data.items;
  const latest = items[0] ?? null;
  const form = (
    <Sheet
      open={assessing && canWrite}
      onOpenChange={(value) => setAssessing(value)}
      title={latest ? 'Nova reavaliação' : 'Diagnóstico inicial'}
      description="Um nível de 0 a 5 por pergunta, pelas seis funções do NIST CSF 2.0."
    >
      <AssessmentForm previous={latest} onDone={() => setAssessing(false)} />
    </Sheet>
  );

  if (latest === null) {
    return (
      <>
        <EmptyState
          title="Sem diagnóstico"
          description={
            canWrite
              ? 'Faça o diagnóstico inicial: poucas perguntas por função do NIST CSF 2.0.'
              : 'A Verax faz o diagnóstico de maturidade no início do acompanhamento.'
          }
          action={canWrite && <Button onClick={() => setAssessing(true)}>Fazer diagnóstico</Button>}
        />
        {form}
      </>
    );
  }

  return (
    <div className="space-y-4">
      {canWrite && (
        <div>
          <Button onClick={() => setAssessing(true)}>Nova reavaliação</Button>
        </div>
      )}
      <Comparison items={items} />
      <Answers assessment={latest} />
      {form}
    </div>
  );
}

function Comparison({ items }: { items: readonly MaturityAssessment[] }) {
  const [latest, ...older] = items;
  const [againstId, setAgainstId] = useState<string>(older[0]?.id ?? '');
  if (latest === undefined) return null;
  const against = older.find((item) => item.id === againstId) ?? null;
  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="space-y-1">
          <CardTitle>Nota por função</CardTitle>
          <CardDescription>
            {assessmentName(latest)}
            {latest.assessedBy ? ` · ${latest.assessedBy}` : ''}
          </CardDescription>
        </div>
        <p className="text-right">
          <span className="block text-2xl font-semibold tabular-nums">
            {formatScore(latest.overall)}
            <span className="text-sm font-normal text-muted-foreground"> de 5</span>
          </span>
          <span className="text-xs text-muted-foreground">Geral · {maturityLevelLabel(latest.overall)}</span>
        </p>
      </CardHeader>
      {older.length > 0 && (
        <SelectInput
          label="Comparar com"
          className="mb-4 max-w-sm"
          value={againstId}
          onChange={(event) => setAgainstId(event.target.value)}
          options={[
            { value: '', label: 'Sem comparação' },
            ...older.map((item) => ({ value: item.id, label: assessmentName(item) })),
          ]}
        />
      )}
      <MaturityChart
        current={latest}
        previous={against}
        previousLabel={against ? assessmentName(against) : undefined}
      />
      {latest.summary && <p className="mt-3 text-sm break-words whitespace-pre-line">{latest.summary}</p>}
    </Card>
  );
}

function Answers({ assessment }: { assessment: MaturityAssessment }) {
  const levelOf = new Map(assessment.answers.map((answer) => [answer.questionId, answer]));
  return (
    <Card>
      <CardHeader>
        <div className="space-y-1">
          <CardTitle>Respostas</CardTitle>
          <CardDescription>O nível de cada pergunta na avaliação mais recente.</CardDescription>
        </div>
      </CardHeader>
      <div className="space-y-2">
        {CSF_FUNCTIONS.map((fn) => (
          <details key={fn} className="rounded-md border p-2">
            <summary className="cursor-pointer text-sm font-medium max-sm:min-h-11">
              {CSF_FUNCTION_LABELS[fn]} ·{' '}
              {formatScore(assessment.scores.find((item) => item.function === fn)?.score ?? 0)} de 5
            </summary>
            <ul className="mt-2 space-y-2">
              {maturityQuestionsOf(fn).map((question) => {
                const answer = levelOf.get(question.id);
                return (
                  <li key={question.id} className="text-sm">
                    <p>{question.text}</p>
                    {answer ? (
                      <p className="text-muted-foreground">
                        {answer.level} · {MATURITY_LEVEL_LABELS[answer.level]}:{' '}
                        {question.criteria[answer.level]}
                        {answer.note && <span className="block break-words">Observação: {answer.note}</span>}
                      </p>
                    ) : (
                      <p className="text-muted-foreground">Sem resposta.</p>
                    )}
                  </li>
                );
              })}
            </ul>
          </details>
        ))}
      </div>
    </Card>
  );
}

/** As sugestões do que o produto já mede (postura e cobertura do MITRE). Sem o dado, sem sugestão. */
function useSuggestions(): Map<string, MaturitySuggestion> {
  const posture = usePostureOverview(true);
  const coverage = useDetectionCoverage(true);
  const tactics = coverage.data?.catalog.available ? coverage.data.mitre : null;
  const suggestions = maturitySuggestions({
    postureScore: posture.data?.score ?? null,
    coveredTactics: tactics ? tactics.filter(isTacticCovered).length : null,
    totalTactics: tactics?.length ?? 0,
  });
  return new Map(suggestions.map((item) => [item.questionId, item]));
}

function AssessmentForm({ previous, onDone }: { previous: MaturityAssessment | null; onDone: () => void }) {
  const suggestions = useSuggestions();
  const [levels, setLevels] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      MATURITY_QUESTIONS.map((question) => [
        question.id,
        String(previous?.answers.find((answer) => answer.questionId === question.id)?.level ?? 0),
      ]),
    ),
  );
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [summary, setSummary] = useState('');
  const create = useCreateAssessment();
  const [error, setError] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const parsed = maturityAssessmentCreateSchema.safeParse({
      answers: MATURITY_QUESTIONS.map((question) => ({
        questionId: question.id,
        level: Number(levels[question.id] ?? 0),
        ...(notes[question.id]?.trim() ? { note: notes[question.id]?.trim() } : {}),
      })),
      ...(summary.trim() ? { summary: summary.trim() } : {}),
    });
    if (!parsed.success) {
      setError('Confira as respostas.');
      return;
    }
    setError(null);
    create.mutate(parsed.data, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-6">
      {CSF_FUNCTIONS.map((fn) => (
        <fieldset key={fn} className="space-y-4">
          <legend className="text-base font-semibold">{CSF_FUNCTION_LABELS[fn]}</legend>
          {maturityQuestionsOf(fn).map((question) => {
            const level = Number(levels[question.id] ?? 0);
            const suggestion = suggestions.get(question.id);
            return (
              <div key={question.id} className="space-y-2">
                <SelectInput
                  label={question.text}
                  value={levels[question.id]}
                  options={LEVEL_OPTIONS}
                  onChange={(event) => setLevels({ ...levels, [question.id]: event.target.value })}
                />
                <p className="text-xs text-muted-foreground">{question.criteria[level]}</p>
                {suggestion && (
                  <p className="flex flex-wrap items-center gap-2 text-xs">
                    <span>
                      Sugestão: {suggestion.level} · {MATURITY_LEVEL_LABELS[suggestion.level]} (
                      {suggestion.basis})
                    </span>
                    {String(suggestion.level) !== levels[question.id] && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        aria-label={`Usar a sugestão: ${question.text}`}
                        onClick={() => setLevels({ ...levels, [question.id]: String(suggestion.level) })}
                      >
                        Usar
                      </Button>
                    )}
                  </p>
                )}
                <details>
                  <summary className="cursor-pointer text-xs text-muted-foreground max-sm:min-h-11">
                    Observação<span className="sr-only">: {question.text}</span>
                  </summary>
                  <TextAreaField
                    label="Observação"
                    value={notes[question.id] ?? ''}
                    maxLength={500}
                    onChange={(event) => setNotes({ ...notes, [question.id]: event.target.value })}
                  />
                </details>
              </div>
            );
          })}
        </fieldset>
      ))}
      <TextAreaField
        label="Resumo (opcional)"
        value={summary}
        maxLength={1000}
        onChange={(event) => setSummary(event.target.value)}
      />
      {error && (
        <p role="alert" className="text-sm text-critical-text">
          {error}
        </p>
      )}
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        Salvar avaliação
      </Button>
    </form>
  );
}
