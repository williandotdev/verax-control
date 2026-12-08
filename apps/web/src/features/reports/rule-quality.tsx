import { type QualityReport } from '@verax/shared';
import { useState } from 'react';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Button } from '@/components/ui/button';
import { useCreateAlertException } from '@/features/findings/findings-api';
import { useMe } from '@/features/session/session';
import { errorMessage } from '@/lib/errors';
import { formatCount } from '@/lib/format';
import { formatDuration } from './labels';
import { ReportTable } from './report-table';
import { type ReportRange, useReport } from './reports-api';

type Suggestion = QualityReport['suggestions'][number];

const FIELD_LABELS: Readonly<Record<Suggestion['field'], string>> = {
  ip: 'IP de origem',
  user: 'Usuário',
  resource: 'Recurso',
};

const percent = (value: number | null): string => (value === null ? '—' : `${value}%`);

/**
 * Qualidade das regras (03/12/2026): por regra, quantos alertas, quantos com desfecho conhecido, a taxa de falso positivo e de
 * verdadeiro positivo e a mediana do tempo até a triagem; e as sugestões de exceção. Num nó de antes (o relatório não existe),
 * a seção não aparece.
 */
export function RuleQualitySection({ range }: { range: ReportRange }) {
  const report = useReport('quality', range, true);
  if (report.isError || !report.data) return null;
  const data = report.data;
  return (
    <div className="space-y-6">
      <ReportTable
        caption="Qualidade das regras"
        file="qualidade-regras"
        rows={data.items}
        rowKey={(row) => row.ruleId}
        empty="Nenhum alerta no período."
        columns={[
          {
            header: 'Regra',
            cell: (row) => <span className="font-mono text-xs">{row.ruleId}</span>,
            csv: (row) => row.ruleId,
          },
          { header: 'Descrição', cell: (row) => row.title, csv: (row) => row.title },
          {
            header: 'Alertas',
            cell: (row) => formatCount(row.findings),
            csv: (row) => row.findings,
            align: 'right',
          },
          {
            header: 'Com desfecho',
            cell: (row) => formatCount(row.decided),
            csv: (row) => row.decided,
            align: 'right',
          },
          {
            header: 'Falso positivo',
            cell: (row) => percent(row.falsePositivePercent),
            csv: (row) => row.falsePositivePercent ?? '',
            align: 'right',
          },
          {
            header: 'Verdadeiro positivo',
            cell: (row) => percent(row.truePositivePercent),
            csv: (row) => row.truePositivePercent ?? '',
            align: 'right',
          },
          {
            header: 'Ajustados (↓/↑)',
            cell: (row) => `${formatCount(row.lowered)} / ${formatCount(row.raised)}`,
            csv: (row) => `${row.lowered}/${row.raised}`,
            align: 'right',
          },
          {
            header: 'Tempo até a triagem',
            cell: (row) =>
              row.medianMinutesToTriage === null ? '—' : formatDuration(row.medianMinutesToTriage),
            csv: (row) => row.medianMinutesToTriage ?? '',
            align: 'right',
          },
        ]}
      />
      <p className="text-xs text-muted-foreground">
        As taxas contam os alertas fechados com motivo e os que entraram num incidente (verdadeiro positivo).
        O tempo é a mediana da chegada até a primeira triagem.
      </p>
      <Suggestions data={data} />
    </div>
  );
}

function Suggestions({ data }: { data: QualityReport }) {
  const { data: me } = useMe();
  const canWrite = me?.permissions.includes('alert_exceptions:write') === true;
  const [chosen, setChosen] = useState<Suggestion | null>(null);
  const create = useCreateAlertException();
  const created = new Set<string>();
  if (create.isSuccess && chosen) created.add(`${chosen.ruleId}|${chosen.field}|${chosen.value}`);
  const { min, days } = data.suggestRule;
  return (
    <section aria-label="Sugestões de exceção" className="space-y-2">
      <h3 className="text-sm font-semibold">Sugestões de exceção</h3>
      <p className="text-xs text-muted-foreground">
        A mesma regra com o mesmo IP, usuário ou recurso fechada como falso positivo {min} vezes ou mais em{' '}
        {days} dias. Nada é criado sozinho: confira e crie, se fizer sentido.
      </p>
      {data.suggestions.length === 0 ? (
        <p className="rounded-field border p-3 text-sm text-muted-foreground">Nenhuma sugestão no período.</p>
      ) : (
        <ul className="divide-y rounded-field border text-sm">
          {data.suggestions.map((suggestion) => {
            const key = `${suggestion.ruleId}|${suggestion.field}|${suggestion.value}`;
            return (
              <li key={key} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <span className="min-w-0">
                  <span className="font-mono text-xs">{suggestion.ruleId}</span> {suggestion.title} ·{' '}
                  {FIELD_LABELS[suggestion.field]}:{' '}
                  <span className="break-all font-mono text-xs">{suggestion.value}</span>
                  <span className="block text-xs text-muted-foreground">
                    {formatCount(suggestion.falsePositives)} vezes fechado como falso positivo
                  </span>
                </span>
                {canWrite &&
                  (created.has(key) ? (
                    <span role="status" className="text-xs">
                      Exceção criada
                    </span>
                  ) : (
                    <Button
                      variant="secondary"
                      size="sm"
                      className="max-sm:min-h-11"
                      onClick={() => {
                        create.reset();
                        setChosen(suggestion);
                      }}
                    >
                      Criar exceção
                    </Button>
                  ))}
              </li>
            );
          })}
        </ul>
      )}
      <ConfirmDialog
        open={chosen !== null && !create.isSuccess}
        onOpenChange={(open) => {
          if (!open) setChosen(null);
        }}
        title="Criar a exceção sugerida?"
        description={
          chosen
            ? `Alertas da regra ${chosen.ruleId} com ${FIELD_LABELS[chosen.field].toLowerCase()} ${chosen.value} passam a entrar como esperados, e os que estão em aberto são resolvidos.`
            : ''
        }
        confirmLabel="Criar exceção"
        busyLabel="Criando…"
        busy={create.isPending}
        error={create.error ? errorMessage(create.error) : null}
        onConfirm={() => {
          if (!chosen) return;
          create.mutate({
            ruleId: chosen.ruleId,
            field: chosen.field,
            value: chosen.value,
            reason: `Fechado ${chosen.falsePositives} vezes como falso positivo em ${days} dias (sugestão da qualidade das regras).`,
          });
        }}
      />
    </section>
  );
}
