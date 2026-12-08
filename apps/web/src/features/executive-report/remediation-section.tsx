import type { ExecutivePeriodKind } from '@verax/shared';
import { Link } from 'react-router';
import { StatTile } from '@/components/charts/stat-tile';
import { DueDate, PriorityBadge, StatusBadge } from '@/features/remediation/remediation-badges';
import { formatCount, formatDate, formatDay } from '@/lib/format';
import { KIND_WORDS } from './model';
import { nextActions } from './remediation-pages';
import { hasRemediationPlan, type PeriodRemediation } from './remediation-summary';
import { ReportSection } from './report-section';

const MAX_ROWS = 10;

/** O plano de correções e os riscos aceitos do período, na tela. Sem o plano (nó antigo), as seções não aparecem. */
export function RemediationSections({
  kind,
  plan,
}: {
  kind: ExecutivePeriodKind;
  plan: PeriodRemediation | null;
}) {
  if (plan === null) return null;
  const words = KIND_WORDS[kind];
  const actions = nextActions(plan).slice(0, MAX_ROWS);
  const rest = plan.overdue.count + plan.upcoming.count - actions.length;
  const asOf = formatDay(plan.asOf);
  return (
    <div className="space-y-6">
      <ReportSection
        id="executivo-correcoes"
        title="Plano de correções"
        description={`Feitas n${words.article} ${words.noun}; atrasadas e próximas em ${asOf}.`}
      >
        {hasRemediationPlan(plan) ? (
          <>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile
                label="Feitas"
                value={formatCount(plan.done.count)}
                detail={`N${words.article} ${words.noun}`}
              />
              <StatTile label="Atrasadas" value={formatCount(plan.overdue.count)} detail="Prazo vencido" />
              <StatTile
                label="Próximas"
                value={formatCount(plan.upcoming.count)}
                detail="Prazo em até 30 dias"
              />
              <StatTile label="Abertas" value={formatCount(plan.open)} detail="A fazer ou em andamento" />
            </div>
            {actions.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[32rem] text-sm">
                  <caption className="mb-2 text-left text-sm font-medium text-muted-foreground">
                    Próximos passos
                  </caption>
                  <thead>
                    <tr className="text-left text-xs text-muted-foreground">
                      <th scope="col" className="py-1 pr-3 font-medium">
                        Correção
                      </th>
                      <th scope="col" className="py-1 pr-3 font-medium">
                        Prioridade
                      </th>
                      <th scope="col" className="py-1 pr-3 font-medium">
                        Prazo
                      </th>
                      <th scope="col" className="py-1 pr-3 font-medium">
                        Status
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {actions.map((action) => (
                      <tr key={action.id} className="border-t">
                        <td className="py-2 pr-3">
                          {action.title}
                          <span className="block text-xs text-muted-foreground">
                            {action.assignee?.name ?? 'Sem responsável'}
                          </span>
                        </td>
                        <td className="py-2 pr-3">
                          <PriorityBadge priority={action.priority} />
                        </td>
                        <td className="py-2 pr-3">
                          <DueDate action={action} />
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge action={action} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {rest > 0 && (
              <p className="text-sm text-muted-foreground">
                E mais {formatCount(rest)} em{' '}
                <Link to="/correcoes" className="underline underline-offset-2">
                  Correções
                </Link>
                .
              </p>
            )}
          </>
        ) : (
          <p className="text-sm text-muted-foreground">Nenhuma correção no plano.</p>
        )}
      </ReportSection>

      <ReportSection
        id="executivo-riscos-aceitos"
        title="Riscos aceitos"
        description={`Os aceites em vigor em ${asOf}: a decisão do cliente, com validade.`}
      >
        {plan.acceptances.count > 0 ? (
          <ul className="space-y-1 text-sm">
            {plan.acceptances.items.map((acceptance) => (
              <li key={acceptance.id} className="border-t py-2">
                <p>{acceptance.subject.label}</p>
                <p className="text-xs text-muted-foreground">
                  {acceptance.acceptedBy ? `Aceito por ${acceptance.acceptedBy.name}, ` : 'Aceito '}
                  em {formatDate(acceptance.acceptedAt)}; válido até {formatDate(acceptance.expiresAt)}.
                </p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted-foreground">Nenhum risco aceito em vigor.</p>
        )}
      </ReportSection>
    </div>
  );
}
