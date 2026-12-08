import type { ExecutivePeriodKind, RemediationAction } from '@verax/shared';
import { PRIORITY_LABELS, STATUS_LABELS } from '@/features/remediation/labels';
import { formatCount, formatDate, formatDay, plural } from '@/lib/format';
import { Cards, type DocumentPage, NumberCard } from './document-parts';
import { KIND_WORDS } from './model';
import { hasRemediationPlan, type PeriodRemediation } from './remediation-summary';

const MAX_ACTION_ROWS = 7;
const MAX_ACCEPTANCE_ROWS = 7;

/** As próximas ações do plano: as atrasadas primeiro, depois as dos próximos 30 dias. */
export function nextActions(plan: PeriodRemediation): RemediationAction[] {
  const seen = new Set<string>();
  return [...plan.overdue.items, ...plan.upcoming.items].filter((action) => {
    if (seen.has(action.id)) return false;
    seen.add(action.id);
    return true;
  });
}

/**
 * As páginas do plano de correções no PDF: os números, os próximos passos e os riscos aceitos. A página sem dado não
 * entra.
 */
export function remediationPages(kind: ExecutivePeriodKind, plan: PeriodRemediation | null): DocumentPage[] {
  if (plan === null) return [];
  const words = KIND_WORDS[kind];
  const pages: DocumentPage[] = [];
  const asOf = formatDay(plan.asOf);

  if (hasRemediationPlan(plan)) {
    pages.push({
      key: 'correcoes',
      tone: 'light',
      label: 'Plano de correções',
      title: `${plural(plan.done.count, 'correção feita', 'correções feitas')} n${words.article} ${words.noun}.`,
      subtitle: `${plural(plan.overdue.count, 'atrasada', 'atrasadas')} e ${formatCount(plan.upcoming.count)} com prazo nos próximos 30 dias, em ${asOf}.`,
      body: (
        <Cards columns={4}>
          <NumberCard
            label="Feitas"
            value={formatCount(plan.done.count)}
            caption={`Concluídas n${words.article} ${words.noun}`}
          />
          <NumberCard
            label="Atrasadas"
            value={formatCount(plan.overdue.count)}
            caption="Abertas e com o prazo vencido"
          />
          <NumberCard
            label="Próximas"
            value={formatCount(plan.upcoming.count)}
            caption="Com prazo nos próximos 30 dias"
          />
          <NumberCard
            label="Abertas"
            value={formatCount(plan.open)}
            caption="A fazer ou em andamento, hoje"
          />
        </Cards>
      ),
    });
  }

  const actions = nextActions(plan);
  if (actions.length > 0) {
    const rows = actions.slice(0, MAX_ACTION_ROWS);
    const rest = plan.overdue.count + plan.upcoming.count - rows.length;
    pages.push({
      key: 'proximos-passos',
      tone: 'light',
      label: 'Próximos passos',
      title: 'O que vem a seguir.',
      subtitle: 'As correções atrasadas e as dos próximos 30 dias, da mais prioritária para a menos.',
      body: (
        <>
          <table className="exec-table">
            <thead>
              <tr>
                <th scope="col">Correção</th>
                <th scope="col">Prioridade</th>
                <th scope="col">Prazo</th>
                <th scope="col">Responsável</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((action) => (
                <tr key={action.id}>
                  <td className="exec-wrap">{action.title}</td>
                  <td>{PRIORITY_LABELS[action.priority]}</td>
                  <td>{formatDay(action.dueDate)}</td>
                  <td>{action.assignee?.name ?? 'Sem responsável'}</td>
                  <td>{action.overdue ? 'Atrasada' : STATUS_LABELS[action.status]}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rest > 0 && <p className="exec-note">E mais {formatCount(rest)} no painel, em Correções.</p>}
        </>
      ),
    });
  }

  if (plan.acceptances.count > 0) {
    const rows = plan.acceptances.items.slice(0, MAX_ACCEPTANCE_ROWS);
    const rest = plan.acceptances.count - rows.length;
    pages.push({
      key: 'riscos-aceitos',
      tone: 'light',
      label: 'Riscos aceitos',
      title: `${plural(plan.acceptances.count, 'risco aceito', 'riscos aceitos')} em vigor.`,
      subtitle: `Decisão do cliente, com justificativa e validade; vencido o prazo, o risco volta à lista. Em ${asOf}.`,
      body: (
        <>
          <table className="exec-table">
            <thead>
              <tr>
                <th scope="col">Risco</th>
                <th scope="col">Aceito por</th>
                <th scope="col">Em</th>
                <th scope="col">Válido até</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((acceptance) => (
                <tr key={acceptance.id}>
                  <td className="exec-wrap">{acceptance.subject.label}</td>
                  <td>{acceptance.acceptedBy?.name ?? '—'}</td>
                  <td>{formatDate(acceptance.acceptedAt)}</td>
                  <td>{formatDate(acceptance.expiresAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rest > 0 && <p className="exec-note">E mais {formatCount(rest)} no painel, em Correções.</p>}
        </>
      ),
    });
  }

  return pages;
}
