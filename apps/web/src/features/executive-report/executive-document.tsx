import {
  type ExecutiveReport,
  FINDING_SEVERITIES,
  type IncidentsReport,
  type SummaryReport,
} from '@verax/shared';
import { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { VeraxWordmark } from '@/components/brand/logo';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import { formatCount, formatDate, plural } from '@/lib/format';
import { alertsPages } from './alerts-pages';
import { Cards, type DocumentPage, DurationValue, NumberCard, SeverityCell } from './document-parts';
import './executive-document.css';
import { loadDocumentFonts } from './fonts';
import {
  comparisonLine,
  formatMinutes,
  KIND_WORDS,
  minutesToTreat,
  type PeriodCoverage,
  type PeriodPosture,
  periodTitle,
  topTactics,
} from './model';
import { responsePages } from './response-pages';

const MAX_INCIDENT_ROWS = 8;

/**
 * A ordem das páginas das outras seções, depois das do período: as correções e os riscos aceitos, o prazo dos críticos, o
 * load balancer, a maturidade, o mapa de riscos e a revisão de acessos, e os próximos passos no fim, para fechar a reunião.
 */
const EXTRA_PAGE_ORDER = [
  'correcoes',
  'riscos-aceitos',
  'prazo-dos-criticos',
  'load-balancer',
  'load-balancer-fora-do-padrao',
  'load-balancer-rotas',
  'maturidade',
  'mapa-de-riscos',
  'revisao-de-acessos',
  'proximos-passos',
];

function pageRank(page: DocumentPage): number {
  const index = EXTRA_PAGE_ORDER.indexOf(page.key);
  // Uma seção nova, sem lugar na lista, entra antes dos próximos passos.
  return index === -1 ? EXTRA_PAGE_ORDER.length - 1.5 : index;
}

/**
 * As páginas do período, na ordem do playbook; a página sem dado não entra. Os alertas do período em gráficos vêm logo
 * depois do resumo, e a resposta a incidentes, depois da lista dos incidentes (08/12/2026: eram abas de Detecções).
 */
function documentPages({
  report,
  posture,
  coverage,
  summary,
  response,
}: {
  report: ExecutiveReport;
  posture: PeriodPosture | null;
  coverage: PeriodCoverage | null;
  summary: SummaryReport | null;
  response: IncidentsReport | null;
}): DocumentPage[] {
  const { kind, start, current, previous } = report;
  const words = KIND_WORDS[kind];
  const compare = (now: number, before: number | undefined) => comparisonLine(now, before, kind, start);
  const pages: DocumentPage[] = [];

  const treat = minutesToTreat(current);
  pages.push({
    key: 'resumo',
    tone: 'light',
    label: 'Resumo',
    title: `${words.article === 'o' ? 'O' : 'A'} ${words.noun} em números.`,
    subtitle: `${periodTitle(kind, start)}${report.inProgress ? ' (em andamento)' : ''}, comparado com ${words.previous}.`,
    body: (
      <>
        <div>
          <p className="exec-strip-title">Alertas por severidade</p>
          <ul className="exec-strip">
            {FINDING_SEVERITIES.map((severity) => (
              <li key={severity}>
                <SeverityCell severity={severity} />
                <strong>{formatCount(current.findings.bySeverity[severity])}</strong>
              </li>
            ))}
          </ul>
        </div>
        <Cards columns={4}>
          <NumberCard
            label="Alertas"
            value={formatCount(current.findings.total)}
            caption={compare(current.findings.total, previous?.findings.total)}
          />
          {current.cases ? (
            <NumberCard
              label="Casos"
              value={formatCount(current.cases.opened)}
              caption={`${plural(current.cases.treated, 'tratado', 'tratados')}, ${plural(current.cases.pending, 'pendente', 'pendentes')}`}
            />
          ) : (
            <NumberCard
              label="Resolvidos"
              value={formatCount(current.incidents.resolved)}
              caption="Incidentes resolvidos no período"
            />
          )}
          <NumberCard
            label="Incidentes"
            value={formatCount(current.incidents.opened)}
            caption={compare(current.incidents.opened, previous?.incidents.opened)}
          />
          <NumberCard
            label="Tempo até tratar"
            value={<DurationValue text={formatMinutes(treat)} />}
            caption={current.cases ? 'Mediana dos casos do período' : 'Média até a primeira triagem'}
          />
        </Cards>
      </>
    ),
  });

  pages.push(...alertsPages(kind, start, report.end, summary));

  if (report.incidents.length > 0) {
    const rows = report.incidents.slice(0, MAX_INCIDENT_ROWS);
    const rest = report.incidents.length - rows.length;
    pages.push({
      key: 'incidentes',
      tone: 'light',
      label: 'Incidentes',
      title: `${formatCount(report.incidents.length)} ${report.incidents.length === 1 ? 'incidente' : 'incidentes'} n${words.article} ${words.noun}.`,
      subtitle: `Do maior risco para o menor. ${plural(current.incidents.resolved, 'resolvido', 'resolvidos')} no período.`,
      body: (
        <>
          <table className="exec-table">
            <thead>
              <tr>
                <th scope="col">Severidade</th>
                <th scope="col">Nota de risco</th>
                <th scope="col">Status</th>
                <th scope="col">Responsável</th>
                <th scope="col">Aberto em</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((incident) => {
                const status = INCIDENT_STATUS_LABELS[incident.status];
                const StatusIcon = status.icon;
                return (
                  <tr key={incident.id}>
                    <td>
                      <SeverityCell severity={incident.severity} />
                    </td>
                    <td className="exec-score">{incident.riskScore}</td>
                    <td>
                      <span className="exec-cell">
                        <StatusIcon aria-hidden className="exec-icon" />
                        {status.label}
                      </span>
                    </td>
                    <td>{incident.assignee?.name ?? 'Sem responsável'}</td>
                    <td>{formatDate(incident.firstSeenAt)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {rest > 0 && <p className="exec-note">E mais {formatCount(rest)} no painel, em Detecções.</p>}
        </>
      ),
    });
  }

  pages.push(...responsePages(kind, response));

  const tactics = topTactics(report);
  if (posture !== null || coverage !== null) {
    pages.push({
      key: 'postura',
      tone: 'light',
      label: 'Postura e cobertura',
      title: 'Postura e cobertura.',
      subtitle:
        tactics.length > 0
          ? `Táticas mais vistas no período: ${tactics.map((tactic) => tactic.name).join(', ')}.`
          : 'A configuração das contas e o que o Verax sabe detectar.',
      body: (
        <Cards columns={(posture ? 1 : 0) + (coverage ? 3 : 0)}>
          {posture && (
            <NumberCard
              label="Nota de postura"
              value={
                <>
                  {posture.score}
                  <small> /100</small>
                </>
              }
              caption={
                posture.change === null
                  ? 'Última varredura do período'
                  : posture.change === 0
                    ? 'Estável no período'
                    : `${posture.change > 0 ? '+' : '−'}${Math.abs(posture.change)} pontos no período`
              }
            />
          )}
          {coverage && (
            <>
              <NumberCard
                label="Táticas cobertas"
                value={
                  <>
                    {coverage.tacticsCovered}
                    <small> de {coverage.tacticsTotal}</small>
                  </>
                }
                caption="Do MITRE ATT&CK, com detecção ativa"
              />
              <NumberCard
                label="Técnicas"
                value={formatCount(coverage.techniques)}
                caption="Técnicas do ATT&CK cobertas"
              />
              <NumberCard
                label="Casos de uso"
                value={formatCount(coverage.activeScenarios)}
                caption={
                  coverage.needsSource > 0
                    ? `Ativos; ${plural(coverage.needsSource, 'espera', 'esperam')} uma fonte`
                    : 'Ativos neste ambiente'
                }
              />
            </>
          )}
        </Cards>
      ),
    });
  }

  return pages;
}

/**
 * O PDF do relatório executivo: a capa e uma página por seção, no visual do playbook. Fica num portal no `body`, fora do
 * painel, e só aparece na impressão (`executive-document.css`).
 */
export function ExecutiveDocument({
  report,
  posture,
  coverage,
  summary = null,
  response = null,
  extraPages = [],
  generatedAt,
}: {
  report: ExecutiveReport;
  posture: PeriodPosture | null;
  coverage: PeriodCoverage | null;
  /** Os alertas do período (`/v1/reports/summary`); null sem a rota. */
  summary?: SummaryReport | null;
  /** A resposta a incidentes do período (`/v1/reports/incidents`); null sem a rota. */
  response?: IncidentsReport | null;
  /** As páginas das seções que vêm de outras rotas (correções, riscos aceitos...), depois das do período. */
  extraPages?: readonly DocumentPage[];
  generatedAt: Date;
}) {
  useEffect(() => loadDocumentFonts(), []);
  const pages = [
    ...documentPages({ report, posture, coverage, summary, response }),
    ...[...extraPages].sort((a, b) => pageRank(a) - pageRank(b)),
  ];
  const words = KIND_WORDS[report.kind];
  return createPortal(
    <div className="exec-doc" aria-hidden="true" data-testid="documento-executivo">
      <section className="exec-page exec-page--dark exec-cover">
        <VeraxWordmark className="exec-logo" />
        <svg className="exec-rings" viewBox="0 0 200 200" aria-hidden="true">
          <circle cx="100" cy="100" r="99" fill="rgb(66 109 255 / 0.06)" stroke="rgb(66 109 255 / 0.28)" />
          <circle cx="100" cy="100" r="53" fill="rgb(66 109 255 / 0.16)" stroke="rgb(66 109 255 / 0.2)" />
        </svg>
        <p className="exec-label">Relatório executivo · {words.label}</p>
        <h1 className="exec-cover-title">{report.tenantName || 'Verax Control'}</h1>
        <p className="exec-subtitle">
          {periodTitle(report.kind, report.start)}
          {report.inProgress ? ' (em andamento)' : ''} · gerado em {formatDate(generatedAt)}
        </p>
        <footer className="exec-footer">
          <span>VERAX CONTROL</span>
          <span>Confidencial</span>
        </footer>
      </section>
      {pages.map((page, index) => (
        <section key={page.key} className={`exec-page exec-page--${page.tone}`}>
          <p className="exec-label">
            {String(index + 1).padStart(2, '0')} · {page.label}
          </p>
          <h2 className="exec-title">{page.title}</h2>
          {page.subtitle && <p className="exec-subtitle">{page.subtitle}</p>}
          <div className="exec-body">{page.body}</div>
          <footer className="exec-footer">
            <span>VERAX CONTROL</span>
            <span>{index + 2}</span>
          </footer>
        </section>
      ))}
    </div>,
    document.body,
  );
}
