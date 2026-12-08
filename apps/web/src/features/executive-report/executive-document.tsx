import { type ExecutiveReport, FINDING_SEVERITIES } from '@verax/shared';
import type { ReactNode } from 'react';
import { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { VeraxWordmark } from '@/components/brand/logo';
import { SEVERITY_STYLES } from '@/design/severity';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import { formatCount, formatDate, plural } from '@/lib/format';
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

const MAX_INCIDENT_ROWS = 8;

interface DocumentPage {
  key: string;
  tone: 'light' | 'dark';
  label: string;
  title: string;
  subtitle?: string;
  body: ReactNode;
}

function Cards({ children, columns }: { children: ReactNode; columns: number }) {
  return <div className={`exec-cards exec-cards--${columns}`}>{children}</div>;
}

function NumberCard({ label, value, caption }: { label: string; value: ReactNode; caption: string }) {
  return (
    <div className="exec-card">
      <p className="exec-card-label">{label}</p>
      <p className="exec-number">{value}</p>
      <p className="exec-caption">{caption}</p>
    </div>
  );
}

function SeverityCell({ severity }: { severity: keyof typeof SEVERITY_STYLES }) {
  const { icon: Icon, label } = SEVERITY_STYLES[severity];
  return (
    <span className="exec-cell">
      <Icon aria-hidden className={`exec-icon exec-sev--${severity}`} />
      {label}
    </span>
  );
}

/** As páginas do período, na ordem do playbook; a página sem dado não entra. */
function documentPages({
  report,
  posture,
  coverage,
}: {
  report: ExecutiveReport;
  posture: PeriodPosture | null;
  coverage: PeriodCoverage | null;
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
            value={formatMinutes(treat)}
            caption={current.cases ? 'Mediana dos casos do período' : 'Média até a primeira triagem'}
          />
        </Cards>
      </>
    ),
  });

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
  generatedAt,
}: {
  report: ExecutiveReport;
  posture: PeriodPosture | null;
  coverage: PeriodCoverage | null;
  generatedAt: Date;
}) {
  useEffect(() => loadDocumentFonts(), []);
  const pages = documentPages({ report, posture, coverage });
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
