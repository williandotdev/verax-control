import {
  type ExecutivePeriodKind,
  type ExecutiveReport,
  executiveFileName,
  executivePeriodChoices,
  executivePeriodLabel,
  FINDING_SEVERITIES,
  type IncidentsReport,
  isPeriodStart,
  lastClosedPeriodStart,
  type SummaryReport,
} from '@verax/shared';
import { FileDown } from 'lucide-react';
import { type ReactNode, useCallback, useEffect, useId, useMemo, useRef } from 'react';
import { useSearchParams } from 'react-router';
import { StatTile } from '@/components/charts/stat-tile';
import { ScoreMeter } from '@/components/security/score-meter';
import { ScoreTrend } from '@/components/security/score-trend';
import { SeverityBadge } from '@/components/security/severity-badge';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { SelectField } from '@/components/ui/select-field';
import { useDetectionCoverage } from '@/features/detection-coverage/coverage-api';
import { useExecutiveReport } from '@/features/executive-report/executive-api';
import { ExecutiveDocument } from '@/features/executive-report/executive-document';
import {
  comparisonLine,
  formatMinutes,
  KIND_WORDS,
  minutesToTreat,
  type PeriodCoverage,
  type PeriodPosture,
  periodCoverage,
  periodPosture,
  periodTitle,
  topTactics,
} from '@/features/executive-report/model';
import { PeriodAlertsCharts } from '@/features/executive-report/alerts-section';
import { useAccessReview } from '@/features/executive-report/access-review';
import { accessReviewPages } from '@/features/executive-report/access-review-pages';
import { AccessReviewSection } from '@/features/executive-report/access-review-section';
import { albPages } from '@/features/executive-report/alb-pages';
import { AlbSection } from '@/features/executive-report/alb-section';
import { useExecutiveAlb } from '@/features/executive-report/alb-summary';
import { useCriticalGuidance } from '@/features/executive-report/critical-guidance';
import { criticalGuidancePages } from '@/features/executive-report/critical-guidance-pages';
import { CriticalGuidanceSection } from '@/features/executive-report/critical-guidance-section';
import { remediationPages } from '@/features/executive-report/remediation-pages';
import { RemediationSections } from '@/features/executive-report/remediation-section';
import { usePeriodRemediation } from '@/features/executive-report/remediation-summary';
import { usePeriodResponse, usePeriodSummary } from '@/features/executive-report/period-reports';
import { ReportSection } from '@/features/executive-report/report-section';
import { ResponseCharts } from '@/features/executive-report/response-section';
import { riskMapPages } from '@/features/executive-report/risk-map-pages';
import { RiskMapSection } from '@/features/executive-report/risk-map-section';
import { useRiskMapSummary } from '@/features/executive-report/risk-map-summary';
import { IncidentStatusBadge } from '@/features/incidents/incident-status-badge';
import { usePostureOverview } from '@/features/posture/posture-api';
import { useMe } from '@/features/session/session';
import { formatCount, formatDate, plural } from '@/lib/format';

/** O tipo do período na URL, em português. */
const KIND_PARAM: Readonly<Record<string, ExecutivePeriodKind>> = { mensal: 'month', semanal: 'week' };
const PARAM_OF: Readonly<Record<ExecutivePeriodKind, string>> = { month: 'mensal', week: 'semanal' };

/**
 * Relatório executivo (08/12/2026): a semana ou o mês do cliente em poucos números, para a reunião com a Verax. O padrão é
 * o último mês fechado. Na tela, o layout do painel; o "Exportar PDF" leva o documento no visual do playbook comercial
 * (`ExecutiveDocument`), pela impressão do navegador.
 */
export function ExecutiveReportPage() {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const [params, setParams] = useSearchParams();
  const now = useMemo(() => new Date(), []);
  const kind = KIND_PARAM[params.get('tipo') ?? ''] ?? 'month';
  const choices = useMemo(() => executivePeriodChoices(kind, now), [kind, now]);
  const asked = params.get('inicio');
  const start =
    asked !== null && isPeriodStart(kind, asked) && choices.includes(asked)
      ? asked
      : lastClosedPeriodStart(kind, now);
  const report = useExecutiveReport(kind, start, scope !== null);
  const posture = usePostureOverview(scope !== null);
  const coverage = useDetectionCoverage(scope !== null);
  const remediation = usePeriodRemediation(report.data);
  const guidance = useCriticalGuidance(report.data);
  const riskMap = useRiskMapSummary(scope !== null);
  const alb = useExecutiveAlb(report.data);
  const accessReview = useAccessReview(scope !== null);
  // O Resumo e a Resposta a incidentes, que eram abas de Detecções (08/12/2026), no período do relatório.
  const summary = usePeriodSummary(report.data);
  const response = usePeriodResponse(report.data);
  // O PDF sai com todas as seções: o botão espera as rotas das outras seções responderem (ou faltarem).
  const sectionsReady =
    summary !== undefined &&
    response !== undefined &&
    remediation !== undefined &&
    guidance !== undefined &&
    riskMap !== undefined &&
    alb !== undefined &&
    accessReview !== undefined;
  const setPrintTitle = usePrintTitle(report.data ? executiveFileName(kind, start) : null);

  const update = (changes: Record<string, string | null>) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      return next;
    });

  if (me && scope === null) {
    return (
      <Shell>
        <EmptyState
          title="Escolha um cliente"
          description="O relatório é de um cliente por vez. Escolha um no seletor do topo."
        />
      </Shell>
    );
  }

  const data = report.data;
  const periodPostureData = data ? periodPosture(posture.data, data.start, data.end) : null;
  const periodCoverageData = periodCoverage(coverage.data);
  const exportPdf = () => {
    setPrintTitle();
    window.print();
  };

  return (
    <Shell
      controls={
        <div className="flex flex-wrap items-end gap-3">
          <SelectField
            label="Tipo"
            value={PARAM_OF[kind]}
            onChange={(value) => update({ tipo: value === 'mensal' ? null : value, inicio: null })}
            options={[
              { value: 'mensal', label: 'Mensal' },
              { value: 'semanal', label: 'Semanal' },
            ]}
          />
          <SelectField
            label="Período"
            value={start}
            onChange={(value) => update({ inicio: value })}
            options={choices.map((choice, index) => ({
              value: choice,
              label: `${executivePeriodLabel(kind, choice)}${index === 0 ? ' (em andamento)' : ''}`,
            }))}
          />
          <ExportButton disabled={!data || report.isFetching || !sectionsReady} onExport={exportPdf} />
        </div>
      }
    >
      {report.isError ? (
        <ErrorState error={report.error} onRetry={() => void report.refetch()} />
      ) : !data ? (
        <LoadingState rows={6} label="Carregando o relatório" />
      ) : (
        <>
          <Report
            report={data}
            posture={periodPostureData}
            coverage={periodCoverageData}
            summary={summary ?? null}
            response={response ?? null}
          />
          <RemediationSections kind={kind} plan={remediation ?? null} />
          <CriticalGuidanceSection kind={kind} summary={guidance ?? null} />
          <AlbSection alb={alb ?? null} />
          <RiskMapSection summary={riskMap ?? null} />
          <AccessReviewSection status={accessReview ?? null} />
          <ExecutiveDocument
            report={data}
            posture={periodPostureData}
            coverage={periodCoverageData}
            summary={summary ?? null}
            response={response ?? null}
            extraPages={[
              ...remediationPages(kind, remediation ?? null),
              ...criticalGuidancePages(kind, guidance ?? null),
              ...riskMapPages(riskMap ?? null),
              ...albPages(kind, alb ?? null),
              ...accessReviewPages(accessReview ?? null),
            ]}
            generatedAt={now}
          />
        </>
      )}
    </Shell>
  );
}

/**
 * O nome sugerido do PDF é o título da página: durante a impressão (pelo botão ou pelo Ctrl+P), o título vira o nome do
 * arquivo e volta ao de antes quando ela fecha. Devolve a troca, para o botão fazer antes de abrir a impressão.
 */
function usePrintTitle(name: string | null): () => void {
  const previous = useRef<string | null>(null);
  const before = useCallback(() => {
    if (name === null || previous.current !== null) return;
    previous.current = document.title;
    document.title = name;
  }, [name]);
  useEffect(() => {
    const after = () => {
      if (previous.current === null) return;
      document.title = previous.current;
      previous.current = null;
    };
    window.addEventListener('beforeprint', before);
    window.addEventListener('afterprint', after);
    return () => {
      window.removeEventListener('beforeprint', before);
      window.removeEventListener('afterprint', after);
      after();
    };
  }, [before]);
  return before;
}

function Shell({ children, controls }: { children: ReactNode; controls?: ReactNode }) {
  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold">Relatório executivo</h1>
          <p className="text-sm text-muted-foreground">
            A semana ou o mês em poucos números, para a reunião.
          </p>
        </div>
        {controls}
      </header>
      {children}
    </section>
  );
}

function ExportButton({ disabled, onExport }: { disabled: boolean; onExport: () => void }) {
  const hintId = useId();
  return (
    <div className="flex flex-col gap-1">
      <Button variant="secondary" disabled={disabled} aria-describedby={hintId} onClick={onExport}>
        <FileDown aria-hidden />
        Exportar PDF
      </Button>
      <span id={hintId} className="text-xs text-muted-foreground">
        Na impressão, “Salvar como PDF”.
      </span>
    </div>
  );
}

function Report({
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
}) {
  const { kind, start, current, previous } = report;
  const compare = (now: number, before: number | undefined) => comparisonLine(now, before, kind, start);
  const words = KIND_WORDS[kind];
  const tactics = topTactics(report);
  return (
    <div className="space-y-6">
      <p className="text-sm text-muted-foreground">
        {periodTitle(kind, start)}
        {report.inProgress
          ? `: ${words.article} ${words.noun} ainda não acabou, os números vão até agora.`
          : '.'}
      </p>

      <ReportSection
        id="executivo-resumo"
        title="Resumo em números"
        description={`Comparado com ${words.previous}.`}
      >
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatTile
            label="Alertas"
            value={formatCount(current.findings.total)}
            detail={compare(current.findings.total, previous?.findings.total)}
          />
          {current.cases && (
            <StatTile
              label="Casos"
              value={formatCount(current.cases.opened)}
              detail={`${plural(current.cases.treated, 'tratado', 'tratados')}, ${plural(current.cases.pending, 'pendente', 'pendentes')}`}
            />
          )}
          <StatTile
            label="Incidentes"
            value={formatCount(current.incidents.opened)}
            detail={compare(current.incidents.opened, previous?.incidents.opened)}
          />
          <StatTile
            label="Tempo até tratar"
            value={formatMinutes(minutesToTreat(current))}
            detail={current.cases ? 'Mediana dos casos' : 'Média até a primeira triagem'}
          />
          {!current.cases && (
            <StatTile
              label="Tempo até resolver"
              value={formatMinutes(current.meanTimeToResolveMinutes)}
              detail="Média dos incidentes resolvidos"
            />
          )}
        </div>
        <table className="w-full max-w-xl text-sm">
          <caption className="mb-2 text-left text-sm font-medium text-muted-foreground">
            Por severidade
          </caption>
          <thead>
            <tr className="text-left text-xs text-muted-foreground">
              <th scope="col" className="py-1 font-medium">
                Severidade
              </th>
              <th scope="col" className="py-1 text-right font-medium">
                Alertas
              </th>
              <th scope="col" className="py-1 text-right font-medium">
                Incidentes
              </th>
            </tr>
          </thead>
          <tbody>
            {FINDING_SEVERITIES.map((severity) => (
              <tr key={severity} className="border-t">
                <th scope="row" className="py-1.5 text-left font-normal">
                  <SeverityBadge severity={severity} />
                </th>
                <td className="py-1.5 text-right tabular-nums">
                  {formatCount(current.findings.bySeverity[severity])}
                </td>
                <td className="py-1.5 text-right tabular-nums">
                  {formatCount(current.incidents.bySeverity[severity])}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <PeriodAlertsCharts summary={summary} start={report.start} end={report.end} />
      </ReportSection>

      <ReportSection
        id="executivo-incidentes"
        title="Resposta a incidentes"
        description={
          report.incidents.length === 0
            ? `Nenhum incidente aberto n${words.article} ${words.noun}.`
            : undefined
        }
      >
        <ResponseCharts response={response} />
        {report.incidents.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[40rem] text-sm">
              <caption className="mb-2 text-left text-sm font-medium">
                Incidentes abertos no período, do maior risco para o menor
              </caption>
              <thead>
                <tr className="text-left text-xs text-muted-foreground">
                  <th scope="col" className="py-1 font-medium">
                    Severidade
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Nota de risco
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Status
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Responsável
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Aberto em
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Resolvido em
                  </th>
                </tr>
              </thead>
              <tbody>
                {report.incidents.map((incident) => (
                  <tr key={incident.id} className="border-t">
                    <td className="py-2">
                      <SeverityBadge severity={incident.severity} />
                    </td>
                    <td className="py-2 text-lg font-light tabular-nums">{incident.riskScore}</td>
                    <td className="py-2">
                      <IncidentStatusBadge status={incident.status} />
                    </td>
                    <td className="py-2">{incident.assignee?.name ?? 'Sem responsável'}</td>
                    <td className="py-2 tabular-nums">{formatDate(incident.firstSeenAt)}</td>
                    <td className="py-2 tabular-nums">
                      {incident.resolvedAt ? formatDate(incident.resolvedAt) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ReportSection>

      <div className="grid gap-6 lg:grid-cols-2">
        <ReportSection id="executivo-postura" title="Postura" description="A nota das contas AWS no período.">
          {posture ? (
            <>
              <ScoreMeter score={posture.score} label="Nota no fim do período" />
              <ScoreTrend
                points={posture.points}
                label="Evolução da nota no período"
                warningBelow={posture.warningBelow}
              />
            </>
          ) : (
            <p className="text-sm text-muted-foreground">Sem varredura de postura no período.</p>
          )}
        </ReportSection>

        <ReportSection
          id="executivo-cobertura"
          title="Cobertura de detecção"
          description="O que o Verax sabe detectar hoje e as táticas do ATT&CK vistas no período."
        >
          {coverage && (
            <div className="grid gap-3 sm:grid-cols-3">
              <StatTile
                label="Táticas cobertas"
                value={formatCount(coverage.tacticsCovered)}
                detail={`de ${coverage.tacticsTotal} do ATT&CK`}
              />
              <StatTile label="Técnicas" value={formatCount(coverage.techniques)} />
              <StatTile
                label="Casos de uso ativos"
                value={formatCount(coverage.activeScenarios)}
                detail={
                  coverage.needsSource > 0
                    ? `${plural(coverage.needsSource, 'espera', 'esperam')} uma fonte`
                    : undefined
                }
              />
            </div>
          )}
          {tactics.length > 0 ? (
            <ul className="space-y-1 text-sm">
              {tactics.map((tactic) => (
                <li key={tactic.id} className="flex justify-between gap-3 border-t py-1.5">
                  <span>
                    {tactic.name} <span className="font-mono text-xs text-muted-foreground">{tactic.id}</span>
                  </span>
                  <span className="tabular-nums">{plural(tactic.findings, 'alerta', 'alertas')}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">Nenhum alerta com tática do ATT&CK no período.</p>
          )}
        </ReportSection>
      </div>
    </div>
  );
}
