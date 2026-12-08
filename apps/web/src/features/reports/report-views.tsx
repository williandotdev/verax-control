import type { MitreTactic, ReportWindowPeriod } from '@verax/shared';
import { type ReactNode, useContext } from 'react';
import { SeverityBadge } from '@/components/security/severity-badge';
import { ErrorState, LoadingState } from '@/components/states';
import { Explainer } from '@/components/ui/explainer';
import { SEVERITY_STYLES } from '@/design/severity';
import { cn } from '@/lib/cn';
import { formatCount, formatDate, formatMinute, formatTimestamp } from '@/lib/format';
import { MitreRadar } from './mitre-radar';
import { RuleQualitySection } from './rule-quality';
import { ReportContext } from './report-context';
import { ReportTable } from './report-table';
import { type ReportRange, useReport } from './reports-api';
import { formatPart, type TacticShare, tacticShares } from './tactic-share';

/**
 * As análises que vieram do menu Relatórios para a tela Detecções, na janela do filtro de período da tela: o MITRE ATT&CK
 * (a terceira faixa da tela desde 08/12/2026), as regras e as entidades. O Resumo e a Resposta a incidentes compõem o
 * relatório executivo desde 08/12/2026. Todas as tabelas exportam em CSV.
 */

/**
 * Estados comuns: carregando, erro e o conteúdo, com a janela do relatório no topo. Ao trocar de período, os números
 * anteriores seguem na tela até os novos chegarem, marcados como desatualizados e sem exportação.
 */
function Loaded<T extends { period: ReportWindowPeriod; from: string; to: string }>({
  query,
  label,
  children,
}: {
  query: {
    data?: T;
    error: Error | null;
    isError: boolean;
    isPlaceholderData: boolean;
    refetch: () => unknown;
  };
  label: string;
  children: (data: T) => ReactNode;
}) {
  if (query.isError) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  if (!query.data) return <LoadingState rows={6} label={`Carregando ${label}`} />;
  const current = !query.isPlaceholderData;
  return (
    <ReportContext value={{ period: query.data.period, current }}>
      <div className="space-y-6" aria-busy={!current}>
        <p className="text-xs text-muted-foreground">
          {periodLine(query.data.from, query.data.to)}
          {!current && <span role="status"> · Atualizando para o período escolhido…</span>}
        </p>
        <div className={cn('space-y-6', !current && 'opacity-60')}>{children(query.data)}</div>
      </div>
    </ReportContext>
  );
}

const DAY_MS = 86_400_000;

/**
 * O período das análises numa linha (R-03): "Período: 26/10 a 25/11/2026 (o do filtro da lista; sem filtro, os últimos
 * 30 dias)." Numa janela de até dois dias, com a hora, para não parecer um dia só.
 */
function periodLine(from: string, to: string): string {
  const start = new Date(from);
  const end = new Date(to);
  const short = end.getTime() - start.getTime() <= 2 * DAY_MS;
  const sameYear = start.getFullYear() === end.getFullYear();
  const first = short ? formatMinute(start) : sameYear ? formatDate(start).slice(0, 5) : formatDate(start);
  const last = short ? formatMinute(end) : formatDate(end);
  return `Período: ${first} a ${last} (o do filtro da lista; sem filtro, os últimos 30 dias).`;
}

/** Por que um alerta pode ficar sem tática, em linguagem simples. */
const NO_TACTIC_EXPLANATION =
  'A matriz mostra ações de um ataque. Vulnerabilidades, controles reprovados e acessos abertos são fraquezas, não ações de um ataque: ficam sem tática, mas continuam na lista de alertas, para validar. Cada alerta fica com a classificação de quando chegou.';

/**
 * A matriz vazia, explicada: sem isto, um cliente com milhares de alertas de vulnerabilidade e de postura vê 14 zeros e
 * acha que a tela quebrou. O relatório do MITRE não traz o total de alertas (o contrato é fechado, e um painel de antes
 * recusaria um campo novo): ele vem do relatório de resumo da mesma janela, pedido só com a matriz vazia. Sem ele
 * (carregando, erro, ou a matriz ainda da janela anterior), a explicação segue sem o número.
 */
function MitreEmptyNote({ range }: { range: ReportRange }) {
  const { current } = useContext(ReportContext);
  const summary = useReport('summary', range, current);
  const total = current && summary.data && !summary.isPlaceholderData ? summary.data.findings.total : null;
  if (total === 0) {
    return <p className="rounded-field border p-3 text-sm">Nenhum alerta neste período.</p>;
  }
  return (
    <div className="space-y-1 rounded-field border p-3 text-sm">
      <p className="font-medium">
        {total === null
          ? 'Nenhum alerta deste período tem tática do MITRE ATT&CK.'
          : total === 1
            ? 'O único alerta deste período não tem tática do MITRE ATT&CK.'
            : `Nenhum dos ${formatCount(total)} alertas deste período tem tática do MITRE ATT&CK.`}
      </p>
      <p className="text-muted-foreground">{NO_TACTIC_EXPLANATION}</p>
    </div>
  );
}

/**
 * As 14 táticas no gráfico de radar e na tabela; cada tática com alerta, no gráfico, filtra a lista por ela
 * (`tacticHref`). Sem alerta com tática, a explicação toma o lugar do gráfico: uma teia sem série pareceria quebrada.
 */
export function MitreReportView({
  range,
  tacticHref,
}: {
  range: ReportRange;
  tacticHref?: (tactic: MitreTactic) => string;
}) {
  const report = useReport('mitre', range, true);
  return (
    <Loaded query={report} label="o MITRE ATT&CK">
      {(data) => (
        <>
          {/* R-11: a nota sai da frente, menos com a matriz vazia, onde ela é a explicação do vazio. */}
          {data.tactics.every((tactic) => tactic.findings === 0) ? (
            <MitreEmptyNote range={range} />
          ) : (
            <Explainer label="Por que há alertas sem tática?">
              <p className="text-xs">{NO_TACTIC_EXPLANATION}</p>
            </Explainer>
          )}
          <MitreRadar tactics={data.tactics} tacticHref={tacticHref} />
          <ReportTable
            caption="Táticas e técnicas do MITRE ATT&CK"
            file={'mitre-attck'}
            collapsed={`Ver tabela completa (${data.tactics.length} táticas, com as técnicas)`}
            rows={tacticShares(data.tactics)}
            rowKey={({ tactic }) => tactic.id}
            columns={[
              {
                header: 'Tática',
                cell: ({ tactic, label }) => `${tactic.id} · ${label}`,
                csv: ({ tactic }) => `${tactic.id} ${tactic.name}`,
              },
              // Só com os casos: sem eles, a tabela e o CSV são os de sempre.
              ...(data.tactics.some((tactic) => tactic.cases !== undefined)
                ? [
                    {
                      header: 'Casos',
                      cell: ({ tactic }: TacticShare) => formatCount(tactic.cases ?? 0),
                      csv: ({ tactic }: TacticShare) => tactic.cases,
                      align: 'right' as const,
                    },
                  ]
                : []),
              {
                header: 'Alertas',
                cell: ({ tactic }) => formatCount(tactic.findings),
                csv: ({ tactic }) => tactic.findings,
                align: 'right',
              },
              {
                // Só na tela: no CSV vão os números crus e inteiros, de onde o percentual sai.
                header: 'Participação',
                cell: ({ share }) => formatPart(share),
                align: 'right',
              },
              {
                header: 'Incidentes',
                cell: ({ tactic }) => formatCount(tactic.incidents),
                csv: ({ tactic }) => tactic.incidents,
                align: 'right',
              },
              {
                header: 'Técnicas mais vistas',
                cell: ({ tactic }) =>
                  tactic.techniques.length === 0 ? (
                    <span className="text-muted-foreground">—</span>
                  ) : (
                    <span className="font-mono text-xs">
                      {tactic.techniques
                        .map((technique) => `${technique.id} (${formatCount(technique.findings)})`)
                        .join(', ')}
                    </span>
                  ),
                csv: ({ tactic }) =>
                  tactic.techniques.map((technique) => `${technique.id} (${technique.findings})`).join('; '),
              },
            ]}
          />
        </>
      )}
    </Loaded>
  );
}

/** As regras que mais geraram alertas no período, e a qualidade de cada uma. */
export function RulesReportView({ range }: { range: ReportRange }) {
  const report = useReport('rules', range, true);
  return (
    <div className="space-y-6">
      <RulesTable report={report} />
      <RuleQualitySection range={range} />
    </div>
  );
}

function RulesTable({ report }: { report: ReturnType<typeof useReport<'rules'>> }) {
  return (
    <Loaded query={report} label="as regras">
      {(data) => (
        <ReportTable
          caption="Regras que mais dispararam"
          file={'regras'}
          rows={data.items}
          rowKey={(row) => row.ruleId}
          columns={[
            {
              header: 'Regra',
              cell: (row) => <span className="font-mono text-xs">{row.ruleId}</span>,
              csv: (row) => row.ruleId,
            },
            { header: 'Descrição', cell: (row) => row.title, csv: (row) => row.title },
            {
              header: 'Severidade',
              cell: (row) => <SeverityBadge severity={row.severity} />,
              csv: (row) => SEVERITY_STYLES[row.severity].label,
            },
            { header: 'Alertas', cell: (row) => row.findings, csv: (row) => row.findings, align: 'right' },
            { header: 'Contas', cell: (row) => row.accounts, csv: (row) => row.accounts, align: 'right' },
            {
              header: 'Última vez',
              cell: (row) => formatTimestamp(row.lastSeenAt),
              csv: (row) => row.lastSeenAt,
            },
          ]}
        />
      )}
    </Loaded>
  );
}

/** Quem e o que mais aparece nos alertas: usuários, IPs de origem, chaves de acesso e recursos. */
export function EntitiesReportView({ range }: { range: ReportRange }) {
  const report = useReport('entities', range, true);
  const lists = [
    { key: 'users', caption: 'Usuários e identidades', file: 'usuarios' },
    { key: 'ips', caption: 'IPs de origem', file: 'ips' },
    { key: 'keys', caption: 'Chaves de acesso', file: 'chaves' },
    { key: 'resources', caption: 'Recursos', file: 'recursos' },
  ] as const;
  return (
    <Loaded query={report} label="as entidades">
      {(data) => (
        <div className="grid gap-6 lg:grid-cols-2">
          {lists.map((list) => (
            <ReportTable
              key={list.key}
              caption={list.caption}
              file={`entidades-${list.file}`}
              rows={data[list.key]}
              rowKey={(row) => row.value}
              columns={[
                {
                  header: 'Valor',
                  cell: (row) => <span className="break-all font-mono text-xs">{row.value}</span>,
                  csv: (row) => row.value,
                },
                {
                  header: 'Alertas',
                  cell: (row) => row.findings,
                  csv: (row) => row.findings,
                  align: 'right',
                },
                {
                  header: 'Incidentes',
                  cell: (row) => row.incidents,
                  csv: (row) => row.incidents,
                  align: 'right',
                },
              ]}
            />
          ))}
        </div>
      )}
    </Loaded>
  );
}
