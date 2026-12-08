import {
  WEB_ADDRESS_WINDOWS,
  WEB_ADDRESS_PROXY_LABEL,
  type WebAddress,
  type WebAddresses,
  type WebAddressWindow,
  type WebReport,
  type WebReportAgent,
  type WebReportRoute,
} from '@verax/shared';
import { type ReactNode, useState } from 'react';
import { LineChart } from '@/components/charts/line-chart';
import { countryName } from '@/components/security/world-map-model';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Explainer } from '@/components/ui/explainer';
import { Notice } from '@/components/ui/status';
import { SEVERITY_MARKS, SEVERITY_STYLES } from '@/design/severity';
import { SelectInput } from '@/features/admin/admin-ui';
import { ReportContext } from '@/features/reports/report-context';
import { type ReportColumn, ReportSection, ReportTable } from '@/features/reports/report-table';
import { cn } from '@/lib/cn';
import { formatCount, formatMinute, plural } from '@/lib/format';
import { AddressDetailSheet, AnalysisBadge } from './address-detail-sheet';
import { ALB_WINDOW_LABELS } from './address-key';
import { useAlbAddresses, useAlbReport } from './alb-reports-api';
import { ADDRESS_CLASS_LABELS, agentLabel, analysisText } from './labels';

const REQUESTS = { one: 'requisição', many: 'requisições' };
const ALL = 'todos';
/** Abaixo disto, a contagem por endereço começou há pouco: a tela diz desde quando. */
const RECENT_SINCE_MS = 35 * 24 * 60 * 60 * 1000;

/**
 * Os relatórios padrão do balanceador (pedido do responsável de 07/12/2026), na aba "Balanceador" da tela Detecções: os
 * principais IPs, cada um analisado contra o próprio histórico e contra os demais (a marca "Fora do padrão" com a nota e os
 * motivos), o tráfego por CDN ou proxy numa linha só, e os demais relatórios (status no tempo, rotas, erros 5xx por rota e
 * user agents). Por balanceador e período, próprios da aba; tudo exporta em CSV. O clique num endereço abre o detalhe dele.
 */
export function AlbReportsView({ scope }: { scope: string }) {
  const [window, setWindow] = useState<WebAddressWindow>('24h');
  const [source, setSource] = useState<string | undefined>(undefined);
  const [picked, setPicked] = useState<string | null>(null);
  const range = { window, ...(source !== undefined && { source }) };
  const addresses = useAlbAddresses(scope, range);
  const data = addresses.data;

  if (addresses.isError && data === undefined) {
    return <ErrorState error={addresses.error} onRetry={() => void addresses.refetch()} />;
  }
  if (data === undefined) return <LoadingState rows={6} label="Carregando os relatórios do balanceador" />;
  if (data === null) {
    return (
      <Notice tone="idle" title="Os relatórios do balanceador ainda não existem neste servidor">
        <p>Eles aparecem quando o servidor for atualizado e os logs do balanceador estiverem ligados.</p>
      </Notice>
    );
  }
  if (data.sources.length === 0) {
    return (
      <EmptyState
        title="Nenhum balanceador com a leitura autorizada"
        description="Autorize a leitura dos logs de um balanceador em Contas cloud, Ataques web."
      />
    );
  }
  const current = !addresses.isPlaceholderData;
  return (
    <ReportContext value={{ period: window, current }}>
      <div className="space-y-6" aria-busy={!current}>
        <div className="flex flex-wrap items-end gap-3">
          <SelectInput
            label="Balanceador"
            className="min-w-48 flex-1 basis-48 sm:flex-none"
            value={source ?? ALL}
            onChange={(event) => setSource(event.target.value === ALL ? undefined : event.target.value)}
            options={[
              { value: ALL, label: 'Todos' },
              ...data.sources.map((item) => ({ value: item.id, label: `${item.name} (${item.region})` })),
            ]}
          />
          <WindowChoice value={window} onChange={setWindow} />
          {!current && (
            <span role="status" className="text-xs text-muted-foreground">
              Atualizando…
            </span>
          )}
        </div>
        <Explainer label="Como ler">
          <p className="text-xs">
            Por hora, o servidor guarda de cada balanceador só os {formatCount(data.perHour)} endereços com
            mais requisições e os com mais suspeitas: as contagens, o pico em 5 minutos, até 5 rotas (com
            números e códigos mascarados) e até 3 famílias de user agent, por 35 dias. Nenhuma linha de log é
            guardada.
          </p>
          <p className="text-xs">
            Cada endereço é comparado com o próprio histórico (os 7 dias antes) e com os demais: volume,
            rajada, erros, varredura, rotas distintas, sondas, ferramentas, falhas de login, user agent,
            horário e reputação. A marca &quot;Fora do padrão&quot; só aparece com sinal forte; os motivos
            dizem por quê.
          </p>
          <p className="text-xs">
            O log do balanceador não traz o endereço de quem está atrás de uma CDN ou de um proxy: esse
            tráfego fica numa linha só, &quot;{WEB_ADDRESS_PROXY_LABEL}&quot;, fora da análise. As fontes
            confiáveis aparecem marcadas e também ficam fora.
          </p>
        </Explainer>
        <div className={cn('space-y-8', !current && 'opacity-60')}>
          <Since since={data.since} now={data.generatedAt} />
          <Totals data={data} />
          <TopAddresses data={data} onPick={setPicked} />
          <OtherReports scope={scope} range={range} />
        </div>
      </div>
      {picked !== null && (
        <AddressDetailSheet
          address={picked}
          window={window}
          {...(source !== undefined && { source })}
          open
          onOpenChange={(open) => !open && setPicked(null)}
        />
      )}
    </ReportContext>
  );
}

function WindowChoice({
  value,
  onChange,
}: {
  value: WebAddressWindow;
  onChange: (value: WebAddressWindow) => void;
}) {
  return (
    <div role="group" aria-label="Período" className="inline-flex rounded-field border p-0.5">
      {WEB_ADDRESS_WINDOWS.map((option) => (
        <button
          key={option}
          type="button"
          aria-pressed={value === option}
          className={cn(
            'min-h-9 rounded px-3 text-sm text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring max-sm:min-h-11',
            value === option && 'bg-foreground/10 font-medium text-foreground',
          )}
          onClick={() => onChange(option)}
        >
          {ALB_WINDOW_LABELS[option].short}
        </button>
      ))}
    </div>
  );
}

function Since({ since, now }: { since: string | null; now: string }) {
  if (since === null) {
    return (
      <p className="rounded-field border p-3 text-sm text-muted-foreground">
        Nenhuma requisição contada por endereço ainda. A contagem começa na atualização do servidor.
      </p>
    );
  }
  if (Date.parse(now) - Date.parse(since) > RECENT_SINCE_MS) return null;
  return <p className="text-xs text-muted-foreground">Dados por endereço desde {formatMinute(since)}.</p>;
}

function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0 rounded-field border p-3">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-lg font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

function Totals({ data }: { data: WebAddresses }) {
  const { totals } = data;
  return (
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
      <Stat label="Requisições" value={formatCount(totals.requests)} />
      <Stat label="Erros 4xx" value={formatCount(totals.status.s4xx)} />
      <Stat label="Erros 5xx" value={formatCount(totals.status.s5xx)} />
      <Stat label="Barradas pelo WAF" value={formatCount(totals.blocked)} />
      <Stat label="Endereços" value={formatCount(totals.addresses)} />
      <Stat label="Fora do padrão" value={formatCount(totals.outliers)} />
    </dl>
  );
}

const placeOf = (country: string): string => (country === 'ZZ' ? 'Desconhecido' : countryName(country));

function TopAddresses({ data, onPick }: { data: WebAddresses; onPick: (address: string) => void }) {
  const columns: ReportColumn<WebAddress>[] = [
    {
      header: 'Endereço',
      cell: (row) => (
        <button
          type="button"
          className="min-h-6 rounded text-left font-mono font-medium break-all underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring max-sm:min-h-11"
          aria-label={`Abrir o detalhe de ${row.address}`}
          onClick={() => onPick(row.address)}
        >
          {row.address}
        </button>
      ),
      csv: (row) => row.address,
    },
    { header: 'País', cell: (row) => placeOf(row.country), csv: (row) => row.country },
    {
      header: 'Requisições',
      cell: (row) => formatCount(row.requests),
      csv: (row) => row.requests,
      align: 'right',
    },
    {
      header: '4xx',
      cell: (row) => formatCount(row.status.s4xx),
      csv: (row) => row.status.s4xx,
      align: 'right',
    },
    {
      header: '5xx',
      cell: (row) => formatCount(row.status.s5xx),
      csv: (row) => row.status.s5xx,
      align: 'right',
    },
    {
      header: 'Barradas',
      cell: (row) => formatCount(row.blocked),
      csv: (row) => row.blocked,
      align: 'right',
    },
    {
      header: 'Pico 5 min',
      cell: (row) => formatCount(row.peak5m),
      csv: (row) => row.peak5m,
      align: 'right',
    },
    {
      header: 'Análise',
      cell: (row) => (
        <div className="min-w-48 space-y-1">
          <AnalysisBadge address={row} />
          {row.analysis.reasons.length > 0 && (
            <ul className="space-y-0.5 text-xs text-muted-foreground">
              {row.analysis.reasons.slice(0, 3).map((reason) => (
                <li key={reason.code}>{reason.text}</li>
              ))}
            </ul>
          )}
        </div>
      ),
      csv: (row) => analysisText(row),
    },
  ];
  // As colunas a mais do CSV: o que a tela mostra no detalhe.
  const extra: ReportColumn<WebAddress>[] = [
    { header: 'Nota', cell: () => null, csv: (row) => row.analysis.score },
    {
      header: 'Motivos',
      cell: () => null,
      csv: (row) => row.analysis.reasons.map((reason) => reason.text).join(' | '),
    },
    { header: 'Classe', cell: () => null, csv: (row) => ADDRESS_CLASS_LABELS[row.clientClass] },
    { header: '2xx', cell: () => null, csv: (row) => row.status.s2xx },
    { header: '3xx', cell: () => null, csv: (row) => row.status.s3xx },
    { header: '404', cell: () => null, csv: (row) => row.status.s404 },
    { header: 'Falhas de login', cell: () => null, csv: (row) => row.loginFailures },
    { header: 'Sondas', cell: () => null, csv: (row) => row.probes },
    { header: 'Ferramenta', cell: () => null, csv: (row) => row.tools },
    { header: 'Rotas distintas', cell: () => null, csv: (row) => row.routesDistinct },
    { header: 'Horas ativas', cell: () => null, csv: (row) => row.activeHours },
    { header: 'Alertas', cell: () => null, csv: (row) => row.alerts },
    { header: 'Primeira vez', cell: () => null, csv: (row) => row.firstSeenAt },
    { header: 'Última vez', cell: () => null, csv: (row) => row.lastSeenAt },
  ];
  return (
    <div className="space-y-2">
      <ReportSection
        caption="Principais IPs"
        file="balanceador-ips"
        rows={data.addresses}
        csv={[...columns, ...extra].flatMap((column) =>
          column.csv === undefined ? [] : [{ header: column.header, csv: column.csv }],
        )}
      >
        <AddressTable rows={data.addresses} columns={columns} />
      </ReportSection>
      {data.throughProxy !== null && data.throughProxy.requests > 0 && (
        <p className="rounded-field border p-3 text-sm">
          <span className="font-medium">{WEB_ADDRESS_PROXY_LABEL}:</span>{' '}
          {plural(data.throughProxy.requests, 'requisição', 'requisições')},{' '}
          {formatCount(data.throughProxy.status.s4xx)} 4xx, {formatCount(data.throughProxy.status.s5xx)} 5xx.{' '}
          <span className="text-muted-foreground">
            O endereço é o da borda, não o de quem acessou: fica fora da análise.
          </span>
        </p>
      )}
      <p className="text-xs text-muted-foreground">
        Os {formatCount(data.addresses.length)} endereços com mais requisições{' '}
        {ALB_WINDOW_LABELS[data.window].text}.
      </p>
    </div>
  );
}

/** A tabela dos principais IPs (rola por dentro no celular). */
function AddressTable({
  rows,
  columns,
}: {
  rows: readonly WebAddress[];
  columns: readonly ReportColumn<WebAddress>[];
}) {
  if (rows.length === 0) {
    return (
      <p className="rounded-field border p-3 text-sm text-muted-foreground">Nenhum endereço no período.</p>
    );
  }
  return (
    <div
      role="region"
      aria-label="Tabela: Principais IPs"
      tabIndex={0}
      className="overflow-x-auto rounded-field border focus-visible:outline-2 focus-visible:outline-ring"
    >
      <table className="w-full text-sm">
        <caption className="sr-only">Principais IPs</caption>
        <thead className="bg-foreground/[0.03] text-left text-xs text-muted-foreground">
          <tr>
            {columns.map((column) => (
              <th
                key={column.header}
                scope="col"
                className={cn(
                  'px-3 py-2 font-medium whitespace-nowrap',
                  column.align === 'right' && 'text-right',
                )}
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.address} data-address-row={row.address} className="border-t">
              {columns.map((column) => (
                <td
                  key={column.header}
                  className={cn('px-3 py-2 align-top', column.align === 'right' && 'text-right tabular-nums')}
                >
                  {column.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function OtherReports({
  scope,
  range,
}: {
  scope: string;
  range: { window: WebAddressWindow; source?: string };
}) {
  const report = useAlbReport(scope, range);
  if (report.isError && report.data === undefined) {
    return <ErrorState error={report.error} onRetry={() => void report.refetch()} />;
  }
  if (report.data === undefined) return <LoadingState rows={4} label="Carregando rotas e status" />;
  if (report.data === null) return null;
  return <ReportBody data={report.data} />;
}

const routeColumns: ReportColumn<WebReportRoute>[] = [
  {
    header: 'Rota',
    cell: (row) => <span className="font-mono text-xs break-all">{row.path}</span>,
    csv: (row) => row.path,
  },
  {
    header: 'Requisições',
    cell: (row) => formatCount(row.requests),
    csv: (row) => row.requests,
    align: 'right',
  },
  {
    header: '4xx',
    cell: (row) => formatCount(row.clientErrors),
    csv: (row) => row.clientErrors,
    align: 'right',
  },
  {
    header: '5xx',
    cell: (row) => formatCount(row.serverErrors),
    csv: (row) => row.serverErrors,
    align: 'right',
  },
  { header: 'Barradas', cell: (row) => formatCount(row.blocked), csv: (row) => row.blocked, align: 'right' },
];

const agentColumns: ReportColumn<WebReportAgent>[] = [
  { header: 'User agent', cell: (row) => agentLabel(row.family), csv: (row) => row.family },
  {
    header: 'Requisições',
    cell: (row) => formatCount(row.requests),
    csv: (row) => row.requests,
    align: 'right',
  },
  {
    header: '4xx',
    cell: (row) => formatCount(row.clientErrors),
    csv: (row) => row.clientErrors,
    align: 'right',
  },
  {
    header: '5xx',
    cell: (row) => formatCount(row.serverErrors),
    csv: (row) => row.serverErrors,
    align: 'right',
  },
  { header: 'Barradas', cell: (row) => formatCount(row.blocked), csv: (row) => row.blocked, align: 'right' },
];

function ReportBody({ data }: { data: WebReport }) {
  const hourly = data.bucketHours < 24;
  const rows = data.timeline.map((bucket) => ({
    date: hourly ? bucket.at : bucket.at.slice(0, 10),
    ok: Math.max(0, bucket.requests - bucket.clientErrors - bucket.serverErrors),
    clientErrors: bucket.clientErrors,
    serverErrors: bucket.serverErrors,
  }));
  return (
    <>
      <ReportSection
        caption="Status no tempo"
        file="balanceador-status"
        rows={data.timeline}
        csv={[
          { header: 'Início', csv: (row) => row.at },
          { header: 'Requisições', csv: (row) => row.requests },
          { header: '4xx', csv: (row) => row.clientErrors },
          { header: '5xx', csv: (row) => row.serverErrors },
          { header: 'Barradas', csv: (row) => row.blocked },
        ]}
      >
        <LineChart
          title={
            hourly ? `Requisições a cada ${plural(data.bucketHours, 'hora', 'horas')}` : 'Requisições por dia'
          }
          granularity={hourly ? 'hour' : 'day'}
          className="rounded-field border bg-surface p-3"
          rows={rows}
          unit={REQUESTS}
          empty="Nenhuma requisição no período."
          series={[
            {
              key: 'ok',
              label: 'Sem erro',
              icon: SEVERITY_STYLES.ok.icon,
              iconClass: SEVERITY_STYLES.ok.tone,
              ...SEVERITY_MARKS.ok,
            },
            {
              key: 'clientErrors',
              label: '4xx',
              icon: SEVERITY_STYLES.medium.icon,
              iconClass: SEVERITY_STYLES.medium.tone,
              ...SEVERITY_MARKS.medium,
            },
            {
              key: 'serverErrors',
              label: '5xx',
              icon: SEVERITY_STYLES.high.icon,
              iconClass: SEVERITY_STYLES.high.tone,
              ...SEVERITY_MARKS.high,
            },
          ]}
        />
      </ReportSection>
      <div className="grid gap-6 xl:grid-cols-2">
        <ReportTable
          caption="Principais rotas"
          file="balanceador-rotas"
          rows={data.routes}
          rowKey={(row) => row.path}
          columns={routeColumns}
          empty="Nenhuma rota no período."
        />
        <ReportTable
          caption="Erros 5xx por rota"
          file="balanceador-5xx"
          rows={data.serverErrorRoutes}
          rowKey={(row) => row.path}
          columns={routeColumns}
          empty="Nenhum erro 5xx no período."
        />
      </div>
      <ReportTable
        caption="User agents"
        file="balanceador-user-agents"
        rows={data.agents}
        rowKey={(row) => row.family}
        columns={agentColumns}
        empty="Nenhuma requisição no período."
      />
      <Countries />
    </>
  );
}

/** Os países: o mapa de origens no topo da tela (o mesmo período não é obrigatório: ele tem o seletor dele). */
function Countries() {
  const goToMap = () => {
    const band = document.querySelector<HTMLElement>('[data-tour="deteccoes-origens"]');
    band?.scrollIntoView({ block: 'start' });
    band?.querySelector<HTMLElement>('button')?.focus({ preventScroll: true });
  };
  return (
    <section className="space-y-2">
      <h3 className="text-sm font-semibold">Países</h3>
      <p className="text-sm text-muted-foreground">
        As requisições por país, de todos os balanceadores, ficam no mapa de origens, no topo da tela.{' '}
        <button
          type="button"
          className="font-medium text-foreground underline underline-offset-2"
          onClick={goToMap}
        >
          Ver no mapa
        </button>
      </p>
    </section>
  );
}
