import {
  type Permission,
  type WebAddress,
  type WebAddressDetail,
  type WebAddressWindow,
  WEB_ADDRESS_HISTORY_DAYS,
} from '@verax/shared';
import { type ReactNode, useId } from 'react';
import { Link } from 'react-router';
import { LineChart } from '@/components/charts/line-chart';
import { countryName } from '@/components/security/world-map-model';
import { ErrorState, LoadingState } from '@/components/states';
import { Sheet } from '@/components/ui/sheet';
import { Notice, Tag, ToneBadge } from '@/components/ui/status';
import { SEVERITY_MARKS, SEVERITY_STYLES } from '@/design/severity';
import { ExpectForm } from '@/features/detections/expect-form';
import { DETECTION_PARAMS } from '@/features/detections/url-state';
import { FINDING_STATUS_LABELS } from '@/features/findings/labels';
import { IpReputationFacts } from '@/features/findings/finding-reputation';
import { useMe } from '@/features/session/session';
import { WafBlockAction } from '@/features/waf-blocks/waf-block-button';
import { useWafBlockingOn } from '@/features/waf-blocks/waf-blocking-api';
import { formatCount, formatMinute, plural } from '@/lib/format';
import { ALB_WINDOW_LABELS } from './address-key';
import { useAlbAddressDetail } from './alb-reports-api';
import { ADDRESS_CLASS_LABELS, agentLabel } from './labels';

const REQUESTS = { one: 'requisição', many: 'requisições' };

/** O selo da análise: fora do padrão (com a nota), normal, ou fora da análise e por quê. */
export function AnalysisBadge({ address }: { address: Pick<WebAddress, 'analysis'> }) {
  const { analysis } = address;
  if (analysis.state === 'outlier') {
    return (
      <ToneBadge tone="high">
        Fora do padrão <span className="text-muted-foreground">· nota {analysis.score}</span>
      </ToneBadge>
    );
  }
  if (analysis.state === 'skipped') {
    return <Tag>{analysis.skip === 'trusted' ? 'Fonte confiável' : 'Pode ser CDN'}</Tag>;
  }
  return <ToneBadge tone="ok">Normal</ToneBadge>;
}

/**
 * O detalhe de um endereço no balanceador (pedido do responsável de 07/12/2026: "analisar um a um"): a análise e os motivos,
 * a linha do tempo por hora, a mistura de status, os métodos, as rotas e os user agents, a reputação, os alertas e casos do
 * endereço, e as ações que já existem (bloquear no WAF, pela aprovação de sempre, e marcar como fonte confiável). Só o
 * agregado por hora que o servidor guarda: nenhuma linha de log.
 *
 * Abre da lista dos principais IPs, da lista de origens do mapa e do detalhe do alerta do balanceador.
 */
export function AddressDetailSheet({
  address,
  window,
  source,
  open,
  onOpenChange,
}: {
  /** O IPv4 ou o /64 do IPv6, na forma das contagens (`addressKeyOf`). */
  address: string;
  window: WebAddressWindow;
  source?: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? '';
  const range = { window, ...(source !== undefined && { source }) };
  const query = useAlbAddressDetail(scope, range, address, open && scope !== '');
  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      size="wide"
      title={<span className="font-mono break-all">{address}</span>}
      description={`Balanceador ${ALB_WINDOW_LABELS[window].text}.`}
    >
      {query.isPending ? (
        <LoadingState label="Carregando o endereço" rows={5} />
      ) : query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data === null ? (
        <Notice tone="idle" title="A análise por endereço ainda não existe neste servidor">
          <p>Ela começa quando o servidor for atualizado.</p>
        </Notice>
      ) : (
        <DetailBody
          detail={query.data}
          canExpect={me?.permissions.includes('cloud_accounts:write' satisfies Permission) === true}
          onLeave={() => onOpenChange(false)}
        />
      )}
    </Sheet>
  );
}

function DetailBody({
  detail,
  canExpect,
  onLeave,
}: {
  detail: WebAddressDetail;
  canExpect: boolean;
  onLeave: () => void;
}) {
  const { summary } = detail;
  return (
    <>
      {summary === null ? (
        <p className="rounded-field border p-3 text-sm text-muted-foreground">
          Nenhuma requisição guardada deste endereço {ALB_WINDOW_LABELS[detail.window].text}. Por hora, o
          servidor guarda só os endereços com mais requisições e os com mais suspeitas.
        </p>
      ) : (
        <>
          <AnalysisSection address={summary} />
          <Facts detail={detail} address={summary} />
          <Timeline detail={detail} />
          <Mix address={summary} />
        </>
      )}
      {detail.reputation !== null && (
        <Block title="Reputação">
          <IpReputationFacts reputation={detail.reputation} />
        </Block>
      )}
      <Alerts detail={detail} onLeave={onLeave} />
      <Actions detail={detail} canExpect={canExpect} />
    </>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-2">
      <h3 id={id} className="text-sm font-semibold">
        {title}
      </h3>
      {children}
    </section>
  );
}

function AnalysisSection({ address }: { address: WebAddress }) {
  const { analysis } = address;
  return (
    <Block title="Análise">
      <AnalysisBadge address={address} />
      {analysis.state === 'skipped' ? (
        <p className="text-sm text-muted-foreground">
          {analysis.skip === 'trusted'
            ? 'Está numa fonte confiável em vigor: fica marcado e fora da análise.'
            : 'O servidor leu este endereço sem a lista das CDNs: pode ser a borda de uma CDN, com muitos visitantes atrás, e fica fora da análise.'}
        </p>
      ) : analysis.reasons.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nada fora do padrão deste endereço no período.</p>
      ) : (
        <ul className="list-disc space-y-0.5 pl-5 text-sm" aria-label="Motivos">
          {analysis.reasons.map((reason) => (
            <li key={reason.code}>{reason.text}</li>
          ))}
        </ul>
      )}
    </Block>
  );
}

function Fact({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="contents">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="font-medium tabular-nums">{value}</dd>
    </div>
  );
}

function Facts({ detail, address }: { detail: WebAddressDetail; address: WebAddress }) {
  const { history } = detail;
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
      <Fact label="Requisições" value={formatCount(address.requests)} />
      <Fact label="País" value={address.country === 'ZZ' ? 'Desconhecido' : countryName(address.country)} />
      <Fact label="Classe" value={ADDRESS_CLASS_LABELS[address.clientClass]} />
      <Fact label="Primeira vez" value={formatMinute(address.firstSeenAt)} />
      <Fact label="Última vez" value={formatMinute(address.lastSeenAt)} />
      <Fact label="Horas com requisição" value={formatCount(address.activeHours)} />
      <Fact label="Pico em 5 minutos" value={formatCount(address.peak5m)} />
      <Fact label="Rotas distintas" value={`cerca de ${formatCount(address.routesDistinct)}`} />
      <Fact label="User agents distintos" value={`cerca de ${formatCount(address.agentsDistinct)}`} />
      <Fact
        label={`${WEB_ADDRESS_HISTORY_DAYS} dias antes`}
        value={
          history.activeHours === 0
            ? 'Sem requisição'
            : `${plural(history.requests, 'requisição', 'requisições')} em ${plural(history.activeHours, 'hora', 'horas')}`
        }
      />
    </dl>
  );
}

function Timeline({ detail }: { detail: WebAddressDetail }) {
  const rows = detail.timeline.map((hour) => ({
    date: hour.hourStart,
    ok: Math.max(0, hour.requests - hour.status.s4xx - hour.status.s5xx),
    s4xx: hour.status.s4xx,
    s5xx: hour.status.s5xx,
  }));
  return (
    <Block title="Por hora">
      <LineChart
        title="Requisições por hora"
        granularity="hour"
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
            key: 's4xx',
            label: '4xx',
            icon: SEVERITY_STYLES.medium.icon,
            iconClass: SEVERITY_STYLES.medium.tone,
            ...SEVERITY_MARKS.medium,
          },
          {
            key: 's5xx',
            label: '5xx',
            icon: SEVERITY_STYLES.high.icon,
            iconClass: SEVERITY_STYLES.high.tone,
            ...SEVERITY_MARKS.high,
          },
        ]}
      />
    </Block>
  );
}

function CountList({
  items,
  label,
}: {
  items: readonly { name: string; count: number; mono?: boolean }[];
  label: string;
}) {
  if (items.length === 0) return <p className="text-xs text-muted-foreground">Nenhum.</p>;
  return (
    <ul className="space-y-0.5 text-sm" aria-label={label}>
      {items.map((item) => (
        <li key={item.name} className="flex justify-between gap-3">
          <span className={item.mono === true ? 'min-w-0 font-mono text-xs break-all' : 'min-w-0'}>
            {item.name}
          </span>
          <span className="shrink-0 tabular-nums text-muted-foreground">{formatCount(item.count)}</span>
        </li>
      ))}
    </ul>
  );
}

function Mix({ address }: { address: WebAddress }) {
  const { status } = address;
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Block title="Status">
        <CountList
          label="Status"
          items={[
            { name: '2xx', count: status.s2xx },
            { name: '3xx', count: status.s3xx },
            { name: '4xx', count: status.s4xx },
            { name: 'dos quais 404', count: status.s404 },
            { name: '5xx', count: status.s5xx },
            { name: 'Barradas pelo WAF', count: address.blocked },
            { name: 'Falhas de login', count: address.loginFailures },
            { name: 'Sondas a caminho sensível', count: address.probes },
            { name: 'Sem user agent', count: address.noAgent },
          ]}
        />
      </Block>
      <Block title="Métodos">
        <CountList
          label="Métodos"
          items={address.methods.map((item) => ({ name: item.method, count: item.count }))}
        />
      </Block>
      <Block title="Rotas mais pedidas">
        <CountList
          label="Rotas mais pedidas"
          items={address.routes.map((item) => ({ name: item.path, count: item.count, mono: true }))}
        />
      </Block>
      <Block title="User agents">
        <CountList
          label="User agents"
          items={address.agents.map((item) => ({ name: agentLabel(item.family), count: item.count }))}
        />
        {address.toolNames.length > 0 && (
          <p className="text-xs">Ferramentas: {address.toolNames.join(', ')}</p>
        )}
      </Block>
    </div>
  );
}

function Alerts({ detail, onLeave }: { detail: WebAddressDetail; onLeave: () => void }) {
  const alertLink = (id: string) => `/?${new URLSearchParams({ [DETECTION_PARAMS.finding]: id }).toString()}`;
  const caseLink = (id: string) => `/?${new URLSearchParams({ [DETECTION_PARAMS.case]: id }).toString()}`;
  return (
    <Block title="Alertas e casos">
      {detail.alerts.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nenhum alerta deste endereço no período.</p>
      ) : (
        <ul className="space-y-1 text-sm" aria-label="Alertas do endereço">
          {detail.alerts.map((alert) => (
            <li key={alert.id} className="flex flex-wrap items-baseline gap-x-2">
              <Link className="underline underline-offset-2" to={alertLink(alert.id)} onClick={onLeave}>
                {alert.title}
              </Link>
              <span className="text-xs text-muted-foreground">
                {SEVERITY_STYLES[alert.severity].label} · {FINDING_STATUS_LABELS[alert.status].label} ·{' '}
                {formatMinute(alert.occurredAt)}
              </span>
            </li>
          ))}
        </ul>
      )}
      {detail.alertsTotal > detail.alerts.length && (
        <p className="text-xs text-muted-foreground">
          Mostrando os {formatCount(detail.alerts.length)} mais recentes de {formatCount(detail.alertsTotal)}.
        </p>
      )}
      {detail.cases.length > 0 && (
        <ul className="space-y-1 text-sm" aria-label="Casos do endereço">
          {detail.cases.map((item) => (
            <li key={item.id}>
              <Link className="underline underline-offset-2" to={caseLink(item.id)} onClick={onLeave}>
                {item.title}
              </Link>{' '}
              <span className="text-xs text-muted-foreground">{item.open ? 'aberto' : 'fechado'}</span>
            </li>
          ))}
        </ul>
      )}
    </Block>
  );
}

function Actions({ detail, canExpect }: { detail: WebAddressDetail; canExpect: boolean }) {
  const { summary } = detail;
  const ipv4 = !detail.address.includes(':');
  const latest = summary?.latestAlertId ?? null;
  const trusted = summary?.trusted === true;
  // As dicas do "Bloquear IP" só com o bloqueio ligado no servidor (como o botão).
  const blockingOn = useWafBlockingOn();
  // Desligado, o botão também não aparece: sem fonte confiável a mostrar nem a marcar, o quadro não tem o que dizer.
  if (!blockingOn && !trusted && !canExpect) return null;
  return (
    <Block title="Ações">
      {!ipv4 ? (
        blockingOn && <p className="text-xs text-muted-foreground">O bloqueio no WAF é por endereço IPv4.</p>
      ) : latest === null ? (
        blockingOn && (
          <p className="text-xs text-muted-foreground">
            Nenhum alerta do balanceador deste endereço no período. O bloqueio no WAF sai de um alerta do
            balanceador, com as travas e a aprovação.
          </p>
        )
      ) : (
        <WafBlockAction findingId={latest} ip={detail.address} />
      )}
      {trusted ? (
        <p className="text-xs text-muted-foreground">
          Já é uma fonte confiável em vigor (em Contas cloud, Ataques web).
        </p>
      ) : (
        canExpect && (
          <ExpectForm
            origin={{ origin: detail.address, kind: ipv4 ? 'ipv4' : 'ipv6_64' }}
            label="Marcar como fonte confiável"
          />
        )
      )}
    </Block>
  );
}
