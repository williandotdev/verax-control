import {
  type Permission,
  WEB_SUSPECT_FOCUSES,
  type WebSuspectFocus,
  type WebSuspectGrouping,
  type WebSuspectOrigin,
  type WebSuspectOrigins,
  type WebTrafficWindow,
} from '@verax/shared';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { useEffect, useId, useRef, useState } from 'react';
import { Link } from 'react-router';
import { countryName } from '@/components/security/world-map-model';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Notice, Tag } from '@/components/ui/status';
import { useMe } from '@/features/session/session';
import { AnalyzeAddressButton } from '@/features/alb-reports/analyze-address-button';
import { WafBlockAction } from '@/features/waf-blocks/waf-block-button';
import { useWafBlockingOn } from '@/features/waf-blocks/waf-blocking-api';
import { formatCount, formatMinute, plural } from '@/lib/format';
import { ExpectForm } from './expect-form';
import { useSuspectOrigins } from './origin-traffic';
import { wafText } from './suspect-origins-text';
import { DETECTION_PARAMS } from './url-state';

const WINDOW_TEXTS: Readonly<Record<WebTrafficWindow, string>> = {
  '24h': 'nas últimas 24 horas',
  '7d': 'nos últimos 7 dias',
  '30d': 'nos últimos 30 dias',
};

const FOCUS_LABELS: Readonly<Record<WebSuspectFocus, string>> = {
  all: 'Todas',
  attack: 'Ataque',
  login: 'Falha de login',
};

/** Um país, ou a origem desconhecida (`ZZ`). */
const placeName = (country: string): string =>
  country === 'ZZ' ? 'origem desconhecida' : countryName(country);

/** O que vai na busca da lista de alertas: o endereço, o começo da rede /24 ou o começo do /64. */
function searchOf(origin: WebSuspectOrigin): string {
  if (origin.kind === 'ipv4') return origin.origin;
  if (origin.kind === 'ipv4_24') return origin.origin.replace(/0\/24$/, '');
  return origin.origin.replace(/::\/64$/, '').replace(/\/64$/, '');
}

interface SuspectOriginsProps {
  scope: string;
  window: WebTrafficWindow;
  /** O país do mapa, ou `ZZ`. */
  country: string;
  /**
   * O motivo com que a lista abre: `attack` quando o país tem suspeitas (é delas que o clique veio), para quem só errou a
   * senha não vir primeiro. Padrão: todas.
   */
  initialFocus?: WebSuspectFocus;
  onClose: () => void;
}

/**
 * "Quem mandou as suspeitas" de um país (pedido do responsável, 04/12/2026: "tem um monte de suspeitas, mas preciso ver
 * quais são, e triar"). Abre embaixo do mapa, pelo clique no ponto, no número da lista ou da tabela: cada origem (o
 * endereço, a rede /24 ou o /64) com o motivo, as contagens, o que o WAF barrou, a primeira e a última vez e as rotas mais
 * tocadas; e as ações: ver os alertas dela, bloquear o IP (pelo alerta, com as travas e a aprovação de sempre) e marcar
 * como esperado (uma fonte confiável). Só o agregado que o servidor guarda: nenhuma linha de log.
 */
export function SuspectOrigins({
  scope,
  window,
  country,
  initialFocus = 'all',
  onClose,
}: SuspectOriginsProps) {
  const [focus, setFocus] = useState<WebSuspectFocus>(initialFocus);
  const [group, setGroup] = useState<WebSuspectGrouping>('address');
  const query = useSuspectOrigins(scope, { window, country, focus, group });
  const titleId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  // Ao abrir (ou trocar de país), o foco vai para o título: quem usa teclado ou leitor de tela chega na lista.
  useEffect(() => {
    headingRef.current?.focus();
    headingRef.current?.scrollIntoView?.({ block: 'nearest' });
  }, [country]);

  return (
    <section
      aria-labelledby={titleId}
      data-suspect-origins
      className="space-y-3 rounded-field border p-3 sm:p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1 basis-60">
          <h3 id={titleId} ref={headingRef} tabIndex={-1} className="text-base font-semibold outline-none">
            Quem mandou as suspeitas: {placeName(country)}
          </h3>
          <p className="text-xs text-muted-foreground">
            Cada origem {WINDOW_TEXTS[window]}, com o motivo, o que o WAF barrou e as rotas mais tocadas.
          </p>
        </div>
        <Button variant="ghost" size="sm" onClick={onClose}>
          <X aria-hidden />
          Fechar <span className="sr-only">a lista de {placeName(country)}</span>
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Choice
          label="Motivo"
          options={WEB_SUSPECT_FOCUSES.map((value) => ({ value, label: FOCUS_LABELS[value] }))}
          value={focus}
          onChange={setFocus}
        />
        <Choice
          label="Agrupar"
          options={[
            { value: 'address', label: 'Por endereço' },
            { value: 'network', label: 'Por rede (/24)' },
          ]}
          value={group}
          onChange={setGroup}
        />
      </div>
      {query.isPending ? (
        <LoadingState label="Carregando as origens" />
      ) : query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data === null ? (
        <Notice tone="idle" title="A lista por origem ainda não existe neste servidor">
          <p>Ela começa a ser montada quando o servidor for atualizado.</p>
        </Notice>
      ) : (
        <OriginList data={query.data} />
      )}
    </section>
  );
}

function Choice<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: readonly { value: T; label: string }[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="pill-tabs">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          className="pill-tab px-2.5 py-1 text-xs"
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

function OriginList({ data }: { data: WebSuspectOrigins }) {
  const { data: me } = useMe();
  const can = (permission: Permission) => me?.permissions.includes(permission) === true;
  if (data.origins.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        Nenhuma origem guardada {WINDOW_TEXTS[data.window]}
        {data.focus === 'attack' ? ' com ataque' : data.focus === 'login' ? ' com falha de login' : ''}. A
        lista começa a ser montada a partir da atualização do servidor.
      </p>
    );
  }
  return (
    <div className="space-y-2">
      <ol className="divide-y rounded-field border">
        {data.origins.map((origin) => (
          <li key={origin.origin}>
            <OriginItem origin={origin} canExpect={can('cloud_accounts:write')} window={data.window} />
          </li>
        ))}
      </ol>
      <p className="text-xs text-muted-foreground">
        {data.total > data.origins.length &&
          `Mostrando as ${formatCount(data.origins.length)} maiores de ${formatCount(data.total)}. `}
        De cada país em cada hora, o servidor guarda só as {formatCount(data.perHour)} origens com mais
        ataques e as {formatCount(data.perHour)} com mais falhas de login: as contagens, a primeira e a última
        vez e as rotas mais tocadas, com números e códigos mascarados. Nenhuma linha de log é guardada.
      </p>
    </div>
  );
}

/** Os motivos, em etiquetas: "Sondagem 120", "Ferramenta 30 (sqlmap)", "Falha de login 4". */
function Reasons({ origin }: { origin: WebSuspectOrigin }) {
  const reasons = [
    origin.probes > 0 && `Sondagem ${formatCount(origin.probes)}`,
    origin.tools > 0 &&
      `Ferramenta ${formatCount(origin.tools)}${origin.toolNames.length > 0 ? ` (${origin.toolNames.join(', ')})` : ''}`,
    origin.loginFailures > 0 && `Falha de login ${formatCount(origin.loginFailures)}`,
  ].filter((text): text is string => typeof text === 'string');
  return (
    <span className="flex flex-wrap gap-1">
      {reasons.map((text) => (
        <Tag key={text}>{text}</Tag>
      ))}
    </span>
  );
}

function OriginItem({
  origin,
  canExpect,
  window,
}: {
  origin: WebSuspectOrigin;
  canExpect: boolean;
  window: WebTrafficWindow;
}) {
  const [open, setOpen] = useState(false);
  const detailsId = useId();
  const waf = wafText(origin);
  const network =
    origin.kind === 'ipv4_24'
      ? ` · rede /24, ${plural(origin.members, 'endereço', 'endereços')}`
      : origin.kind === 'ipv6_64'
        ? ' · rede /64 do IPv6'
        : '';
  return (
    <div data-origin-row={origin.origin} className="px-3 py-2">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
        <div className="min-w-0 flex-1 basis-56 space-y-1">
          <p className="text-sm">
            <span className="font-mono font-medium break-all">{origin.origin}</span>
            <span className="text-xs text-muted-foreground">{network}</span>
            {origin.expected && (
              <span className="ml-1.5">
                <Tag>esperado</Tag>
              </span>
            )}
          </p>
          <Reasons origin={origin} />
          <p className="text-xs text-muted-foreground">
            {plural(origin.requests, 'registro', 'registros')}, {waf}
          </p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          aria-expanded={open}
          aria-controls={detailsId}
          onClick={() => setOpen(!open)}
        >
          {open ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}
          {open ? 'Esconder' : 'Detalhes e ações'} <span className="sr-only">de {origin.origin}</span>
        </Button>
      </div>
      {open && (
        <div id={detailsId} className="mt-2 space-y-3 border-t pt-2">
          <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
            <div className="flex justify-between gap-3">
              <dt className="text-muted-foreground">Primeira vez</dt>
              <dd className="tabular-nums">{formatMinute(origin.firstSeenAt)}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-muted-foreground">Última vez</dt>
              <dd className="tabular-nums">{formatMinute(origin.lastSeenAt)}</dd>
            </div>
          </dl>
          {origin.ambiguous > 0 && (
            <p className="text-xs text-muted-foreground">
              Em {plural(origin.ambiguous, 'registro', 'registros')} não dá para saber se o WAF barrou: o
              texto que o visitante manda (como a identificação do navegador) veio com aspas ou barra
              invertida, e o servidor não confia no resto desse registro. Confira no próprio WAF.
            </p>
          )}
          {origin.routes.length > 0 && (
            <div>
              <p className="text-xs font-medium">Rotas mais tocadas</p>
              <ul className="mt-1 space-y-0.5 text-xs">
                {origin.routes.map((route) => (
                  <li key={route.path} className="flex justify-between gap-3">
                    <span className="min-w-0 font-mono break-all">{route.path}</span>
                    <span className="shrink-0 tabular-nums text-muted-foreground">
                      {formatCount(route.count)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <Actions origin={origin} canExpect={canExpect} window={window} />
        </div>
      )}
    </div>
  );
}

function Actions({
  origin,
  canExpect,
  window,
}: {
  origin: WebSuspectOrigin;
  canExpect: boolean;
  window: WebTrafficWindow;
}) {
  const search = new URLSearchParams({
    [DETECTION_PARAMS.view]: 'alertas',
    [DETECTION_PARAMS.q]: searchOf(origin),
  });
  // As dicas do "Bloquear IP" só com o bloqueio ligado no servidor (como o botão).
  const blockingOn = useWafBlockingOn();
  return (
    <div className="space-y-3">
      {/* O detalhe do endereço no balanceador: todo o tráfego dele, a análise e os motivos (não a rede /24). */}
      {origin.kind !== 'ipv4_24' && <AnalyzeAddressButton ip={origin.origin} window={window} />}
      <p className="text-sm">
        <Link className="underline underline-offset-2" to={`/?${search.toString()}`}>
          {origin.kind === 'ipv4'
            ? origin.alerts === 0
              ? 'Procurar alertas deste endereço'
              : `Ver ${plural(origin.alerts, 'alerta', 'alertas')} deste endereço`
            : 'Procurar alertas desta rede'}
        </Link>
      </p>
      {origin.kind !== 'ipv4' ? (
        blockingOn && (
          <p className="text-xs text-muted-foreground">
            O bloqueio no WAF é por endereço: agrupe por endereço para bloquear um deles.
          </p>
        )
      ) : origin.latestAlertId === null ? (
        blockingOn && (
          <p className="text-xs text-muted-foreground">
            {origin.alerts === 0
              ? 'Nenhum alerta deste endereço no período.'
              : 'Nenhum dos alertas deste endereço no período é dos logs do balanceador.'}{' '}
            O bloqueio no WAF sai de um alerta do balanceador, com as travas e a aprovação.
          </p>
        )
      ) : (
        <WafBlockAction findingId={origin.latestAlertId} ip={origin.origin} />
      )}
      {origin.expected ? (
        <p className="text-xs text-muted-foreground">
          Já é uma fonte confiável em vigor (em Contas cloud, Ataques web).
        </p>
      ) : (
        canExpect && <ExpectForm origin={origin} />
      )}
    </div>
  );
}
