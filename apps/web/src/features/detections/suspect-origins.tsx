import { useQueryClient } from '@tanstack/react-query';
import {
  type Permission,
  WEB_SUSPECT_FOCUSES,
  type WebSuspectFocus,
  type WebSuspectGrouping,
  type WebSuspectOrigin,
  type WebSuspectOrigins,
  type WebTrafficWindow,
  type WebTrustedKind,
} from '@verax/shared';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';
import { Link } from 'react-router';
import { countryName } from '@/components/security/world-map-model';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { Notice, Tag } from '@/components/ui/status';
import { SelectInput } from '@/features/admin/admin-ui';
import { useMe } from '@/features/session/session';
import { WafBlockAction } from '@/features/waf-blocks/waf-block-button';
import { useCreateTrusted } from '@/features/web-attacks/web-logs-api';
import { WEB_TRUSTED_KIND_TEXTS } from '@/features/web-attacks/web-logs-labels';
import { cn } from '@/lib/cn';
import { errorMessage } from '@/lib/errors';
import { formatCount, formatDate, formatMinute, plural } from '@/lib/format';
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

/** Quem pode ser marcado como esperado: o proxy não cala nada, e não é o que se quer aqui. */
const EXPECTED_KINDS = [
  'pentest',
  'monitor',
  'office',
  'partner',
] as const satisfies readonly WebTrustedKind[];
const VALIDITY_DAYS = [7, 30, 90] as const;

/**
 * O que a fonte confiável cala (`weblogs/rules.ts`, `SUPPRESSIBLE_RULES`, e as regras por cliente por endereço) e o que
 * continua. Vale para a faixa inteira.
 */
const SILENCED_TEXT =
  'Deixam de abrir os alertas de ferramenta de ataque, sondagem de caminhos, enumeração de rotas e força bruta de um endereço, e as regras próprias por endereço. Continuam aparecendo o caminho sensível respondido com conteúdo, o login que deu certo depois de falhas e a força bruta distribuída.';
/** A faixa que a marcação cobre: o endereço, ou a rede inteira. */
const RANGE_TEXTS: Readonly<Record<WebSuspectOrigin['kind'], string>> = {
  ipv4: ', só para este endereço',
  ipv4_24: ', para a rede /24 inteira (256 endereços, não só os que aparecem aqui)',
  ipv6_64: ', para a rede /64 inteira do IPv6',
};
const DAY_MS = 24 * 60 * 60 * 1000;

/** Um país, ou a origem desconhecida (`ZZ`). */
const placeName = (country: string): string =>
  country === 'ZZ' ? 'origem desconhecida' : countryName(country);

/** O que vai na busca da lista de alertas: o endereço, o começo da rede /24 ou o começo do /64. */
function searchOf(origin: WebSuspectOrigin): string {
  if (origin.kind === 'ipv4') return origin.origin;
  if (origin.kind === 'ipv4_24') return origin.origin.replace(/0\/24$/, '');
  return origin.origin.replace(/::\/64$/, '').replace(/\/64$/, '');
}

/** A faixa da fonte confiável: o endereço sozinho (/32) ou a própria rede. */
const cidrOf = (origin: WebSuspectOrigin): string =>
  origin.kind === 'ipv4' ? `${origin.origin}/32` : origin.origin;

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
    <div role="group" aria-label={label} className="inline-flex flex-wrap rounded-field border p-0.5">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          className={cn(
            'rounded px-2.5 py-1 text-xs text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring',
            value === option.value && 'bg-foreground/10 font-medium text-foreground',
          )}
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
            <OriginItem origin={origin} canExpect={can('cloud_accounts:write')} />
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

function OriginItem({ origin, canExpect }: { origin: WebSuspectOrigin; canExpect: boolean }) {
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
          <Actions origin={origin} canExpect={canExpect} />
        </div>
      )}
    </div>
  );
}

function Actions({ origin, canExpect }: { origin: WebSuspectOrigin; canExpect: boolean }) {
  const search = new URLSearchParams({
    [DETECTION_PARAMS.view]: 'alertas',
    [DETECTION_PARAMS.q]: searchOf(origin),
  });
  return (
    <div className="space-y-3">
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
        <p className="text-xs text-muted-foreground">
          O bloqueio no WAF é por endereço: agrupe por endereço para bloquear um deles.
        </p>
      ) : origin.latestAlertId === null ? (
        <p className="text-xs text-muted-foreground">
          {origin.alerts === 0
            ? 'Nenhum alerta deste endereço no período.'
            : 'Nenhum dos alertas deste endereço no período é dos logs do balanceador.'}{' '}
          O bloqueio no WAF sai de um alerta do balanceador, com as travas e a aprovação.
        </p>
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

/** "Marcar como esperado": uma fonte confiável com o endereço (ou a rede), o tipo, o motivo e a validade. */
function ExpectForm({ origin }: { origin: WebSuspectOrigin }) {
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<(typeof EXPECTED_KINDS)[number]>('pentest');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState<(typeof VALIDITY_DAYS)[number]>(30);
  const [error, setError] = useState<string | null>(null);
  const create = useCreateTrusted();
  const client = useQueryClient();
  if (create.isSuccess) {
    return (
      <p role="status" className="text-sm">
        Marcado como esperado até {formatDate(create.data.expiresAt)}. {SILENCED_TEXT}
      </p>
    );
  }
  if (!open) {
    return (
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
        Marcar como esperado
      </Button>
    );
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const text = reason.trim();
    if (text === '') {
      setError('Diga por que esta origem é esperada.');
      return;
    }
    setError(null);
    create.mutate(
      {
        sourceId: null,
        cidr: cidrOf(origin),
        kind,
        reason: text,
        expiresAt: new Date(Date.now() + days * DAY_MS).toISOString(),
      },
      { onSuccess: () => void client.invalidateQueries({ queryKey: ['web-traffic-origins'] }) },
    );
  };
  return (
    <form onSubmit={submit} className="space-y-2 rounded-field border p-3" noValidate>
      <p className="text-sm font-medium">Marcar {origin.origin} como esperado</p>
      <p className="text-xs text-muted-foreground">
        Vira uma fonte confiável de todos os balanceadores{RANGE_TEXTS[origin.kind]}. {SILENCED_TEXT}
      </p>
      <div className="grid gap-2 sm:grid-cols-2">
        <SelectInput
          label="O que é"
          value={kind}
          onChange={(event) => setKind(event.target.value as (typeof EXPECTED_KINDS)[number])}
          options={EXPECTED_KINDS.map((value) => ({ value, label: WEB_TRUSTED_KIND_TEXTS[value].label }))}
        />
        <SelectInput
          label="Por quanto tempo"
          value={String(days)}
          onChange={(event) => setDays(Number(event.target.value) as (typeof VALIDITY_DAYS)[number])}
          options={VALIDITY_DAYS.map((value) => ({ value: String(value), label: `${value} dias` }))}
        />
      </div>
      <Field
        label="Motivo"
        value={reason}
        maxLength={200}
        onChange={(event) => setReason(event.target.value)}
        error={error ?? undefined}
        hint="Por exemplo: teste de invasão contratado, de 01/12 a 15/12."
      />
      {create.isError && <p className="text-xs text-critical-text">{errorMessage(create.error)}</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={create.isPending}>
          {create.isPending ? 'Marcando…' : 'Marcar como esperado'}
        </Button>
        <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>
          Cancelar
        </Button>
      </div>
    </form>
  );
}
