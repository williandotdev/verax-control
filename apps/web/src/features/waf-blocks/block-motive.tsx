import type { WafBlockEntry } from '@verax/shared';
import { Link } from 'react-router';
import { countryName } from '@/components/security/world-map-model';
import { Tag } from '@/components/ui/status';
import { IP_NETWORK_LABELS } from '@/features/findings/ip-network-labels';
import { formatCount, formatRelative, formatTimestamp } from '@/lib/format';
import { WAF_ORIGIN_LABELS } from './labels';

/**
 * As colunas do motivo de cada bloqueio na tela Bloqueios (10/12/2026). O que o nó não manda (o de antes, a faixa, a
 * impressão digital) fica como traço ou some: nada é inventado aqui. O nome da operadora e o da cidade vêm de bases
 * públicas: texto, nunca HTML nem link.
 */

const DASH = <span className="text-muted-foreground">—</span>;

/** Cidade e estado em cima; o país embaixo. */
export function BlockLocation({ row }: { row: WafBlockEntry }) {
  const location = row.location;
  if (!location || (location.country === null && location.state === null && location.city === null)) {
    return DASH;
  }
  const place = [location.city, location.state].filter(Boolean).join(', ');
  const country = location.country === null ? null : countryName(location.country);
  return (
    <span className="block min-w-[8rem]">
      {place && <span className="block">{place}</span>}
      {country && <span className={place ? 'block text-xs text-muted-foreground' : 'block'}>{country}</span>}
    </span>
  );
}

/** A operadora (com o ASN) e o tipo de rede. */
export function BlockOperator({ row }: { row: WafBlockEntry }) {
  const location = row.location;
  if (!location || (location.asn === null && location.org === null)) return DASH;
  return (
    <span className="block min-w-[8rem] break-words">
      <span className="block">{location.org ?? `AS${location.asn}`}</span>
      <span className="block text-xs text-muted-foreground">
        {[
          location.org !== null && location.asn !== null ? `AS${location.asn}` : null,
          location.network !== null && location.network !== 'unknown'
            ? IP_NETWORK_LABELS[location.network]
            : null,
        ]
          .filter(Boolean)
          .join(' · ')}
      </span>
    </span>
  );
}

/** "1.240 barradas em 7 dias", com "pelo menos" quando alguma janela não foi contada, e as regras que barraram. */
function blockedLine(row: WafBlockEntry): string | null {
  const blocked = row.blocked;
  if (!blocked) return null;
  if (blocked.requests === 0) {
    return blocked.complete ? 'Nenhuma requisição barrada em 7 dias' : 'Nenhuma barrada contada em 7 dias';
  }
  const total = `${blocked.complete ? '' : 'pelo menos '}${formatCount(blocked.requests)} ${
    blocked.requests === 1 ? 'barrada' : 'barradas'
  } em 7 dias`;
  const rules = blocked.rules.map((rule) => rule.rule).join(', ');
  const text = rules ? `${total} · ${rules}` : total;
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** O motivo: a lista e a regra, o último alerta da Verax (com o link) e as barradas pelo log do WAF. */
export function BlockMotive({ row }: { row: WafBlockEntry }) {
  const blocked = blockedLine(row);
  const alert = row.lastAlert;
  return (
    <span className="block min-w-[12rem] space-y-0.5">
      <span className="block">
        <span className="font-medium">{row.listName}</span> <Tag>{WAF_ORIGIN_LABELS[row.origin]}</Tag>
      </span>
      {row.usedBy.length > 0 && (
        <span className="block text-xs text-muted-foreground">{row.usedBy.join(', ')}</span>
      )}
      {alert && (
        <span className="block text-xs">
          <Link
            className="underline"
            to={`/?alerta=${encodeURIComponent(alert.findingId)}`}
            title={`${alert.title} (${formatTimestamp(alert.occurredAt)})`}
          >
            Alerta {alert.ruleId}
          </Link>{' '}
          <span className="text-muted-foreground">
            <time dateTime={alert.occurredAt}>{formatRelative(alert.occurredAt)}</time>
          </span>
        </span>
      )}
      {blocked && (
        <span
          className="block text-xs text-muted-foreground"
          title={
            row.blocked?.complete === false
              ? 'Alguma janela do período não foi contada (o teto do dia ou uma falha): o total é piso.'
              : undefined
          }
        >
          {blocked}
        </span>
      )}
    </span>
  );
}

/** O crédito que a licença da base de cidades (CC BY 4.0) pede em toda página que mostra a cidade ou o estado. */
export function DbIpCredit() {
  return (
    <a className="underline" href="https://db-ip.com" target="_blank" rel="noopener noreferrer">
      IP Geolocation by DB-IP
    </a>
  );
}
