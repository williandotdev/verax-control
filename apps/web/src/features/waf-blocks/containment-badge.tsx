import type { IpContainment, IpContainmentMatch } from '@verax/shared';
import { ShieldBan, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { WAF_ORIGIN_LABELS } from './labels';
import { useFindingContainment } from './waf-blocks-api';

function where(match: IpContainmentMatch): string {
  const list = match.listKind === 'ip_set' ? `lista ${match.listName}` : `regra ${match.listName}`;
  return `${list}, regra ${match.ruleName} da ${match.webAclName}`;
}

/** O que o selo diz de um IP: barrado (e desde quando), barrado mas liberado antes, ou numa lista de liberação. */
export function ContainmentBadges({ containment }: { containment: IpContainment }) {
  const active = containment.blocked.filter((match) => match.shadowedBy === null);
  const shadowed = containment.blocked.filter((match) => match.shadowedBy !== null);
  const [first] = active;
  if (first === undefined && shadowed.length === 0 && containment.allowed.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="selo-waf">
      {first !== undefined && (
        <Link
          to={`/bloqueios?q=${encodeURIComponent(containment.ip ?? '')}`}
          className="inline-flex items-center gap-1 rounded-full border border-ok/50 bg-ok/10 px-2 py-0.5 text-xs hover:underline"
          title={`${WAF_ORIGIN_LABELS[first.origin]}: ${where(first)}. Valor na lista: ${first.value}. ${formatTimestamp(first.since)}`}
        >
          <ShieldBan aria-hidden className="size-3.5" />
          IP já bloqueado no WAF ({first.listName}) desde {formatRelative(first.since)}
        </Link>
      )}
      {first === undefined && shadowed[0] !== undefined && (
        <span
          className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs"
          title={`A regra ${shadowed[0].shadowedBy} libera o IP antes da regra de bloqueio.`}
        >
          <ShieldCheck aria-hidden className="size-3.5" />
          Na lista {shadowed[0].listName}, mas liberado antes pela regra {shadowed[0].shadowedBy}
        </span>
      )}
      {containment.allowed.map((match) => (
        <span
          key={`${match.listName}-${match.ruleName}`}
          className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs"
          title={`${where(match)}. Valor na lista: ${match.value}.`}
        >
          <ShieldCheck aria-hidden className="size-3.5" />
          IP numa lista de liberação do WAF ({match.listName})
        </span>
      ))}
    </div>
  );
}

/** O selo do detalhe do alerta: busca o estado do IP de origem no WAF do cliente. */
export function FindingContainmentBadge({ findingId, ip }: { findingId: string; ip: string | null }) {
  const containment = useFindingContainment(findingId, ip !== null);
  if (ip === null || containment.data === null || containment.data === undefined) return null;
  return <ContainmentBadges containment={containment.data} />;
}
