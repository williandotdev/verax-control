import type { FindingDetail, IpNetworkType, IpReputation, IpReputationList } from '@verax/shared';
import { Users } from 'lucide-react';
import { useId } from 'react';
import { formatDate } from '@/lib/format';
import { useFindingAssessment } from './findings-api';

/**
 * A reputação do IP de origem do alerta (03/12/2026): as listas públicas em que ele aparece, o sistema autônomo e a operadora,
 * o tipo de rede e o aviso de IP possivelmente compartilhado (CGNAT). Vem da avaliação do alerta, calculada no nó com listas
 * embutidas na versão (nenhum endereço sai dele). Sem IP, sem nada a dizer ou num nó de antes, não aparece.
 *
 * O nome da operadora vem do registro do ASN: é mostrado como texto, nunca como HTML nem como link.
 */

const IP_LIST_LABELS: Readonly<Record<IpReputationList, { label: string; detail: string }>> = {
  spamhaus_drop: {
    label: 'Spamhaus DROP',
    detail: 'redes sequestradas ou de operadores criminosos',
  },
  tor_exit: { label: 'Saída do Tor', detail: 'quem está atrás do endereço não se identifica' },
};

const IP_NETWORK_LABELS: Readonly<Record<IpNetworkType, string>> = {
  hosting: 'Nuvem ou hospedagem',
  residential: 'Provedor residencial',
  mobile: 'Operadora móvel',
  unknown: 'Não identificado',
};

function operator(reputation: IpReputation): string | null {
  if (reputation.asn === null) return null;
  return reputation.org === null ? `AS${reputation.asn}` : `AS${reputation.asn} · ${reputation.org}`;
}

export function IpReputationFacts({ reputation }: { reputation: IpReputation }) {
  const network = operator(reputation);
  return (
    <div className="space-y-2">
      <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-4 gap-y-1 text-sm">
        {network !== null && (
          <>
            <dt className="text-muted-foreground">Rede</dt>
            <dd className="break-words font-medium">{network}</dd>
          </>
        )}
        <dt className="text-muted-foreground">Tipo de rede</dt>
        <dd className="font-medium">{IP_NETWORK_LABELS[reputation.network]}</dd>
        <dt className="text-muted-foreground">Listas</dt>
        <dd>
          {reputation.lists.length === 0 ? (
            <span className="font-medium">Em nenhuma lista pública</span>
          ) : (
            <ul className="space-y-0.5">
              {reputation.lists.map((list) => (
                <li key={list}>
                  <span className="font-medium">{IP_LIST_LABELS[list].label}</span>
                  <span className="text-muted-foreground">: {IP_LIST_LABELS[list].detail}</span>
                </li>
              ))}
            </ul>
          )}
        </dd>
      </dl>
      {reputation.sharedIpPossible && (
        <p className="flex items-start gap-2 rounded-md border bg-foreground/[0.03] p-2 text-sm">
          <Users aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
          <span>
            <span className="font-medium">Possível IP compartilhado (CGNAT).</span> O mesmo endereço pode ser
            de muitas pessoas ao mesmo tempo: bloqueá-lo pode atingir quem não tem nada com o alerta.
          </span>
        </p>
      )}
      <p className="text-xs text-muted-foreground">
        Listas de {formatDate(reputation.asOf)}, consultadas no próprio servidor (nenhum endereço sai dele).
        Fontes: Spamhaus DROP (The Spamhaus Project), Tor Project e ip-location-db.
      </p>
    </div>
  );
}

export function FindingReputationSection({ finding }: { finding: FindingDetail }) {
  const { data } = useFindingAssessment(finding.id);
  const titleId = useId();
  const reputation = data?.reputation;
  if (finding.actor.ip === null || reputation === undefined) return null;
  return (
    <section aria-labelledby={titleId} className="space-y-1.5">
      <h3 id={titleId} className="text-sm font-semibold">
        Reputação do IP de origem
      </h3>
      <IpReputationFacts reputation={reputation} />
    </section>
  );
}
