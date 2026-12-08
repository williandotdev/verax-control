import { useQueryClient } from '@tanstack/react-query';
import type { WebSuspectOrigin, WebTrustedKind } from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { SelectInput } from '@/features/admin/admin-ui';
import { useCreateTrusted } from '@/features/web-attacks/web-logs-api';
import { WEB_TRUSTED_KIND_TEXTS } from '@/features/web-attacks/web-logs-labels';
import { errorMessage } from '@/lib/errors';
import { formatDate } from '@/lib/format';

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

/** O que a marcação precisa da origem: o endereço (ou a rede) e o tipo. */
type ExpectTarget = Pick<WebSuspectOrigin, 'origin' | 'kind'>;

/** A faixa da fonte confiável: o endereço sozinho (/32) ou a própria rede. */
const cidrOf = (origin: ExpectTarget): string =>
  origin.kind === 'ipv4' ? `${origin.origin}/32` : origin.origin;

/**
 * "Marcar como esperado": uma fonte confiável com o endereço (ou a rede), o tipo, o motivo e a validade. Também no detalhe
 * de um endereço do balanceador (`alb-reports/address-detail-sheet.tsx`), com o rótulo de lá.
 */
export function ExpectForm({
  origin,
  label = 'Marcar como esperado',
}: {
  origin: ExpectTarget;
  label?: string;
}) {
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
        {label}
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
      {
        onSuccess: () => {
          void client.invalidateQueries({ queryKey: ['web-traffic-origins'] });
          void client.invalidateQueries({ queryKey: ['alb-addresses'] });
        },
      },
    );
  };
  return (
    <form onSubmit={submit} className="space-y-2 rounded-field border p-3" noValidate>
      <p className="text-sm font-medium">
        {label}: {origin.origin}
      </p>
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
          {create.isPending ? 'Marcando…' : label}
        </Button>
        <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>
          Cancelar
        </Button>
      </div>
    </form>
  );
}
