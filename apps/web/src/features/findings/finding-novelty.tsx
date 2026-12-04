import type { NoveltyKind } from '@verax/shared';
import { Sparkles } from 'lucide-react';

/** O que é novo para o cliente, como a pessoa lê (o histórico dele, `GET /v1/findings/:id/assessment`). */
const NOVELTY_LABELS: Readonly<Record<NoveltyKind, string>> = {
  country: 'país do login',
  network: 'rede (ASN) do login',
  user: 'usuário agindo de IP externo',
  agent: 'User-Agent na rota de login',
};

/**
 * "Novo para este cliente" (03/12/2026, o histórico do cliente): o que o alerta tem que nunca tinha aparecido nos alertas
 * dele. O porquê de cada um está nos motivos da severidade, logo abaixo.
 */
export function FindingNovelty({ kinds }: { kinds: readonly NoveltyKind[] }) {
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <Sparkles aria-hidden className="size-4 shrink-0 text-muted-foreground" />
      <span className="font-medium">Novo para este cliente:</span>{' '}
      <span>{kinds.map((kind) => NOVELTY_LABELS[kind]).join(', ')}</span>
    </p>
  );
}
