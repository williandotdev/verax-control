import {
  GUIDANCE_BUSINESS_HOURS,
  GUIDANCE_NOTE_MAX,
  type GuidanceState,
  guidanceStatusOf,
  type IncidentGuidance,
} from '@verax/shared';
import { AlarmClock, CircleAlert, CircleCheck, Clock, type LucideIcon, OctagonAlert } from 'lucide-react';
import { type FormEvent, useId, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Explainer } from '@/components/ui/explainer';
import { Textarea } from '@/components/ui/field';
import { SEVERITY_STYLES } from '@/design/severity';
import { guidanceLabel, useMinuteClock } from '@/features/incidents/guidance-format';
import { useIncidentGuidance, useRegisterGuidance } from '@/features/incidents/incidents-api';
import { cn } from '@/lib/cn';
import { errorMessage } from '@/lib/errors';
import { formatMinute } from '@/lib/format';

/**
 * Prazo de orientação do incidente crítico (08/12/2026; regra em `@verax/shared`, `incident-guidance.ts`): o selo da
 * lista, a seção do detalhe e "Registrar orientação" (só a equipe da Verax). O tempo é sempre em horas úteis.
 */

interface StateStyle {
  icon: LucideIcon;
  /** Fundo e borda do selo (os tokens da severidade); `null`: neutro. */
  surface: string | null;
  tone: string;
}

const STATE_STYLES: Readonly<Record<GuidanceState, StateStyle>> = {
  pending: { icon: Clock, surface: null, tone: 'text-muted-foreground' },
  due_soon: { icon: AlarmClock, surface: SEVERITY_STYLES.high.surface, tone: SEVERITY_STYLES.high.tone },
  overdue: {
    icon: OctagonAlert,
    surface: SEVERITY_STYLES.critical.surface,
    tone: SEVERITY_STYLES.critical.tone,
  },
  met: { icon: CircleCheck, surface: SEVERITY_STYLES.ok.surface, tone: SEVERITY_STYLES.ok.tone },
  late: { icon: CircleAlert, surface: SEVERITY_STYLES.medium.surface, tone: SEVERITY_STYLES.medium.tone },
};

/** O selo do prazo: ícone, rótulo e a cor de reforço (a cor nunca decide sozinha). */
export function GuidanceBadge({
  guidance,
  now,
  className,
}: {
  guidance: IncidentGuidance;
  now: Date;
  className?: string;
}) {
  const { state } = guidanceStatusOf(guidance, now);
  const { icon: Icon, surface, tone } = STATE_STYLES[state];
  return (
    <span
      data-guidance={state}
      className={cn(
        'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium text-foreground',
        surface,
        className,
      )}
    >
      <Icon aria-hidden className={cn('size-3.5 shrink-0', tone)} />
      {guidanceLabel(guidance, now)}
    </span>
  );
}

/**
 * A seção "Orientação" do detalhe do incidente com prazo: até quando, quanto falta (ou o atraso), a orientação registrada
 * e, para a equipe da Verax enquanto ela não existe, "Registrar orientação".
 */
export function GuidanceSection({ incidentId, canGuide }: { incidentId: string; canGuide: boolean }) {
  const now = useMinuteClock();
  const query = useIncidentGuidance([incidentId]);
  const guidance = query.data?.get(incidentId);
  // Sem prazo (nunca ficou crítico), ainda carregando ou num nó de antes: a seção não aparece.
  if (!guidance) return null;
  const done = guidance.doneAt !== null;
  return (
    <section
      aria-labelledby="incidente-orientacao"
      data-tour="incidente-orientacao"
      className="space-y-2 rounded-md border p-3"
    >
      <h3 id="incidente-orientacao" className="text-sm font-semibold">
        Orientação até {formatMinute(guidance.dueAt)}
      </h3>
      <GuidanceBadge guidance={guidance} now={now} />
      {done ? (
        <div className="space-y-1">
          <p className="whitespace-pre-line break-words text-sm">{guidance.note}</p>
          <p className="text-xs text-muted-foreground">
            {guidance.by ? `${guidance.by.name}, ` : ''}
            {formatMinute(guidance.doneAt ?? '')}
          </p>
        </div>
      ) : canGuide ? (
        <GuidanceForm incidentId={incidentId} />
      ) : (
        <p className="text-sm text-muted-foreground">Aguardando a orientação da equipe Verax.</p>
      )}
      <Explainer about="Prazo de orientação">
        <p>
          Em incidente crítico, a equipe Verax orienta o cliente em até {GUIDANCE_BUSINESS_HOURS} horas úteis.
          O prazo começa quando o incidente fica crítico e para quando a orientação é registrada aqui.
        </p>
        <p>
          Horas úteis: de segunda a sexta, das 9h às 18h no horário de Brasília, fora os feriados nacionais.
        </p>
      </Explainer>
    </section>
  );
}

function GuidanceForm({ incidentId }: { incidentId: string }) {
  const id = useId();
  const [note, setNote] = useState('');
  const register = useRegisterGuidance(incidentId);
  const empty = note.trim().length === 0;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (empty) return;
    register.mutate(note.trim());
  };
  return (
    <form onSubmit={submit} className="space-y-2">
      <label htmlFor={id} className="text-sm font-medium">
        Orientação ao cliente
      </label>
      <Textarea
        id={id}
        value={note}
        maxLength={GUIDANCE_NOTE_MAX}
        rows={3}
        onChange={(event) => setNote(event.target.value)}
        aria-invalid={register.error ? true : undefined}
      />
      <Button type="submit" size="sm" className="max-sm:min-h-11" disabled={empty || register.isPending}>
        Registrar orientação
      </Button>
      {register.error && (
        <p role="alert" className="text-sm text-critical-text">
          {errorMessage(register.error)}
        </p>
      )}
    </form>
  );
}
