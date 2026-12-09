import {
  type DetectionTuning,
  LOGIN_TUNING_GROUPS,
  LOGIN_TUNING_NOTES,
  LOGIN_TUNING_RULES,
  type LoginTuning,
  type LoginTuningGroup,
  loginTuningEffects,
  loginTuningSchema,
  type TuningParam,
  visitorHeaderSchema,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { type Tone, ToneBadge } from '@/components/ui/status';
import { FormError } from '@/features/admin/admin-ui';
import { fieldErrors } from '@/features/admin/forms';
import { formatRelative } from '@/lib/format';
import { useDetectionTuningWafSignal, useWriteDetectionTuning } from './detection-rules-api';

/**
 * Os parâmetros de um caso de uso do padrão neste cliente (os "multiplicadores", `@verax/shared` `detection-tuning.ts`): o
 * resumo só para ler (o detalhe do caso de uso e a lista dos ajustados) e o formulário do "Implementar", com a frase do
 * efeito ao lado de cada regra, mudando com os números.
 */

/** A situação do ajuste, para o selo. */
function tuningState(item: DetectionTuning): { tone: Tone; label: string } {
  if (item.tuning === null) return { tone: 'idle', label: 'Padrão da Verax' };
  if (!item.tuning.enabled) return { tone: 'idle', label: 'Ajuste desligado: vale o padrão' };
  return { tone: 'ok', label: 'Ajustado neste cliente' };
}

/** O que vale agora, regra a regra, numa frase cada. */
export function TuningSummary({ item }: { item: DetectionTuning }) {
  const effects = loginTuningEffects(item.effective);
  const state = tuningState(item);
  const header = useDetectionTuningWafSignal(item.scenarioId, true).data?.effectiveVisitorHeader ?? null;
  return (
    <div className="space-y-2">
      <ToneBadge tone={state.tone}>{state.label}</ToneBadge>
      <ul className="space-y-2">
        {LOGIN_TUNING_GROUPS.map((group) => (
          <li key={group}>
            <span className="font-medium">{LOGIN_TUNING_RULES[group].title}.</span> {effects[group]}
          </li>
        ))}
        {header !== null && (
          <li>
            <span className="font-medium">Cabeçalho do visitante.</span> <code>{header}</code>
          </li>
        )}
      </ul>
    </div>
  );
}

/** O que o campo do cabeçalho diz, com o log do WAF lido ou não. */
const headerHint = (wafOn: boolean): string =>
  `Opcional. Com o log do WAF lido, as falhas seguidas de sucesso só alertam se os logins vierem sem ele ou com impressão TLS de ferramenta. Vazio: só a impressão TLS conta.${wafOn ? '' : ' O log do WAF deste cliente ainda não é lido: alertam como antes.'}`;

type Draft = Record<LoginTuningGroup, Record<string, string>>;

const paramsOf = (group: LoginTuningGroup): [string, TuningParam][] =>
  Object.entries<TuningParam>(LOGIN_TUNING_RULES[group].params);

function draftOf(values: LoginTuning): Draft {
  const draft = {} as Draft;
  for (const group of LOGIN_TUNING_GROUPS) {
    draft[group] = Object.fromEntries(
      Object.entries(values[group]).map(([key, value]) => [key, String(value)]),
    );
  }
  return draft;
}

/** O que o formulário tem, como números (o campo vazio vira 0 e cai no mínimo). */
function valuesOf(draft: Draft): Record<LoginTuningGroup, Record<string, number>> {
  const values = {} as Record<LoginTuningGroup, Record<string, number>>;
  for (const group of LOGIN_TUNING_GROUPS) {
    values[group] = Object.fromEntries(
      paramsOf(group).map(([key]) => [key, Number(draft[group][key] ?? '')]),
    );
  }
  return values;
}

const hintOf = (param: TuningParam): string =>
  `De ${param.min} a ${param.max}${param.step > 1 ? `, de ${param.step} em ${param.step}` : ''}. Padrão: ${param.default}.`;

/**
 * O formulário do caso de uso: os números de cada regra, com o padrão preenchido na primeira vez. "Implementar" grava e
 * liga; depois, "Salvar" muda, "Desligar ajuste" volta ao padrão no motor sem perder os números, e "Voltar ao padrão" só
 * preenche os números do padrão (grava ao salvar).
 */
export function TuningForm({
  item,
  initial,
  onDone,
}: {
  item: DetectionTuning;
  /** Os números já preenchidos (a proposta da IA); sem eles, os gravados ou o padrão. */
  initial?: LoginTuning | undefined;
  onDone: () => void;
}) {
  const write = useWriteDetectionTuning(item.scenarioId);
  // O servidor de antes (null) não tem o cabeçalho: o campo não aparece e não vai no pedido.
  const signal = useDetectionTuningWafSignal(item.scenarioId, true).data ?? null;
  const { tuning } = item;
  const [draft, setDraft] = useState<Draft>(() => draftOf(initial ?? tuning?.values ?? item.defaults));
  const [header, setHeader] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const parsed = loginTuningSchema.safeParse(valuesOf(draft));
  const effects = parsed.success ? loginTuningEffects(parsed.data) : null;
  const headerValue = header ?? signal?.visitorHeader ?? '';

  const save = (enabled: boolean) => {
    const typed = headerValue.trim().toLowerCase();
    const visitor = typed === '' ? null : visitorHeaderSchema.safeParse(typed);
    const headerError = visitor !== null && !visitor.success ? visitor.error.issues[0]?.message : undefined;
    if (!parsed.success || headerError !== undefined) {
      setErrors({
        ...(parsed.success ? {} : fieldErrors(parsed.error)),
        ...(headerError !== undefined && { visitorHeader: headerError }),
      });
      return;
    }
    setErrors({});
    write.mutate(
      {
        values: parsed.data,
        enabled,
        ...(signal !== null && { visitorHeader: visitor?.success === true ? visitor.data : null }),
      },
      { onSuccess: onDone },
    );
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    save(tuning?.enabled ?? true);
  };
  const change = (group: LoginTuningGroup, key: string, value: string) =>
    setDraft({ ...draft, [group]: { ...draft[group], [key]: value } });

  return (
    <form onSubmit={submit} noValidate className="space-y-5 text-sm">
      {!item.sourceOn && (
        <p className="text-muted-foreground">
          Os logs do balanceador ainda não chegam deste cliente: o ajuste vale quando chegarem.
        </p>
      )}
      {LOGIN_TUNING_GROUPS.map((group) => (
        <fieldset key={group} className="space-y-2">
          <legend className="font-medium">{LOGIN_TUNING_RULES[group].title}</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            {paramsOf(group).map(([key, param]) => (
              <Field
                key={key}
                label={param.label}
                type="number"
                inputMode="numeric"
                min={param.min}
                max={param.max}
                step={param.step}
                hint={hintOf(param)}
                value={draft[group][key] ?? ''}
                onChange={(event) => change(group, key, event.target.value)}
                error={errors[`${group}.${key}`]}
              />
            ))}
          </div>
          <p className="text-muted-foreground" aria-live="polite">
            {effects?.[group] ?? 'Confira os números acima.'}
          </p>
          {group === 'failuresThenSuccess' && signal !== null && (
            <Field
              label="Cabeçalho do visitante"
              placeholder="nome-do-cabecalho"
              autoComplete="off"
              spellCheck={false}
              maxLength={64}
              hint={headerHint(signal.wafOn)}
              value={headerValue}
              onChange={(event) => setHeader(event.target.value)}
              error={errors['visitorHeader']}
            />
          )}
        </fieldset>
      ))}
      <ul className="list-disc space-y-1 pl-5 text-xs text-muted-foreground">
        {LOGIN_TUNING_NOTES.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
      <FormError error={write.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={write.isPending}>
          {tuning === null ? 'Implementar' : 'Salvar'}
        </Button>
        {tuning !== null && (
          <Button
            type="button"
            variant="secondary"
            disabled={write.isPending}
            onClick={() => save(!tuning.enabled)}
          >
            {tuning.enabled ? 'Desligar ajuste' : 'Ligar ajuste'}
          </Button>
        )}
        <Button type="button" variant="ghost" onClick={() => setDraft(draftOf(item.defaults))}>
          Voltar ao padrão
        </Button>
      </div>
      {tuning !== null && (
        <p className="text-xs text-muted-foreground">
          Implementado {formatRelative(tuning.createdAt)}; última mudança {formatRelative(tuning.updatedAt)}.
        </p>
      )}
    </form>
  );
}
