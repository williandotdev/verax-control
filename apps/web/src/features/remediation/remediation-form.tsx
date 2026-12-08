import {
  REMEDIATION_DESCRIPTION_MAX,
  REMEDIATION_PRIORITIES,
  REMEDIATION_TITLE_MAX,
  type RemediationAction,
  type RemediationOriginInput,
  type RemediationPriority,
} from '@verax/shared';
import { type FormEvent, useId, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field, Textarea } from '@/components/ui/field';
import { SelectField } from '@/components/ui/select-field';
import { Notice } from '@/components/ui/status';
import { errorMessage } from '@/lib/errors';
import { PRIORITY_LABELS } from './labels';
import { useCreateRemediationAction, useUpdateRemediationAction } from './remediation-api';

/** A data daqui a `days` dias (`AAAA-MM-DD`). */
function inDays(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

interface FormValues {
  title: string;
  description: string;
  priority: RemediationPriority;
  dueDate: string;
  targetMonth: string;
}

function Fields({ values, onChange }: { values: FormValues; onChange: (next: Partial<FormValues>) => void }) {
  const descriptionId = useId();
  return (
    <>
      <Field
        label="Título"
        required
        maxLength={REMEDIATION_TITLE_MAX}
        value={values.title}
        onChange={(event) => onChange({ title: event.target.value })}
      />
      <div className="space-y-1">
        <label htmlFor={descriptionId} className="text-sm font-medium">
          Descrição
        </label>
        <Textarea
          id={descriptionId}
          maxLength={REMEDIATION_DESCRIPTION_MAX}
          value={values.description}
          onChange={(event) => onChange({ description: event.target.value.replace(/\s*\n\s*/g, ' ') })}
        />
      </div>
      <SelectField
        label="Prioridade"
        value={values.priority}
        onChange={(value) => onChange({ priority: value as RemediationPriority })}
        options={REMEDIATION_PRIORITIES.map((value) => ({ value, label: PRIORITY_LABELS[value] }))}
      />
      <div className="grid gap-3 sm:grid-cols-2">
        <Field
          label="Prazo"
          type="date"
          required
          value={values.dueDate}
          onChange={(event) =>
            onChange({ dueDate: event.target.value, targetMonth: event.target.value.slice(0, 7) })
          }
        />
        <Field
          label="Mês do plano"
          type="month"
          required
          value={values.targetMonth}
          onChange={(event) => onChange({ targetMonth: event.target.value })}
        />
      </div>
    </>
  );
}

/**
 * "Criar correção" (só a Verax): o título, a descrição, a prioridade, o prazo e o mês do plano. A origem vem de quem
 * abriu (o achado da postura, o incidente) ou é manual.
 */
export function RemediationCreateForm({
  origin,
  defaultTitle = '',
  onDone,
}: {
  origin: RemediationOriginInput;
  defaultTitle?: string;
  onDone: (action: RemediationAction) => void;
}) {
  const create = useCreateRemediationAction();
  const due = inDays(30);
  const [values, setValues] = useState<FormValues>({
    title: defaultTitle.slice(0, REMEDIATION_TITLE_MAX),
    description: '',
    priority: 'high',
    dueDate: due,
    targetMonth: due.slice(0, 7),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate(
      {
        title: values.title,
        description: values.description,
        priority: values.priority,
        origin,
        dueDate: values.dueDate,
        targetMonth: values.targetMonth,
      },
      { onSuccess: onDone },
    );
  };
  return (
    <form className="space-y-3" onSubmit={submit}>
      <Fields values={values} onChange={(next) => setValues((previous) => ({ ...previous, ...next }))} />
      {create.isError && (
        <Notice tone="critical" role="alert">
          {errorMessage(create.error)}
        </Notice>
      )}
      <Button type="submit" disabled={create.isPending || values.title.trim() === ''}>
        {create.isPending ? 'Criando…' : 'Criar correção'}
      </Button>
    </form>
  );
}

/** O que a Verax planeja numa ação que já existe. */
export function RemediationEditForm({ action, onDone }: { action: RemediationAction; onDone: () => void }) {
  const update = useUpdateRemediationAction(action.id);
  const [values, setValues] = useState<FormValues>({
    title: action.title,
    description: action.description,
    priority: action.priority,
    dueDate: action.dueDate,
    targetMonth: action.targetMonth,
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    update.mutate(values, { onSuccess: onDone });
  };
  return (
    <form className="space-y-3" onSubmit={submit}>
      <Fields values={values} onChange={(next) => setValues((previous) => ({ ...previous, ...next }))} />
      {update.isError && (
        <Notice tone="critical" role="alert">
          {errorMessage(update.error)}
        </Notice>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={update.isPending || values.title.trim() === ''}>
          {update.isPending ? 'Salvando…' : 'Salvar'}
        </Button>
        <Button type="button" variant="ghost" onClick={onDone}>
          Voltar
        </Button>
      </div>
    </form>
  );
}
