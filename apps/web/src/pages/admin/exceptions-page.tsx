import {
  ALERT_EXCEPTION_FIELDS,
  type AlertException,
  alertExceptionCreateSchema,
  type AlertExceptionField,
  alertExceptionUpdateSchema,
  type ExceptionOpenResolution,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import { ToneBadge } from '@/components/ui/status';
import {
  ADMIN_PAGE_SIZE,
  useCreateException,
  useDeleteException,
  useExceptionList,
  useExceptionRuleTitles,
  useUpdateException,
} from '@/features/admin/admin-api';
import { AdminShell, ConfirmButton, FormError, SelectInput, TextAreaField } from '@/features/admin/admin-ui';
import { fieldErrors } from '@/features/admin/forms';
import { EXCEPTION_FIELD_LABELS } from '@/features/admin/labels';
import {
  useAlertExceptionOpenPreview,
  useInvalidateOpenAlerts,
} from '@/features/exception-open-alerts/open-alerts-api';
import { OpenAlertsPreview, OpenAlertsResult } from '@/features/exception-open-alerts/open-alerts-view';
import { useMe } from '@/features/session/session';
import { formatRelative, plural } from '@/lib/format';
import { pageSizeFrom, withPaging } from '@/lib/use-client-page';
import { ScopedExceptionsSection } from './scoped-exceptions-section';

const NEW = 'nova';
const FIELD_OPTIONS = ALERT_EXCEPTION_FIELDS.map((field) => ({
  value: field,
  label: EXCEPTION_FIELD_LABELS[field],
}));
const dayFormat = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short' });

/** Data do campo (AAAA-MM-DD) como o fim daquele dia, no fuso do navegador; vazio é sem validade. */
const endOfDay = (date: string): string | null => (date ? new Date(`${date}T23:59:59`).toISOString() : null);
const toDateInput = (iso: string | null): string => {
  if (!iso) return '';
  const date = new Date(iso);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
};

/** Exceções (T7.5): comportamentos esperados; os achados iguais entram como legítimos, sem pedir decisão. */
export function ExceptionsPage() {
  const { data: me } = useMe();
  const scope = me?.scopeTenantId ?? null;
  const canWrite = me?.permissions.includes('alert_exceptions:write') === true;
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  const pageSize = pageSizeFrom(params, ADMIN_PAGE_SIZE);
  const list = useExceptionList({ page, pageSize }, scope !== null);
  const open = params.get('excecao');
  const setOpen = (value: string | null) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      if (value) next.set('excecao', value);
      else next.delete('excecao');
      return next;
    });
  const selected = list.data?.items.find((item) => item.id === open) ?? null;
  const titles = useExceptionRuleTitles(list.data?.items.map((item) => item.ruleId) ?? []);

  const columns: Column<AlertException>[] = [
    {
      key: 'regra',
      card: 'title',
      header: 'Regra',
      cell: (row) => (
        <RuleName
          ruleId={row.ruleId}
          title={titles?.get(row.ruleId) ?? null}
          onOpen={() => setOpen(row.id)}
        />
      ),
    },
    {
      key: 'quando',
      header: 'Quando',
      cell: (row) => (
        <span>
          {EXCEPTION_FIELD_LABELS[row.field]}:{' '}
          <span className="break-all font-mono text-xs">{row.value}</span>
        </span>
      ),
    },
    { key: 'motivo', header: 'Motivo', className: 'min-w-64', cell: (row) => row.reason },
    {
      key: 'marcou',
      header: 'Já marcou',
      className: 'whitespace-nowrap',
      cell: (row) => (
        <span>
          {plural(row.matchedCount, 'alerta', 'alertas')}
          {row.lastMatchedAt && (
            <span className="block text-xs text-muted-foreground">
              último {formatRelative(row.lastMatchedAt)}
            </span>
          )}
        </span>
      ),
    },
    {
      key: 'validade',
      header: 'Validade',
      className: 'whitespace-nowrap',
      cell: (row) =>
        !row.expiresAt ? (
          'Sem validade'
        ) : row.active ? (
          `até ${dayFormat.format(new Date(row.expiresAt))}`
        ) : (
          // O estado nunca só pela cor: o selo com ícone (E-12).
          <ToneBadge tone="critical" className="whitespace-nowrap font-medium">
            Vencida em {dayFormat.format(new Date(row.expiresAt))}
          </ToneBadge>
        ),
    },
  ];

  return (
    <AdminShell
      title="Exceções"
      description="Comportamentos esperados do cliente. Um alerta da regra com o mesmo usuário, IP ou recurso entra como legítimo, sem pedir decisão."
      action={canWrite && <Button onClick={() => setOpen(NEW)}>Nova exceção</Button>}
    >
      <DataTable
        caption="Exceções de alerta do cliente"
        columns={columns}
        rows={list.data?.items}
        rowKey={(row) => row.id}
        page={page}
        pageSize={pageSize}
        total={list.data?.total ?? 0}
        onPageChange={(next) => setParams((previous) => withPaging(previous, { page: next }))}
        onPageSizeChange={(size) => setParams((previous) => withPaging(previous, { pageSize: size }))}
        loading={list.isPending}
        error={list.error}
        onRetry={() => void list.refetch()}
        emptyTitle="Nenhuma exceção"
        emptyDescription="Ao marcar um alerta como legítimo, o painel oferece criar a exceção."
      />
      <ScopedExceptionsSection scope={scope} role={me?.role ?? null} />
      <Sheet
        open={open === NEW || selected !== null}
        onOpenChange={(value) => {
          if (!value) setOpen(null);
        }}
        title={
          open === NEW
            ? 'Nova exceção'
            : `Exceção da regra ${selected?.ruleId ?? ''}${
                selected && titles?.get(selected.ruleId) ? `: ${titles.get(selected.ruleId) ?? ''}` : ''
              }`
        }
        description={selected ? `${EXCEPTION_FIELD_LABELS[selected.field]}: ${selected.value}` : undefined}
      >
        {open === NEW ? (
          <CreateException onDone={() => setOpen(null)} />
        ) : (
          selected && (
            <EditException
              key={selected.id}
              exception={selected}
              canWrite={canWrite}
              onDone={() => setOpen(null)}
            />
          )
        )}
      </Sheet>
    </AdminShell>
  );
}

/**
 * A regra da exceção na lista (E-09): o título dela (o do alerta mais recente da regra, texto vindo do log e mostrado
 * como texto) e, abaixo, o número, em letra menor. Sem o título (a regra não disparou nos últimos 180 dias, ou um nó de
 * antes), só o número, como antes.
 */
function RuleName({ ruleId, title, onOpen }: { ruleId: string; title: string | null; onOpen: () => void }) {
  return (
    <button type="button" className="min-h-11 text-left hover:underline md:min-h-0" onClick={onOpen}>
      {title === null ? (
        <span className="font-mono text-sm">{ruleId}</span>
      ) : (
        <>
          <span className="block text-sm font-medium">{title}</span>
          <span className="block font-mono text-xs text-muted-foreground">Regra {ruleId}</span>
        </>
      )}
    </button>
  );
}

/** A criação mexeu em algum alerta em aberto (ou parou no teto): vale mostrar o resultado antes de fechar. */
const touchedOpen = (open: ExceptionOpenResolution | undefined): boolean =>
  open !== undefined && (open.resolved > 0 || open.keptInIncident > 0 || open.more);

function CreateException({ onDone }: { onDone: () => void }) {
  const [values, setValues] = useState({
    ruleId: '',
    field: 'user' as AlertExceptionField,
    value: '',
    reason: '',
    expires: '',
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateException();
  const invalidateOpen = useInvalidateOpenAlerts();
  // A prévia dos alertas em aberto, quando o alvo já é válido.
  const target = alertExceptionCreateSchema.safeParse({
    ruleId: values.ruleId.trim(),
    field: values.field,
    value: values.value,
    reason: '-',
  });
  const preview = useAlertExceptionOpenPreview(
    target.success && !create.isSuccess
      ? { ruleId: target.data.ruleId, field: target.data.field, value: target.data.value }
      : null,
  );

  if (create.isSuccess && touchedOpen(create.data.openAlerts)) {
    return (
      <div className="space-y-4">
        <p className="text-sm font-medium">Exceção criada.</p>
        <OpenAlertsResult resolution={create.data.openAlerts} kind="alert" exceptionId={create.data.id} />
        <Button variant="secondary" onClick={onDone}>
          Concluir
        </Button>
      </div>
    );
  }

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input = alertExceptionCreateSchema.safeParse({
      ruleId: values.ruleId.trim(),
      field: values.field,
      value: values.value,
      reason: values.reason,
      expiresAt: endOfDay(values.expires),
    });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    create.mutate(input.data, {
      onSuccess: (created) => {
        invalidateOpen();
        // Sem alerta em aberto mexido (ou um nó de antes, sem a contagem): fecha como antes.
        if (!touchedOpen(created.openAlerts)) onDone();
      },
    });
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <p className="rounded-field border p-3 text-sm">
        O caminho mais fácil é criar a exceção a partir de um alerta ou de um caso, em Detecções: ali a regra,
        o campo e o valor já vêm preenchidos. Aqui, para quem já sabe o número da regra.
      </p>
      <Field
        label="Regra"
        hint="O número da regra, que aparece no detalhe do alerta (dos logs da AWS ou da auditoria da GCP)."
        inputMode="numeric"
        value={values.ruleId}
        onChange={(event) => setValues({ ...values, ruleId: event.target.value })}
        error={errors['ruleId']}
      />
      <SelectInput
        label="Comparar por"
        value={values.field}
        onChange={(event) => setValues({ ...values, field: event.target.value as AlertExceptionField })}
        options={FIELD_OPTIONS}
      />
      <Field
        label="Valor"
        hint={values.field === 'ip' ? 'Um IP ou uma faixa CIDR, como 203.0.113.0/24.' : undefined}
        value={values.value}
        onChange={(event) => setValues({ ...values, value: event.target.value })}
        error={errors['value']}
      />
      <TextAreaField
        label="Motivo (obrigatório)"
        value={values.reason}
        onChange={(event) => setValues({ ...values, reason: event.target.value })}
        error={errors['reason']}
        maxLength={500}
      />
      <Field
        label="Validade (opcional)"
        hint="Até um ano. Sem validade, a exceção vale até ser removida."
        type="date"
        value={values.expires}
        onChange={(event) => setValues({ ...values, expires: event.target.value })}
        error={errors['expiresAt']}
      />
      <div aria-live="polite">
        <OpenAlertsPreview preview={preview.data} />
      </div>
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>
        Criar exceção
      </Button>
    </form>
  );
}

function EditException({
  exception,
  canWrite,
  onDone,
}: {
  exception: AlertException;
  canWrite: boolean;
  onDone: () => void;
}) {
  const [reason, setReason] = useState(exception.reason);
  const [expires, setExpires] = useState(toDateInput(exception.expiresAt));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const update = useUpdateException(exception.id);
  const remove = useDeleteException(exception.id);
  const summary = `${plural(exception.matchedCount, 'alerta marcado', 'alertas marcados')} por esta exceção${
    exception.lastMatchedAt ? `, o último ${formatRelative(exception.lastMatchedAt)}` : ''
  }.`;

  if (!canWrite) {
    return (
      <div className="space-y-2 text-sm">
        <p>{exception.reason}</p>
        <p className="text-muted-foreground">{summary}</p>
      </div>
    );
  }

  const submit = (event: FormEvent) => {
    event.preventDefault();
    // Só manda a validade se ela mudou: reenviar a de antes bloquearia a exceção vencida (data no passado) e
    // estenderia até o fim do dia uma validade precisa definida pela API.
    const expiryChanged = expires !== toDateInput(exception.expiresAt);
    const input = alertExceptionUpdateSchema.safeParse({
      reason,
      ...(expiryChanged ? { expiresAt: endOfDay(expires) } : {}),
    });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    update.mutate(input.data, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <p className="text-sm text-muted-foreground">{summary}</p>
      <TextAreaField
        label="Motivo"
        value={reason}
        onChange={(event) => setReason(event.target.value)}
        error={errors['reason']}
        maxLength={500}
      />
      <Field
        label="Validade"
        hint="Deixe em branco para valer até ser removida."
        type="date"
        value={expires}
        onChange={(event) => setExpires(event.target.value)}
        error={errors['expiresAt']}
      />
      <FormError error={update.error ?? remove.error} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" disabled={update.isPending}>
          Salvar
        </Button>
        <ConfirmButton
          label="Remover exceção"
          confirmLabel="Confirmar remoção"
          busy={remove.isPending}
          onConfirm={() => remove.mutate(undefined, { onSuccess: onDone })}
        />
      </div>
    </form>
  );
}
