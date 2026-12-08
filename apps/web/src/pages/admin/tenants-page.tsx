import {
  TEMPORARY_PASSWORD_HOURS,
  type TenantSummary,
  tenantCreateSchema,
  tenantUpdateSchema,
} from '@verax/shared';
import { type FormEvent, useState } from 'react';
import { useSearchParams } from 'react-router';
import { type Column, DataTable } from '@/components/data-table';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { Sheet } from '@/components/ui/sheet';
import {
  ADMIN_PAGE_SIZE,
  useCreateTenant,
  useTenant,
  useTenantList,
  useUpdateTenant,
} from '@/features/admin/admin-api';
import { AdminShell, FormError } from '@/features/admin/admin-ui';
import { useRequestTenantEscalationConfirmation } from '@/features/escalation/escalation-api';
import { EscalationContactStatus } from '@/features/escalation/escalation-contact-status';
import { fieldErrors } from '@/features/admin/forms';
import { TENANT_STATUS_LABELS } from '@/features/admin/labels';
import { TemporaryPasswordNotice } from '@/features/admin/temporary-password';
import { pageSizeFrom, withPaging } from '@/lib/use-client-page';

const NEW = 'novo';

/** Clientes (T7.1): listar, criar (com o primeiro administrador), editar e desativar. Só admin_verax (`tenants:read`). */
export function TenantsPage() {
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number.parseInt(params.get('pagina') ?? '1', 10) || 1);
  const pageSize = pageSizeFrom(params, ADMIN_PAGE_SIZE);
  const list = useTenantList({ page, pageSize }, true);
  const open = params.get('cliente');
  const setOpen = (value: string | null) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      if (value) next.set('cliente', value);
      else next.delete('cliente');
      return next;
    });

  const columns: Column<TenantSummary>[] = [
    {
      key: 'nome',
      card: 'title',
      header: 'Cliente',
      cell: (row) => (
        <button
          type="button"
          className="text-left font-medium hover:underline"
          onClick={() => setOpen(row.id)}
        >
          {row.name}
        </button>
      ),
    },
    {
      key: 'status',
      card: 'status',
      header: 'Status',
      cell: (row) => (
        <span className={row.status === 'active' ? undefined : 'text-muted-foreground'}>
          {TENANT_STATUS_LABELS[row.status]}
        </span>
      ),
    },
  ];

  return (
    <AdminShell
      title="Clientes"
      description="Empresas atendidas pela Verax. Desativar um cliente bloqueia o acesso dos usuários dele, sem apagar o histórico."
      details={<p>Cada cliente nasce com o primeiro administrador dele.</p>}
      needsTenant={false}
      action={<Button onClick={() => setOpen(NEW)}>Novo cliente</Button>}
    >
      <DataTable
        caption="Clientes"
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
        emptyTitle="Nenhum cliente cadastrado"
      />
      <Sheet
        open={open !== null}
        onOpenChange={(value) => {
          if (!value) setOpen(null);
        }}
        title={open === NEW ? 'Novo cliente' : 'Cliente'}
      >
        {open === NEW ? (
          <TenantForm onDone={() => setOpen(null)} />
        ) : (
          open && <ExistingTenant id={open} onDone={() => setOpen(null)} />
        )}
      </Sheet>
    </AdminShell>
  );
}

function ExistingTenant({ id, onDone }: { id: string; onDone: () => void }) {
  const tenant = useTenant(id);
  // Fica fora do formulário, que é recriado a cada versão do cadastro: o aviso do pedido sobrevive à releitura.
  const resend = useRequestTenantEscalationConfirmation(id);
  if (tenant.isError) return <ErrorState error={tenant.error} onRetry={() => void tenant.refetch()} />;
  if (!tenant.data) return <LoadingState rows={6} label="Carregando o cliente" />;
  return <TenantForm key={tenant.data.updatedAt} tenant={tenant.data} onDone={onDone} resend={resend} />;
}

interface TenantValues {
  name: string;
  cnpj: string;
  plan: string;
  contactName: string;
  contactEmail: string;
  contactPhone: string;
  adminName: string;
  adminEmail: string;
}

function TenantForm({
  tenant,
  onDone,
  resend,
}: {
  tenant?: NonNullable<ReturnType<typeof useTenant>['data']>;
  onDone: () => void;
  resend?: ReturnType<typeof useRequestTenantEscalationConfirmation>;
}) {
  const [values, setValues] = useState<TenantValues>({
    name: tenant?.name ?? '',
    cnpj: tenant?.cnpj ?? '',
    plan: tenant?.plan ?? '',
    contactName: tenant?.escalationContact?.name ?? '',
    contactEmail: tenant?.escalationContact?.email ?? '',
    contactPhone: tenant?.escalationContact?.phone ?? '',
    adminName: '',
    adminEmail: '',
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const create = useCreateTenant();
  const update = useUpdateTenant(tenant?.id ?? '');
  const busy = create.isPending || update.isPending;
  const set = (key: keyof TenantValues) => (event: { target: { value: string } }) =>
    setValues((current) => ({ ...current, [key]: event.target.value }));

  // Cliente criado: no lugar do formulário, a senha temporária do primeiro administrador, uma única vez. Ao concluir
  // (ou fechar o painel), ela some.
  if (create.data) {
    const { tenant: created, firstAdmin } = create.data;
    return (
      <TemporaryPasswordNotice
        title={`Senha temporária de ${firstAdmin.name}`}
        summary={`Cliente ${created.name} cadastrado. Conta de ${firstAdmin.name} (${firstAdmin.email}) criada como administrador do cliente.`}
        password={firstAdmin}
        hasMfa={false}
        onDone={onDone}
      />
    );
  }

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const fields = {
      name: values.name,
      cnpj: values.cnpj,
      plan: values.plan,
      escalationContact: {
        name: values.contactName,
        email: values.contactEmail,
        phone: values.contactPhone.trim() || null,
      },
    };
    if (tenant) {
      const input = tenantUpdateSchema.safeParse(fields);
      if (!input.success) {
        setErrors(fieldErrors(input.error));
        return;
      }
      setErrors({});
      update.mutate(input.data, { onSuccess: onDone });
      return;
    }
    const input = tenantCreateSchema.safeParse({
      ...fields,
      firstAdmin: { name: values.adminName, email: values.adminEmail },
    });
    if (!input.success) {
      setErrors(fieldErrors(input.error));
      return;
    }
    setErrors({});
    create.mutate(input.data);
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <Field label="Nome" value={values.name} onChange={set('name')} error={errors['name']} maxLength={120} />
      <Field
        label="CNPJ"
        hint="Com ou sem pontuação; aceita o CNPJ alfanumérico."
        value={values.cnpj}
        onChange={set('cnpj')}
        error={errors['cnpj']}
      />
      <Field label="Plano" value={values.plan} onChange={set('plan')} error={errors['plan']} maxLength={60} />
      <fieldset className="space-y-3 rounded-field border p-3">
        <legend className="px-1 text-sm font-medium">Contato de escalonamento</legend>
        <p className="text-xs text-muted-foreground">
          Quem a Verax e o cliente acionam num incidente grave. O endereço recebe um e-mail para confirmar e,
          só depois disso, os avisos críticos, cada um com o link para deixar de receber. Trocar o e-mail pede
          uma nova confirmação.
        </p>
        {tenant?.escalationContact && resend && (
          <EscalationContactStatus contact={tenant.escalationContact} resend={resend} />
        )}
        <Field
          label="Nome do contato"
          value={values.contactName}
          onChange={set('contactName')}
          error={errors['escalationContact.name']}
        />
        <Field
          label="E-mail do contato"
          type="email"
          value={values.contactEmail}
          onChange={set('contactEmail')}
          error={errors['escalationContact.email']}
        />
        <Field
          label="Telefone do contato (opcional)"
          type="tel"
          value={values.contactPhone}
          onChange={set('contactPhone')}
          error={errors['escalationContact.phone']}
        />
      </fieldset>
      {!tenant && (
        <fieldset className="space-y-3 rounded-field border p-3">
          <legend className="px-1 text-sm font-medium">Primeiro administrador</legend>
          <p className="text-xs text-muted-foreground">
            Quem vai administrar o painel do cliente e criar os outros usuários. A conta nasce com uma senha
            temporária, que aparece uma única vez depois de cadastrar e vale por {TEMPORARY_PASSWORD_HOURS}{' '}
            horas. Nenhum e-mail é enviado: você manda a senha à pessoa.
          </p>
          <Field
            label="Nome do administrador"
            value={values.adminName}
            onChange={set('adminName')}
            error={errors['firstAdmin.name']}
            maxLength={120}
          />
          <Field
            label="E-mail do administrador"
            type="email"
            value={values.adminEmail}
            onChange={set('adminEmail')}
            error={errors['firstAdmin.email']}
          />
        </fieldset>
      )}
      <FormError error={create.error ?? update.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={busy}>
          {tenant ? 'Salvar' : 'Cadastrar cliente'}
        </Button>
        {/* Os estados do ciclo de vida (suspenso, cancelado, em exclusão) vêm da contratação: a API recusa a troca. */}
        {tenant && (tenant.status === 'active' || tenant.status === 'inactive') && (
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() =>
              update.mutate(
                { status: tenant.status === 'active' ? 'inactive' : 'active' },
                { onSuccess: onDone },
              )
            }
          >
            {tenant.status === 'active' ? 'Desativar cliente' : 'Reativar cliente'}
          </Button>
        )}
      </div>
    </form>
  );
}
