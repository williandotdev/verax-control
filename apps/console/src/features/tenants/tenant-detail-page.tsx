import { CircleCheck, CircleDashed, CircleX, LoaderCircle } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import { ErrorState, LoadingState } from '@/components/states';
import { TableFrame } from '@/components/table-frame';
import type { DirectTenantCreated, TimelineStep, TimelineStepStatus } from '@/lib/api-types';
import { cn } from '@/lib/cn';
import { configurationSummary, formatDateTime, gbDayLabel } from '@/lib/format';
import { formatCents, formatInteger } from '@/lib/numbers';
import { TenantAiPanel } from '@/features/detection-ai/tenant-ai-panel';
import { AmendContract, AmendmentHistory } from './amend-contract';
import { termText } from './contract-term';
import { ContractValueLine } from './contract-values-view';
import { InstallationPanel } from './installation-panel';
import {
  failureHint,
  HOSTING_LABELS,
  STATE_LABELS,
  STEP_LABELS,
  STEP_STATUS_LABELS,
  stepLabel,
  SUSPENSION_LABELS,
  workerFailureMessage,
} from './labels';
import { LogSourcesPanel } from './log-sources-panel';
import { NodeUsers } from './node-users';
import { useTenant } from './queries';
import { RevealInitialAccess } from './reveal-access';
import { TenantActionButtons } from './tenant-actions';
import { BillingBadge, HostingBadge, TenantStateBadge } from './tenant-badges';

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm break-words">{children}</dd>
    </div>
  );
}

function Panel({ title, id, children }: { title: string; id: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="space-y-3 glass rounded-panel p-5">
      <h2 id={id} className="text-base font-semibold">
        {title}
      </h2>
      {children}
    </section>
  );
}

/** O CNPJ com a máscara (o formato alfanumérico também: 12 posições e 2 dígitos). */
function formatCnpj(cnpj: string): string {
  if (cnpj.length !== 14) return cnpj;
  return `${cnpj.slice(0, 2)}.${cnpj.slice(2, 5)}.${cnpj.slice(5, 8)}/${cnpj.slice(8, 12)}-${cnpj.slice(12)}`;
}

const STATUS_ICONS: Readonly<Record<TimelineStepStatus, ReactNode>> = {
  pending: <CircleDashed aria-hidden className="size-4 text-subtle-foreground" />,
  running: <LoaderCircle aria-hidden className="size-4 text-primary" />,
  waiting: <LoaderCircle aria-hidden className="size-4 text-primary" />,
  done: <CircleCheck aria-hidden className="size-4 text-ok" />,
  failed: <CircleX aria-hidden className="size-4 text-critical" />,
};

function TimelineItem({ step }: { step: TimelineStep }) {
  const when =
    step.finishedAt !== undefined
      ? `terminou ${formatDateTime(step.finishedAt)}`
      : step.startedAt !== undefined
        ? `desde ${formatDateTime(step.waitingSince ?? step.startedAt)}`
        : undefined;
  return (
    <li className={cn('flex gap-3 border-l-2 py-2 pl-3', step.status === 'failed' && 'border-critical')}>
      <span className="mt-0.5">{STATUS_ICONS[step.status]}</span>
      <div className="space-y-0.5">
        <p className="text-sm font-medium">
          {STEP_LABELS[step.name]}{' '}
          <span className="font-mono text-xs text-muted-foreground">{step.name}</span>
        </p>
        <p className="text-xs text-muted-foreground">
          {STEP_STATUS_LABELS[step.status]}
          {step.attempts > 0 &&
            ` · ${formatInteger(step.attempts)} ${step.attempts === 1 ? 'entrega' : 'entregas'}`}
          {when !== undefined && ` · ${when}`}
        </p>
        {step.errorCode !== undefined && (
          <p
            className={cn('font-mono text-xs', step.status === 'failed' ? 'text-critical-text' : 'text-high')}
          >
            {step.errorCode}
          </p>
        )}
      </div>
    </li>
  );
}

/** A mensagem que o cadastro deixa ao abrir o cliente (a página veio do formulário). */
function createdNotice(
  created: DirectTenantCreated | undefined,
): { text: string; warning: boolean } | undefined {
  if (created === undefined) return undefined;
  if (created.hosting === 'customer' || created.provisioning === undefined) {
    return {
      text: created.replayed
        ? 'Este cadastro já tinha sido enviado: é o mesmo cliente, nada novo foi criado.'
        : 'Cliente criado. O ambiente roda numa VM do cliente: gere o comando de instalação abaixo e envie a ele.',
      warning: false,
    };
  }
  if (created.provisioning.started) {
    return {
      text: created.replayed
        ? 'Este cadastro já tinha sido enviado: é o mesmo cliente, nada novo foi criado.'
        : 'Cliente criado. O provisionamento começou.',
      warning: false,
    };
  }
  return {
    text: `Cliente criado, mas o provisionamento não começou. ${workerFailureMessage(created.provisioning.failure)} Depois, use “Iniciar provisionamento”.`,
    warning: true,
  };
}

/**
 * Um cliente: quem é, como paga, onde o ambiente roda, o que contratou, a linha do tempo do provisionamento (cada
 * passo, com o código de quem parou) ou, no ambiente do cliente, a situação da instalação e o que mandar a ele (o perfil
 * da VM, a rede e o comando único); as fontes de log (o que o servidor do cliente lê, cadastradas aqui e aplicadas por
 * ele na sincronização) e os usuários do cliente criados pela Verax (pelo mesmo caminho); o acesso do administrador e o
 * histórico de estados; e as operações do responsável, com o subdomínio digitado como confirmação.
 * Enquanto provisiona, a página se atualiza sozinha.
 */
export function TenantDetailPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const tenant = useTenant(id);
  const [notice] = useState(() =>
    createdNotice((location.state as { created?: DirectTenantCreated } | null)?.created),
  );

  // Uma releitura que falha depois de a página carregar não troca a página pela tela de erro: o React Query mantém o
  // último dado, e a página continua montada. Isso importa para a senha inicial recém-revelada, que só existe no estado
  // local do bloco de acesso e não pode ser pedida de novo (a revelação já foi marcada e a destruição já está na fila).
  if (tenant.data === undefined) {
    if (tenant.isError) {
      return (
        <div className="space-y-3">
          <BackLink />
          <ErrorState error={tenant.error} onRetry={() => void tenant.refetch()} />
        </div>
      );
    }
    return <LoadingState label="Carregando o cliente" />;
  }
  const data = tenant.data;
  const lastError = data.provisioning?.lastError;
  const hint = failureHint(lastError?.code);
  const contract = data.billingMode === 'contract';
  const customer = data.hosting === 'customer';
  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <BackLink />
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-page">{data.company.legalName}</h1>
          <TenantStateBadge state={data.state} />
          <BillingBadge mode={data.billingMode} />
          <HostingBadge hosting={data.hosting} />
        </div>
        {notice !== undefined && (
          <p
            role="status"
            className={cn(
              'text-sm font-medium',
              notice.warning && 'rounded-field border border-high/60 bg-high/10 p-3',
            )}
          >
            {notice.text}
          </p>
        )}
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Meta label="Subdomínio">
            <span className="font-mono">{data.slug}</span>
          </Meta>
          <Meta label="CNPJ">
            <span className="tabular-nums">{formatCnpj(data.company.cnpj)}</span>
          </Meta>
          <Meta label="Administrador">{data.adminEmail ?? '—'}</Meta>
          <Meta label="Criado">{formatDateTime(data.createdAt)}</Meta>
          <Meta label="Estado">
            {STATE_LABELS[data.state]} desde {formatDateTime(data.stateUpdatedAt)}
          </Meta>
          <Meta label="Onde o ambiente roda">{HOSTING_LABELS[data.hosting]}</Meta>
          {data.urls !== undefined && (
            <Meta label="Painel">
              <span className="font-mono text-xs">{data.urls.panelUrl}</span>
            </Meta>
          )}
          {data.urls !== undefined && (
            <Meta label="API">
              <span className="font-mono text-xs">{data.urls.apiUrl}</span>
            </Meta>
          )}
          <Meta label="Id">
            <span className="font-mono text-xs">{data.id}</span>
          </Meta>
        </dl>
      </header>

      <Panel title="Contratado" id="contratado">
        <p className="text-sm">{configurationSummary(data.configuration)}</p>
        {'plan' in data.configuration ? (
          <p className="text-xs text-muted-foreground">
            Franquia contratada: {gbDayLabel(data.configuration.gbDay)} (a medição do excedente e o contador
            do painel partem dela).
          </p>
        ) : (
          <p className="text-xs text-muted-foreground">
            Contratado no modelo de preço anterior (antes do preço por GB/dia): só para consulta.
          </p>
        )}
        {data.contractPricing !== undefined && (
          <dl className="grid gap-3 sm:grid-cols-2">
            <ContractValueLine
              field="monthlyTotal"
              contracted={data.contractPricing.contracted.monthlyTotal}
              reference={data.contractPricing.reference.monthlyTotal}
            />
            <ContractValueLine
              field="additionalGbDayAmount"
              contracted={data.contractPricing.contracted.additionalGbDayAmount}
              reference={data.contractPricing.reference.additionalGbDayAmount}
            />
            {data.contractPricing.setup !== undefined && (
              <Meta label="Implantação contratada (uma vez)">
                <span className="tabular-nums">
                  {formatCents(data.contractPricing.setup.contracted)}
                  {data.contractPricing.setup.contracted !== data.contractPricing.setup.reference &&
                    ` (tabela: ${formatCents(data.contractPricing.setup.reference)})`}
                </span>
              </Meta>
            )}
          </dl>
        )}
        {data.contractTerm !== undefined && (
          <p className="text-sm">Vigência: {termText(data.contractTerm)} (recomeçou no último aditivo).</p>
        )}
        <p className="text-sm tabular-nums">
          {contract ? 'Preço de referência' : 'Preço cotado no checkout'} (tabela{' '}
          {data.pricing.priceTableVersion}): {formatCents(data.pricing.monthlyTotal)} por mês
          {data.contractPricing !== undefined &&
            `, ${formatCents(data.contractPricing.reference.additionalGbDayAmount)} por GB/dia adicional`}
          {data.pricing.setupTotal > 0 && `, implantação ${formatCents(data.pricing.setupTotal)}`}.
        </p>
        {contract && (
          <p className="text-xs text-muted-foreground">
            Contrato direto: sem assinatura nem cobrança pela Stripe. A cobrança e a nota fiscal seguem o
            contrato.
            {data.contractPricing === undefined &&
              ' Cadastrado antes dos valores do contrato: o contratado é o preço de referência.'}
            {customer &&
              ' O ambiente roda na infraestrutura do cliente: a referência é calculada como na infraestrutura da Verax (o mesmo preço por GB/dia), e a nuvem é paga por ele.'}
          </p>
        )}
        <AmendContract tenant={data} />
      </Panel>

      {customer ? (
        <InstallationPanel tenant={data} />
      ) : (
        <Panel title="Provisionamento" id="provisionamento">
          {data.run === undefined ? (
            <p className="text-sm text-muted-foreground">
              {data.state === 'pending'
                ? 'Ainda não começou.'
                : 'Nenhuma execução registrada (as execuções ficam 180 dias).'}
            </p>
          ) : (
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Meta label="Execução">
                <span className="font-mono text-xs">{data.run.runId}</span>
              </Meta>
              <Meta label="Tipo">{data.run.kind === 'resume' ? 'Retomada' : 'Primeira'}</Meta>
              <Meta label="Versão do nó">{data.run.release ?? data.provisioning?.nodeVersion ?? '—'}</Meta>
              <Meta label="Início">{formatDateTime(data.run.startedAt)}</Meta>
            </dl>
          )}
          {data.state === 'provisioning_failed' && lastError !== undefined && (
            <div role="alert" className="rounded-field border border-critical/40 bg-critical/5 p-3 text-sm">
              <p className="font-medium">
                Parou em {stepLabel(data.provisioning?.step)} com{' '}
                <span className="font-mono">{lastError.code}</span> ({formatDateTime(lastError.at)}).
              </p>
              {hint !== undefined && <p>{hint}</p>}
              <p className="text-xs">
                O que fazer em cada código está no runbook “Provisionamento que parou”
                (docs/runbooks/provisionamento.md).
              </p>
            </div>
          )}
          <ol aria-label="Linha do tempo do provisionamento" className="space-y-1">
            {data.timeline.map((step) => (
              <TimelineItem key={step.name} step={step} />
            ))}
          </ol>
          <TenantActionButtons tenant={data} actions={['start', 'resume']} />
        </Panel>
      )}

      {data.state !== 'deleted' && <LogSourcesPanel tenant={data} />}

      {data.state !== 'deleted' && (
        <Panel title="Usuários do cliente" id="usuarios-do-cliente">
          <NodeUsers tenantId={data.id} />
        </Panel>
      )}

      {data.state !== 'deleted' && (
        <Panel title="IA nos casos de uso" id="ia-casos-de-uso">
          <TenantAiPanel tenantId={data.id} />
        </Panel>
      )}

      <Panel title="Acesso do administrador" id="acesso">
        <p className="text-sm">
          {customer
            ? 'Quando a VM do cliente avisa que está pronta, o administrador recebe o e-mail “ambiente pronto” com um link de uso único (24 horas) para ver a senha temporária. A senha nunca vai no e-mail.'
            : contract
              ? 'Quando o ambiente fica pronto, o administrador recebe o e-mail “ambiente pronto” com um link de uso único (24 horas) para ver a senha temporária. A senha nunca vai no e-mail.'
              : 'O cliente vê a senha temporária uma vez, na página de status do site; se não vir em 48 horas, recebe o e-mail com o link de uso único.'}
        </p>
        {data.state === 'waiting_customer_connection' && data.access.passwordRevealedAt === undefined && (
          <p className="text-sm">
            Se for melhor mandar o acesso você mesmo, mostre a senha aqui. É a mesma revelação única: quem vir
            primeiro (o cliente ou você) leva, e a outra porta deixa de funcionar.
          </p>
        )}
        {(!customer || data.state !== 'waiting_customer_install') && (
          <dl className="grid gap-3 sm:grid-cols-2">
            <Meta label="E-mail de acesso enviado">
              {data.access.revealEmailSentAt === undefined
                ? 'Ainda não'
                : formatDateTime(data.access.revealEmailSentAt)}
            </Meta>
            <Meta label="Senha inicial revelada">
              {data.access.passwordRevealedAt === undefined
                ? 'Ainda não'
                : formatDateTime(data.access.passwordRevealedAt)}
            </Meta>
          </dl>
        )}
        <RevealInitialAccess tenant={data} />
      </Panel>

      <Panel title="Ciclo de vida" id="ciclo-de-vida">
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {data.lifecycle.suspendedReason !== undefined && (
            <Meta label="Suspenso">
              {SUSPENSION_LABELS[data.lifecycle.suspendedReason] ?? data.lifecycle.suspendedReason}
            </Meta>
          )}
          {data.lifecycle.cancelScheduledFor !== undefined && (
            <Meta label="Cancelamento marcado">{formatDateTime(data.lifecycle.cancelScheduledFor)}</Meta>
          )}
          {data.lifecycle.canceledAt !== undefined && (
            <Meta label="Cancelado">{formatDateTime(data.lifecycle.canceledAt)}</Meta>
          )}
          {data.lifecycle.exportUntil !== undefined && (
            <Meta label="Exportação até">{formatDateTime(data.lifecycle.exportUntil)}</Meta>
          )}
          {data.lifecycle.deleteAfter !== undefined && (
            <Meta label={customer ? 'Exclusão do cadastro (D+30)' : 'Exclusão 1 (D+30)'}>
              {formatDateTime(data.lifecycle.deletedAt ?? data.lifecycle.deleteAfter)}
            </Meta>
          )}
          {data.lifecycle.cryptoDestroyAfter !== undefined && (
            <Meta label={customer ? 'Registro mínimo (D+97)' : 'Cripto-destruição (D+97)'}>
              {formatDateTime(data.lifecycle.cryptoDestroyedAt ?? data.lifecycle.cryptoDestroyAfter)}
            </Meta>
          )}
          {data.lifecycle.nodeStoppedAt !== undefined && (
            <Meta label="VM parada desde">{formatDateTime(data.lifecycle.nodeStoppedAt)}</Meta>
          )}
        </dl>
        {data.lifecycle.run?.lastError !== undefined && (
          <div role="alert" className="rounded-field border border-critical/40 bg-critical/5 p-3 text-sm">
            A exclusão ({data.lifecycle.run.kind === 'delete' ? 'Exclusão 1' : 'Exclusão 2'}) parou em{' '}
            <span className="font-mono">{data.lifecycle.run.step}</span> com{' '}
            <span className="font-mono">{data.lifecycle.run.lastError.code}</span>. O que fazer está no
            runbook “Ciclo de vida” (docs/runbooks/ciclo-de-vida.md); depois, “Apagar agora” recomeça.
          </div>
        )}
        {!contract && (
          <p className="text-sm text-muted-foreground">
            Cliente da Stripe: cancelamento e suspensão seguem a assinatura (Portal do cliente ou Dashboard da
            Stripe). Apagar agora e exportar ficam disponíveis depois do cancelamento.
          </p>
        )}
        {customer && (
          <p className="text-sm text-muted-foreground">
            Ambiente na infraestrutura do cliente: cancelar e apagar só registram o fim do contrato aqui. A
            Verax não para, não liga, não exporta e não apaga nada no ambiente do cliente; quem apaga o
            ambiente é o próprio cliente (guia de instalação, “Desinstalar”), e o registro de exclusão enviado
            ao administrador diz isso.
          </p>
        )}
        <TenantActionButtons
          tenant={data}
          actions={['suspend', 'reactivate', 'cancel', 'export', 'delete-now']}
          emptyText="Nenhuma operação do ciclo de vida neste estado."
        />
      </Panel>

      {contract && (
        <Panel title="Aditivos do contrato" id="aditivos">
          <AmendmentHistory amendments={data.amendments} />
        </Panel>
      )}

      <Panel title="Histórico de estados" id="historico">
        <TableFrame label="Tabela: Mudanças de estado" className="rounded-none border-0 bg-transparent">
          <table className="w-full text-sm">
            <caption className="sr-only">
              Mudanças de estado do cliente, da mais antiga para a mais nova
            </caption>
            <thead className="text-left text-xs text-muted-foreground">
              <tr>
                <th scope="col" className="py-1 pr-3 font-medium">
                  Quando
                </th>
                <th scope="col" className="py-1 pr-3 font-medium">
                  De
                </th>
                <th scope="col" className="py-1 pr-3 font-medium">
                  Para
                </th>
                <th scope="col" className="py-1 font-medium">
                  Motivo
                </th>
              </tr>
            </thead>
            <tbody>
              {data.transitions.map((transition, index) => (
                <tr key={`${transition.at}-${index}`} className="border-t">
                  <td className="py-1 pr-3 tabular-nums">{formatDateTime(transition.at)}</td>
                  <td className="py-1 pr-3">
                    {transition.from === null ? '—' : STATE_LABELS[transition.from]}
                  </td>
                  <td className="py-1 pr-3">{STATE_LABELS[transition.to]}</td>
                  <td className="py-1 font-mono text-xs">{transition.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableFrame>
      </Panel>
    </div>
  );
}

function BackLink() {
  return (
    <p className="text-sm">
      <Link to="/clientes" className="text-primary underline-offset-2 hover:underline">
        Clientes
      </Link>
    </p>
  );
}
