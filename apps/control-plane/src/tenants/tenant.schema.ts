import { z } from 'zod';
import { tenantCellChannelSchema, tenantPlacementSchema } from '../cells/cell.schema.js';
import { ULID_PATTERN } from '../common/ulid.js';
import {
  configurationSchema,
  contractedConfigurationSchema,
  contractPricingSchema,
  type DeploymentMode,
  nodeLimitsSchema,
  orderPricingSchema,
} from '../pricing/pricing.schema.js';

/**
 * Estados do cliente (plano §4b). `waiting_customer_install` é só do contrato direto com o ambiente na VM do cliente
 * (`hosting = customer`): o cliente nasce nele e fica até o responsável gerar o primeiro código de instalação, que
 * começa o provisionamento reduzido (túnel e site do painel na Verax, a VM no cliente: `enrollment/`).
 */
export const TENANT_STATES = [
  'pending',
  'provisioning',
  'provisioning_failed',
  'waiting_customer_install',
  'waiting_customer_connection',
  'active',
  'past_due',
  'suspended',
  'canceled',
  'deleted',
] as const;
export const tenantStateSchema = z.enum(TENANT_STATES);
export type TenantState = z.infer<typeof tenantStateSchema>;

/**
 * Subdomínio do cliente: 3 a 16 caracteres, para `vx-<slug>` caber nos nomes da GCP (plano §4a). Traços nas posições
 * 3 e 4 juntos ficam de fora: são reservados do DNS (RFC 5891), como o `xn--` dos domínios internacionalizados, e o
 * painel recusa abrir um endereço assim (`isTenantSlug`, em `apps/web/src/lib/tenant-address.ts`). As duas regras
 * andam juntas, para nunca vender um subdomínio que o painel não abre.
 */
export const slugSchema = z
  .string()
  .regex(/^[a-z][a-z0-9-]{1,14}[a-z0-9]$/, { error: 'subdomínio inválido' })
  .refine((value) => value.slice(2, 4) !== '--', { error: 'subdomínio inválido' });

/** Nomes que nenhum cliente recebe: endereços da própria Verax (plano §4a). */
export const RESERVED_SLUGS: ReadonlySet<string> = new Set([
  'verax',
  'api',
  'www',
  'conta',
  'control',
  'demo',
  'status',
  'admin',
  'mail',
  'suporte',
]);

/** Um subdomínio que um cliente pode pedir: no formato e fora da lista reservada. */
export function isReservableSlug(value: string): boolean {
  return slugSchema.safeParse(value).success && !RESERVED_SLUGS.has(value);
}

/** CNPJ no formato alfanumérico da Receita (12 posições `[A-Z0-9]` e 2 dígitos). O DV é conferido no checkout. */
export const cnpjSchema = z.string().regex(/^[A-Z0-9]{12}[0-9]{2}$/, { error: 'CNPJ inválido' });

/**
 * O nome do cliente (a razão social): até 120 caracteres em todo lugar (decisão do responsável, 05/11/2026), o limite
 * do nó (`Tenant.name` é `VarChar(120)`, e os schemas de cliente de `packages/shared` param em 120). O checkout, o
 * `customer.updated` da Stripe, o executor Terraform e o `envs/tenant` aceitam o mesmo, e o nó recebe o nome inteiro.
 */
export const COMPANY_NAME_MAX_LENGTH = 120;

/** Sem caracteres de controle (quebra de linha, tabulação, NUL): o nome vai a e-mail, painel e nota fiscal. */
function hasNoControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

/**
 * A razão social como o checkout e o `customer.updated` a aceitam: sem espaço nas pontas, de 2 a 120 caracteres e sem
 * caractere de controle. Contada como o zod e o nó a contam (o `length` do JS, em unidades UTF-16): nunca passa de 120
 * pontos de código, a conta do executor (`isTenantName`, `entrypoint.sh`), nem de 120 caracteres do Terraform.
 */
export const companyNameSchema = z
  .string()
  .trim()
  .min(2, { error: 'nome da empresa curto demais: no mínimo 2 caracteres' })
  .max(COMPANY_NAME_MAX_LENGTH, {
    error: `nome da empresa longo demais: no máximo ${COMPANY_NAME_MAX_LENGTH} caracteres`,
  })
  .refine(hasNoControlCharacters, { error: 'caracteres inválidos' });

const shortText = z.string().min(1).max(200);
/** Id de objeto da Stripe (`cus_...`, `sub_...`, `in_...`, `evt_...`): letras, números e sublinhado. */
export const stripeIdSchema = z.string().regex(/^[A-Za-z0-9_]{3,255}$/);
const stripeId = stripeIdSchema;

/**
 * Um item da assinatura como a Stripe o devolve na releitura: o preço, a quantidade e o `lookup_key` do preço. A
 * assinatura tem um item por componente cobrado (preço configurável); o plano de controle guarda a lista como veio e
 * não deduz a configuração dela (a configuração vem da cotação, no pedido da reserva).
 */
export const subscriptionItemSchema = z.strictObject({
  priceId: stripeId,
  quantity: z.number().int().min(0).max(1_000_000).optional(),
  lookupKey: z.string().min(1).max(200).optional(),
});
export type SubscriptionItem = z.infer<typeof subscriptionItemSchema>;

/**
 * Por que o cliente está suspenso (plano §4b e §4d): `unpaid` (a assinatura ficou não paga), `grace_expired` (a
 * carência de 7 dias venceu, pelo `tick` do CP-11), `fraud_review` (contestação ou alerta de fraude: decisão
 * humana; um pagamento não reativa sozinho) e `owner` (o responsável suspendeu um cliente de contrato direto, CP-11:
 * só ele reativa).
 */
export const SUSPENSION_REASONS = ['unpaid', 'grace_expired', 'fraud_review', 'owner'] as const;
export type SuspensionReason = (typeof SUSPENSION_REASONS)[number];

/**
 * Como o cliente é cobrado: `stripe` (o checkout do site, o padrão quando o campo falta) ou `contract` (contrato
 * direto, criado pelo responsável no console, sem assinatura na Stripe; as faturas correm por fora). O relógio do
 * `tick` nunca suspende, cancela nem exclui um cliente `contract` por falta de evento da Stripe: para ele, suspensão,
 * cancelamento (com data) e reativação são só operações do responsável (CP-11).
 */
export const BILLING_MODES = ['stripe', 'contract'] as const;
export type BillingMode = (typeof BILLING_MODES)[number];

/**
 * Onde o ambiente (o back end do cliente) roda, sem nome de provedor (decisão do responsável, 06/11/2026: hoje a
 * infraestrutura da Verax é a GCP, e pode mudar):
 * - `verax` (o padrão, quando o campo falta): na infraestrutura da Verax, criado pelo provisionamento (CP-07). É o
 *   único caminho do site (o checkout da Stripe) e o padrão do contrato direto;
 * - `customer`: o back end numa VM do próprio cliente, só por contrato direto (`billing.mode = contract`), escolhido
 *   pelo responsável no console. O painel (o site do Firebase) e o túnel do Cloudflare da API continuam na Verax,
 *   criados pelo provisionamento reduzido (`CUSTOMER_PROVISIONING_STEPS`); a VM é do cliente, que a instala com o
 *   código de uso único (`enrollment/`). O plano de controle nunca para, liga nem apaga nada na VM.
 */
export const HOSTINGS = ['verax', 'customer'] as const;
export type Hosting = (typeof HOSTINGS)[number];

/** O modo da tabela de preços de cada lugar: o ambiente gerenciado na Verax, a licença na infraestrutura do cliente. */
export const MODE_OF_HOSTING: Readonly<Record<Hosting, DeploymentMode>> = {
  verax: 'managed',
  customer: 'self_hosted',
};

/** Para onde o cliente volta quando a inadimplência acaba: o estado em que estava antes dela. */
export const RESUME_STATES = ['active', 'waiting_customer_connection'] as const;
export type ResumeState = (typeof RESUME_STATES)[number];

/**
 * As duas execuções da exclusão (plano §4d; docs/ARQUITETURA.md, "Exclusão em dois tempos"): `delete` é a Exclusão 1
 * (D+30, ou o `delete-now` do responsável) e `crypto_destroy`, a Exclusão 2 (D+97). Os mesmos nomes do `RUN_KIND` do
 * executor Terraform, o único lugar em que a conta de serviço do nó pode ser apagada.
 */
export const LIFECYCLE_RUN_KINDS = ['delete', 'crypto_destroy'] as const;
export type LifecycleRunKind = (typeof LIFECYCLE_RUN_KINDS)[number];

/** Quem pediu a Exclusão 1: o relógio (`tick`, `deleteAfter` vencido) ou o responsável (`delete-now`). */
export const DELETION_REQUESTERS = ['schedule', 'owner'] as const;
export type DeletionRequester = (typeof DELETION_REQUESTERS)[number];

/** A execução da exclusão em andamento: o passo atual e, se parou, o código (o `delete-now` recomeça). */
export const lifecycleRunSchema = z.strictObject({
  kind: z.enum(LIFECYCLE_RUN_KINDS),
  runId: z.string().regex(ULID_PATTERN),
  step: z.string().max(64),
  startedAt: z.date(),
  lastError: z.strictObject({ code: z.string().max(64), at: z.date() }).optional(),
});
export type LifecycleRun = z.infer<typeof lifecycleRunSchema>;

/** A vigência de um contrato direto: a duração do plano e as datas, contadas do último aditivo. */
export const contractTermSchema = z.strictObject({
  months: z.number().int().min(1).max(120),
  startsAt: z.date(),
  endsAt: z.date(),
});
export type ContractTerm = z.infer<typeof contractTermSchema>;

/** Trava por cliente dos passos do provisionamento: dono (`runId`) e vencimento (plano §4c). */
export const lockSchema = z.strictObject({
  owner: z.string().min(1).max(128),
  expiresAt: z.date(),
});
export type TenantLock = z.infer<typeof lockSchema>;

/**
 * Documento `tenants/{tenantId}` (plano §3). Estrito: um campo desconhecido faz a leitura falhar em vez de ser
 * apagado em silêncio pela gravação do documento inteiro. Nunca guarda segredo, senha, cartão nem token.
 */
const tenantObjectSchema = z.strictObject({
  /**
   * O id interno do cliente: os nomes dos recursos (`vx-<slug>`), o prefixo do SSM (`/verax/nodes/<slug>`), a etiqueta
   * `verax-node` da frota e as confirmações digitadas no console. Nunca muda. O endereço público é `publicSubdomain`.
   */
  slug: slugSchema,
  /**
   * O subdomínio público (decisão do responsável de 10/12/2026): o rótulo do painel (`<rótulo>.<PANEL_DOMAIN_SUFFIX>`) e
   * da API (`<API_DOMAIN_PREFIX><rótulo>.<zona>`), separado do slug para o endereço não precisar dizer quem é o cliente.
   * Ausente é o próprio slug (`publicSubdomainOf`): todo cliente do checkout e todo cliente de antes do campo. Nunca
   * igual ao slug (a ausência já diz isso). Tomado em `slugs/{rótulo}` como o slug, no mesmo espaço de nomes: um rótulo é
   * de um cliente só, seja slug, seja endereço público. Muda só pelo registro do console
   * (`TenantStore.recordPublicSubdomain`), depois de a infraestrutura já atender o endereço novo (o DNS, o túnel, a pasta
   * do painel e a configuração do nó são passos à mão: `docs/runbooks/subdominio-publico.md`).
   */
  publicSubdomain: slugSchema.optional(),
  /**
   * Os endereços públicos anteriores, do mais antigo ao mais novo (até 20): o rótulo, até quando valeu e quem trocou.
   * Ficam tomados em `slugs/{rótulo}` por este cliente para sempre: um endereço antigo nunca vira o de outro cliente.
   */
  previousPublicSubdomains: z
    .array(z.strictObject({ subdomain: slugSchema, until: z.date(), by: z.email().max(254) }))
    .max(20)
    .optional(),
  state: tenantStateSchema,
  stateUpdatedAt: z.date(),
  /**
   * O que foi contratado: a configuração (o plano, o lugar, a franquia em GB/dia, que a medição do excedente e o
   * contador do painel usam, o porte e o histórico), os limites do nó (`node-limits.ts`, para o provisionamento e o
   * PR-18) e de qual tabela e cotação saiu o preço. Copiados do pedido da reserva, sem regra em cima: uma tabela nova
   * nunca muda um cliente existente. Um cliente contratado no modelo de preço anterior (portes, contas e volume mensal)
   * continua legível com a configuração de antes (`legacyConfigurationSchema`).
   */
  configuration: contractedConfigurationSchema,
  limits: nodeLimitsSchema,
  pricing: orderPricingSchema,
  /**
   * Só no contrato direto (o console): a referência da tabela e o contratado (o mensal e o GB/dia adicional), que o
   * responsável pode ter negociado por fora. Ausente num contrato direto de antes do campo: o contratado é a referência
   * (`pricing.monthlyTotal`).
   */
  contractPricing: contractPricingSchema.optional(),
  /**
   * Só no contrato direto: a vigência gravada pelo último aditivo (`contract-term.ts`: 12 meses no Dedicado, 60 no
   * vCISO, contados do aditivo). Ausente num contrato que nunca teve aditivo.
   */
  contractTerm: contractTermSchema.optional(),
  priceId: stripeId.optional(),
  /**
   * A razão social entra pelo checkout e pelo `customer.updated`, ambos com `companyNameSchema` (até 120). A leitura
   * ainda aceita até 200, o limite antigo, para um cliente gravado antes continuar legível; o provisionamento o recusa
   * com `tenant_name_invalid` (`isTenantName`), em vez de cortar o nome.
   */
  company: z.strictObject({ legalName: shortText, cnpj: cnpjSchema }),
  /** Apagado em `deleted`. */
  adminEmail: z.email().optional(),
  consent: z
    .strictObject({
      termsVersion: shortText,
      privacyVersion: shortText,
      dpaVersion: shortText,
      acceptedAt: z.date(),
      checkoutSessionId: stripeId,
    })
    .optional(),
  stripe: z
    .strictObject({
      customerId: stripeId.optional(),
      subscriptionId: stripeId.optional(),
      status: z.string().max(64).optional(),
      paymentMethodType: z.enum(['card', 'boleto']).optional(),
      currentPeriodEnd: z.date().optional(),
      latestInvoiceId: stripeId.optional(),
      cancelAt: z.date().optional(),
      livemode: z.boolean(),
      /** Os itens da assinatura na última releitura (preço e quantidade), na ordem da Stripe. */
      items: z.array(subscriptionItemSchema).max(50).optional(),
    })
    .optional(),
  /**
   * Onde o ambiente roda (`HOSTINGS`). Ausente é `verax` (`hostingOf`): todo cliente do checkout e todo contrato direto
   * de antes da escolha. `customer` só existe com `billing.mode = contract` e o modo `self_hosted` da tabela (conferido
   * abaixo, na leitura e na gravação).
   */
  hosting: z.enum(HOSTINGS).optional(),
  billing: z
    .strictObject({
      /** Ausente é `stripe` (`billingModeOf`). Quem cria o cliente de contrato direto (o console) grava `contract`. */
      mode: z.enum(BILLING_MODES).optional(),
      paidUntil: z.date().optional(),
      pastDueSince: z.date().optional(),
      graceUntil: z.date().optional(),
      unpaidSince: z.date().optional(),
      /** Só em `suspended`: o motivo decide se um pagamento reativa (`fraud_review` não reativa). */
      suspendedReason: z.enum(SUSPENSION_REASONS).optional(),
      /** Só em `past_due` e `suspended`: o estado ao qual o cliente volta quando a fatura em aberto for paga. */
      resumeState: z.enum(RESUME_STATES).optional(),
    })
    .optional(),
  provisioning: z
    .strictObject({
      runId: z.string().max(128).optional(),
      step: z.string().max(64).optional(),
      attempts: z.number().int().min(0),
      lastError: z.strictObject({ code: z.string().max(64), at: z.date() }).optional(),
      nodeVersion: z.string().max(64).optional(),
      /**
       * Quando a versão do nó (`nodeVersion`) ficou presa: o `terraform.apply` grava antes de disparar o primeiro Job
       * (CP-07). Daí em diante pode existir uma VM com essa versão instalada, mesmo que o `apply` tenha falhado depois,
       * e uma versão nova nos metadados não seria instalada (PR-N7): o `resume` mantém a presa, mesmo com outro
       * `NODE_RELEASE`.
       */
      nodeVersionPinnedAt: z.date().optional(),
    })
    .optional(),
  /** Apagado em `deleted`. */
  resources: z
    .strictObject({
      nodesProject: z.string().max(64).optional(),
      zone: z.string().max(64).optional(),
      instanceName: z.string().max(64).optional(),
      namePrefix: z.string().max(64).optional(),
      subnetCidr: z.string().max(32).optional(),
      natIp: z.string().max(64).optional(),
      tunnelId: z.string().max(64).optional(),
      dnsRecordIds: z.array(z.string().max(64)).optional(),
      firebaseProject: z.string().max(64).optional(),
      siteId: z.string().max(64).optional(),
      panelDomainActive: z.boolean().optional(),
      tfstatePrefix: z.string().max(128).optional(),
      /**
       * O ID único da conta de serviço do nó (saída do Terraform, CP-07): é por ele que o papel de leitura na AWS do
       * cliente aceita o nó. Guardado para a frota (CP-12) notar uma conta recriada, o que o executor recusa.
       */
      serviceAccountUniqueId: z.string().max(32).optional(),
      /** O bucket de backups do nó (exportação sob pedido e Exclusão 2, CP-11). */
      backupsBucket: z.string().max(80).optional(),
      /**
       * Quando a senha da caixa de envio dos nós foi copiada para o cofre deste nó pela última vez (o passo
       * `secrets.smtp_password` e a recópia da troca de senha). Sem o campo, o nó não tem e-mail (`MAIL_TRANSPORT=none`)
       * e fica fora da recópia.
       */
      nodeMailPasswordAt: z.date().optional(),
    })
    .optional(),
  /** Apagado em `deleted`. */
  access: z
    .strictObject({
      passwordRevealedAt: z.date().optional(),
      revealEmailSentAt: z.date().optional(),
      /**
       * Só na VM do cliente: a reinstalação de um ambiente já pronto abriu um ciclo novo de revelação (a VM nova tem
       * outra senha temporária). A janela do e-mail "ambiente pronto" conta daqui (`RevealEmailService.send`).
       */
      reissuedAt: z.date().optional(),
    })
    .optional(),
  /**
   * Só no ambiente na VM do cliente (`hosting = customer`): o código de instalação de uso único que o responsável gera
   * no console e o registro da VM (`enrollment/`). Os dois segredos ficam só como SHA-256 em hexadecimal: o código
   * (`codeHash`, vale até `codeExpiresAt`) e a chave do nó (`nodeKeyHash`, criada no `claim`, com que a VM faz o
   * `report`). Gerar outro código troca o hash e, depois de um `claim`, revoga a chave do nó (reinstalar). Apagado em
   * `deleted`.
   */
  enrollment: z
    .strictObject({
      codeHash: z.string().regex(/^[0-9a-f]{64}$/),
      codeExpiresAt: z.date(),
      codeCreatedAt: z.date(),
      codeCreatedBy: z.string().min(1).max(300),
      claimedAt: z.date().optional(),
      nodeKeyHash: z
        .string()
        .regex(/^[0-9a-f]{64}$/)
        .optional(),
      readyAt: z.date().optional(),
      readyVersion: z.string().max(64).optional(),
      lastError: z.strictObject({ code: z.string().max(64), at: z.date() }).optional(),
    })
    .optional(),
  /**
   * O ciclo de vida depois do cancelamento (plano §4d, CP-11). Os prazos (`exportUntil`, `deleteAfter`,
   * `cryptoDestroyAfter`) são gravados no cancelamento e contam dele; os carimbos dizem o que já aconteceu. Fica no
   * registro mínimo depois da Exclusão 2.
   */
  lifecycle: z
    .strictObject({
      canceledAt: z.date().optional(),
      exportUntil: z.date().optional(),
      deleteAfter: z.date().optional(),
      /** A Exclusão 1 terminou: recursos do nó, túnel, DNS e site apagados; e-mail e acesso apagados do cliente. */
      deletedAt: z.date().optional(),
      cryptoDestroyAfter: z.date().optional(),
      /** As versões de `vx-<slug>-credentials-key` foram destruídas (Exclusão 2). */
      cryptoDestroyedAt: z.date().optional(),
      deletionRequestedAt: z.date().optional(),
      deletionRequestedBy: z.enum(DELETION_REQUESTERS).optional(),
      /** O e-mail do registro de exclusão saiu (fica ausente se o SMTP não estava configurado). */
      deletionRecordSentAt: z.date().optional(),
      /** O bucket de backups foi apagado (Exclusão 2, quando a retenção dele já o esvaziou). */
      backupsBucketDeletedAt: z.date().optional(),
      /** A Exclusão 2 terminou: o cliente é o registro mínimo (plano §3). */
      purgedAt: z.date().optional(),
      /**
       * A VM foi parada pelo plano de controle (suspensão ou cancelamento) e ainda não foi religada: o `tick` religa só
       * a VM que ele mesmo parou, e nunca uma parada à mão pelo responsável.
       */
      nodeStoppedAt: z.date().optional(),
      /**
       * O plano de controle pediu à Google para parar a VM (antes da chamada, CP-11) e ela ainda não foi confirmada
       * parada e religada. Com ele, um cliente reativado no meio da parada é religado (pelo passo ou pelo `tick`), mesmo
       * que o pedido de ligar se perca.
       */
      nodeStopRequestedAt: z.date().optional(),
      /** Contrato direto: o cancelamento marcado pelo responsável para uma data futura (o `tick` cancela nela). */
      cancelScheduledFor: z.date().optional(),
      run: lifecycleRunSchema.optional(),
    })
    .optional(),
  lock: lockSchema.optional(),
  /**
   * Onde o cliente roda, só para o da célula compartilhada (CE-06; a escolha da célula é do CE-15): nunca muda sozinho,
   * e é por ele que um relatório da célula é aceito só sobre os clientes dela.
   */
  placement: tenantPlacementSchema.optional(),
  /** O canal com a célula (CE-06): a geração mandada e a aplicada, e os agregados do `tenant.status`. */
  cell: tenantCellChannelSchema.optional(),
  createdAt: z.date(),
  updatedAt: z.date(),
});

/**
 * O documento com as amarras entre os campos: o ambiente na infraestrutura do cliente é só de contrato direto, com a
 * licença da tabela (`self_hosted`), e o estado de espera da instalação é só dele; os valores de contrato também são só
 * do contrato direto, com a referência igual ao mensal da cotação gravada. Um documento fora disso não é lido
 * nem gravado.
 */
export const tenantSchema = tenantObjectSchema.superRefine((tenant, ctx) => {
  const customer = tenant.hosting === 'customer';
  if (customer && tenant.billing?.mode !== 'contract') {
    ctx.addIssue({ code: 'custom', path: ['hosting'], message: 'só contrato direto roda no cliente' });
  }
  if (customer && tenant.configuration.mode !== MODE_OF_HOSTING.customer) {
    ctx.addIssue({
      code: 'custom',
      path: ['configuration', 'mode'],
      message: 'o modo do cliente é self_hosted',
    });
  }
  if (tenant.contractPricing !== undefined) {
    if (tenant.billing?.mode !== 'contract') {
      ctx.addIssue({
        code: 'custom',
        path: ['contractPricing'],
        message: 'valores de contrato só no contrato direto',
      });
    }
    if (tenant.contractPricing.reference.monthlyTotal !== tenant.pricing.monthlyTotal) {
      ctx.addIssue({
        code: 'custom',
        path: ['contractPricing', 'reference', 'monthlyTotal'],
        message: 'a referência é o mensal da cotação',
      });
    }
  }
  if (tenant.contractTerm !== undefined && tenant.billing?.mode !== 'contract') {
    ctx.addIssue({ code: 'custom', path: ['contractTerm'], message: 'vigência só no contrato direto' });
  }
  if (!customer && tenant.state === 'waiting_customer_install') {
    ctx.addIssue({ code: 'custom', path: ['state'], message: 'estado só do ambiente no cliente' });
  }
  if (!customer && tenant.enrollment !== undefined) {
    ctx.addIssue({ code: 'custom', path: ['enrollment'], message: 'registro só do ambiente no cliente' });
  }
  const current = publicSubdomainOf(tenant);
  if (tenant.placement !== undefined && tenant.publicSubdomain !== undefined) {
    // O canal da célula amarra os endereços ao slug (`cellTenantStateSchema`, `api-<slug>.` e `<slug>.control.`).
    ctx.addIssue({
      code: 'custom',
      path: ['publicSubdomain'],
      message: 'na célula, o endereço é o slug',
    });
  }
  if (tenant.publicSubdomain === tenant.slug) {
    ctx.addIssue({
      code: 'custom',
      path: ['publicSubdomain'],
      message: 'igual ao slug: o campo fica ausente',
    });
  }
  const previous = (tenant.previousPublicSubdomains ?? []).map((entry) => entry.subdomain);
  if (previous.includes(current) || new Set(previous).size !== previous.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['previousPublicSubdomains'],
      message: 'os anteriores são outros, sem repetir',
    });
  }
});

export type Tenant = z.infer<typeof tenantSchema>;

export interface TenantRecord extends Tenant {
  id: string;
}

/** Documento `tenants/{id}/transitions/{auto}`: o histórico de estados, com o evento da Stripe que o causou. */
export const transitionSchema = z.strictObject({
  from: tenantStateSchema.nullable(),
  to: tenantStateSchema,
  reason: z.string().min(1).max(200),
  eventId: stripeId.optional(),
  at: z.date(),
});

export type TenantTransition = z.infer<typeof transitionSchema>;

/** O contrato como um aditivo o encontrou ou deixou: onde roda, o contratado, os limites do nó, os preços e a vigência. */
export const contractTermsSnapshotSchema = z.strictObject({
  hosting: z.enum(HOSTINGS),
  configuration: configurationSchema,
  limits: nodeLimitsSchema,
  pricing: orderPricingSchema,
  contractPricing: contractPricingSchema.optional(),
  contractTerm: contractTermSchema.optional(),
});
export type ContractTermsSnapshot = z.infer<typeof contractTermsSnapshotSchema>;

/** A observação do responsável num aditivo: até 500 caracteres, sem caractere de controle. */
export const AMENDMENT_NOTE_MAX_LENGTH = 500;

/**
 * Documento `tenants/{id}/amendments/{ULID}`: um aditivo do contrato direto (`TenantStore.amend`), com quem fez
 * (`by`, o e-mail do responsável), quando, a observação opcional, o contrato antes e depois e o estado antes e depois
 * (muda só quando o aditivo troca onde o ambiente roda). `nodeLimitsPending`: os limites do nó mudaram com o ambiente
 * já instalado (a VM gerenciada já recebeu os dela, ou a VM do cliente já se registrou): o nó em execução continua com os
 * anteriores até eles serem aplicados nele. Nunca segredo: só valores do contrato. Mesma vida do cliente.
 */
export const contractAmendmentSchema = z.strictObject({
  at: z.date(),
  by: z.email().max(254),
  note: z.string().min(1).max(AMENDMENT_NOTE_MAX_LENGTH).optional(),
  before: contractTermsSnapshotSchema,
  after: contractTermsSnapshotSchema,
  stateBefore: tenantStateSchema,
  stateAfter: tenantStateSchema,
  nodeLimitsPending: z.boolean(),
});
export type ContractAmendment = z.infer<typeof contractAmendmentSchema>;

/** Estado da nota fiscal de serviço de uma fatura (plano §4f): `manual` na v1, sem emissor automático. */
export const NFSE_STATUSES = ['manual', 'pending', 'issued'] as const;

/**
 * Documento `tenants/{id}/invoices/{invoiceId}` (plano §3 e §4f): a fatura paga, como a releitura na Stripe a
 * mostrou. Guardado por 5 anos (obrigação fiscal). O período é o do serviço cobrado (o das linhas da fatura). A NFS-e
 * nasce `manual` e só o responsável a muda: a releitura de uma fatura já gravada nunca mexe em `nfse`.
 */
export const invoiceSchema = z.strictObject({
  amount: z.number().int().min(0),
  currency: z.string().regex(/^[a-z]{3}$/),
  status: z.string().min(1).max(32),
  billingReason: z.string().min(1).max(64).optional(),
  subscriptionId: stripeId.optional(),
  periodStart: z.date().optional(),
  periodEnd: z.date().optional(),
  paidAt: z.date().optional(),
  hostedInvoiceUrl: z
    .url({ protocol: /^https$/ })
    .max(2048)
    .optional(),
  paymentMethodType: z.enum(['card', 'boleto']).optional(),
  nfse: z.strictObject({ status: z.enum(NFSE_STATUSES), number: z.string().min(1).max(64).optional() }),
  createdAt: z.date(),
  updatedAt: z.date(),
});

export type InvoiceDocument = z.infer<typeof invoiceSchema>;

/**
 * O pedido feito no checkout (CP-03), guardado na reserva até virar cliente: é o que a Stripe não guarda (o CNPJ não
 * vai à sessão, e a Stripe não coleta CNPJ do Brasil) e o que o `checkout.session.completed` (CP-04) copia para o
 * tenant. A configuração, os limites e o preço saem da cotação gravada (nunca do que o site mandou) e são copiados como
 * vieram, sem regra em cima (a tabela de preços pode mudar). Some com a reserva: o TTL apaga a reserva vencida, e a
 * liberação e a tomada (`taken`) regravam o documento sem ele.
 */
export const slugOrderSchema = z.strictObject({
  configuration: configurationSchema,
  limits: nodeLimitsSchema,
  pricing: orderPricingSchema,
  company: z.strictObject({ legalName: shortText, cnpj: cnpjSchema }),
  adminEmail: z.email(),
  consent: z.strictObject({ termsVersion: shortText, privacyVersion: shortText, dpaVersion: shortText }),
});

export type SlugOrder = z.infer<typeof slugOrderSchema>;

/**
 * O pedido como a reserva o guarda, na LEITURA: o de hoje ou um gravado antes da troca do modelo de preço (10/11/2026),
 * com a configuração do modelo anterior. Uma reserva aberta antes do deploy e paga depois (o boleto leva dias) precisa
 * continuar legível, senão o `checkout.session.completed` falharia ao ler o subdomínio e o cliente pago nunca seria
 * criado (e a repetição do evento falharia igual). Pedido novo é sempre gravado com `slugOrderSchema` (só o modelo de
 * hoje: `CheckoutStore.reserve`); o cliente aceita as duas configurações (`contractedConfigurationSchema`).
 */
export const storedSlugOrderSchema = slugOrderSchema.extend({ configuration: contractedConfigurationSchema });

export type StoredSlugOrder = z.infer<typeof storedSlugOrderSchema>;

/**
 * Documento `slugs/{slug}` (plano §3): o checkout reserva o subdomínio (`reserved`, com o `tenantId` novo, o pedido,
 * `expiresAt` de 2 h 30 para o TTL e, depois de criada, o `checkoutSessionId` da sessão) e o
 * `checkout.session.completed` o toma para o cliente (`taken`, com o mesmo `tenantId`, sem `expiresAt` nem o pedido).
 * Fica `released` (volta a aceitar reserva) uma reserva desfeita (a Stripe falhou depois dela, ou a sessão venceu:
 * `checkout.session.expired`) e o subdomínio de um cliente cancelado que nunca provisionou nada (boleto do 1.º ciclo
 * vencido, CP-04). O id do documento é o próprio slug: dois clientes nunca nascem com o mesmo subdomínio, porque o
 * segundo `TenantStore.create` encontra o documento `taken` (ou falha no commit do `create`).
 */
export const slugDocumentSchema = z.strictObject({
  state: z.enum(['reserved', 'taken', 'released']),
  tenantId: z.string().regex(ULID_PATTERN).optional(),
  checkoutSessionId: stripeId.optional(),
  order: storedSlugOrderSchema.optional(),
  /**
   * O rótulo é só um endereço público do cliente (`publicSubdomain` ou um anterior), não o slug
   * dele. Para a unicidade, tanto faz: o documento tomado bloqueia o nome para qualquer outro cliente e para o checkout.
   */
  publicAddress: z.literal(true).optional(),
  updatedAt: z.date(),
  expiresAt: z.date().optional(),
});

export type SlugDocument = z.infer<typeof slugDocumentSchema>;

/**
 * O subdomínio está livre: sem documento, liberado, ou reservado com o prazo vencido (o TTL ainda não o apagou). Uma
 * reserva sem `expiresAt` nunca vence (não deveria existir; na dúvida, ocupado). `taken` nunca fica livre.
 */
export function isSlugFree(current: SlugDocument | undefined, now: Date): boolean {
  if (current === undefined || current.state === 'released') return true;
  if (current.state === 'taken') return false;
  return current.expiresAt !== undefined && current.expiresAt.getTime() <= now.getTime();
}

/** Como o cliente é cobrado; sem o campo, `stripe` (todo cliente do checkout). */
export function billingModeOf(tenant: Pick<Tenant, 'billing'>): BillingMode {
  return tenant.billing?.mode ?? 'stripe';
}

/** Onde o ambiente roda; sem o campo, `verax` (todo cliente do checkout e os contratos diretos de antes da escolha). */
export function hostingOf(tenant: Pick<Tenant, 'hosting'>): Hosting {
  return tenant.hosting ?? 'verax';
}

/**
 * O rótulo do endereço público do cliente (o painel e a API): `publicSubdomain` ou, sem ele, o slug. Todo endereço que
 * sai do plano de controle (e-mail, console, frota, provisionamento) parte daqui; o slug fica para os nomes internos.
 */
export function publicSubdomainOf(tenant: Pick<Tenant, 'slug' | 'publicSubdomain'>): string {
  return tenant.publicSubdomain ?? tenant.slug;
}

/**
 * Todos os rótulos públicos que são deste cliente: o de agora e os anteriores, sem repetir. A exclusão apaga o DNS de
 * todos (nenhum deles é de outro cliente: ficam tomados em `slugs/{rótulo}` por este).
 */
export function publicSubdomainsHeldBy(
  tenant: Pick<Tenant, 'slug' | 'publicSubdomain' | 'previousPublicSubdomains'>,
): string[] {
  const labels = [
    publicSubdomainOf(tenant),
    ...(tenant.previousPublicSubdomains ?? []).map((entry) => entry.subdomain),
  ];
  return [...new Set(labels)];
}
