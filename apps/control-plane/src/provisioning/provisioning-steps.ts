import { randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { z } from 'zod';
import { statusPageUrl } from '../access/reveal-email.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import type { StepContext, StepInput } from '../internal/step-handler.js';
import { mailSenderConfigured } from '../mail/mail-sender.js';
import { TenantStore } from '../tenants/tenant-store.js';
import {
  billingModeOf,
  hostingOf,
  publicSubdomainOf,
  type Tenant,
  type TenantRecord,
} from '../tenants/tenant.schema.js';
import type { CloudflareApi, DesiredDnsRecord } from './cloudflare-api.js';
import { executorEnv, isTenantEmail, isTenantName, type RunKind } from './executor-env.js';
import { isExecutionName } from './google-apis.js';
import { nodeFitProblems } from './node-fit.js';
import { nodeSmtpPasswordSecret, readNodeSmtpPassword } from './node-mail.js';
import { loadPanelBundle, publishPanelRelease } from './panel-publish.js';
import {
  DefinitiveStepError,
  ProvisioningEngine,
  type ProvisioningStep,
  type ProvisioningStepName,
  type StepOutcome,
  type StepRun,
} from './provisioning-engine.js';
import {
  PROVISIONING_APIS,
  type ProvisioningApis,
  type ProvisioningSettings,
  resolveProvisioningSettings,
} from './provisioning-settings.js';
import { ProvisioningStore, type RunDocument, subnetCidrOf } from './provisioning-store.js';
import { readReleaseManifest, type ReleaseInfo } from './release-manifest.js';

const SECOND_MS = 1000;
const MINUTE_MS = 60 * SECOND_MS;
const HOUR_MS = 60 * MINUTE_MS;

/** Prazos de cada espera (plano §4c, com o que o PR-N7 mostrou sobre a instalação). */
export const WAITS = {
  /** O `apply` no Job: consulta a cada 30 s; o Job tem 30 min de prazo, e a espera, 35 min por execução. */
  terraform: { everyMs: 30 * SECOND_MS, limitMs: 35 * MINUTE_MS },
  /**
   * A VM instalando: a cada 60 s. O plano previa 40 min, mas a instalação lê o cofre do túnel por até 60 min e o Wazuh
   * tem até 40 min de partida (PR-N7): depois de 40 min a espera só avisa (`node_ready_slow`) e continua até 90 min.
   */
  nodeReady: { everyMs: MINUTE_MS, slowMs: 40 * MINUTE_MS, limitMs: 90 * MINUTE_MS },
  /** A API pelo túnel e o painel no endereço do Firebase: 10 tentativas a cada 30 s. */
  health: { everyMs: 30 * SECOND_MS, tries: 10 },
  /** O certificado do domínio do painel: a cada 2 min, aviso em 2 h, até 24 h. */
  domain: { everyMs: 2 * MINUTE_MS, slowMs: 2 * HOUR_MS, limitMs: 24 * HOUR_MS },
  /** A senha do primeiro admin no cofre (o nó a grava antes do `verax/ready`): a cada 60 s, 15 vezes. */
  bootstrap: { everyMs: MINUTE_MS, tries: 15 },
  /**
   * O registro da VM do cliente (`enrollment.wait`): a cada 60 s; o cliente instala quando puder, então o aviso
   * (`enrollment_slow`) vem em 3 dias e a parada (`enrollment_timeout`) em 30.
   */
  enrollment: { everyMs: MINUTE_MS, slowMs: 3 * 24 * HOUR_MS, limitMs: 30 * 24 * HOUR_MS },
} as const;

/** Limite do Firebase: 36 sites por projeto (o padrão conta). */
const SITES_PER_PROJECT = 36;
/** O serviço da API do nó na rede do Compose (o `cloudflared` a alcança pelo nome). */
const NODE_API_SERVICE = 'http://api:3000';
/** Códigos de recusa do `entrypoint.sh` que não mudam numa nova execução (`result.json`). */
const EXECUTOR_REFUSALS = new Set([
  'input_invalid',
  'node_sa_replacement',
  'action_refused',
  'plan_unreadable',
]);
const NODE_ERROR_PATTERN = /^[a-z][a-z_]{0,39}$/;
/** O código do `report error` da VM do cliente (o contrato do registro aceita dígitos). */
const ENROLLMENT_ERROR_PATTERN = /^[a-z][a-z0-9_]{0,39}$/;

/**
 * Os endereços do cliente (plano §4c, passo 1): o painel no Firebase e a API pelo túnel, a partir do rótulo público
 * (`publicSubdomainOf(tenant)`: o `publicSubdomain` ou, sem ele, o slug). Os nomes dos recursos (`vx-<slug>`, o site
 * `vxc-<slug>-<hex>`, o túnel) continuam no slug.
 */
export interface TenantHosts {
  panelHost: string;
  apiHost: string;
  webOrigin: string;
  apiOrigin: string;
}

export function tenantHosts(label: string, settings: ProvisioningSettings): TenantHosts {
  const panelHost = `${label}.${settings.panelDomainSuffix}`;
  const apiHost = `${settings.apiDomainPrefix}${label}.${settings.cloudflare.zoneName}`;
  return { panelHost, apiHost, webOrigin: `https://${panelHost}`, apiOrigin: `https://${apiHost}` };
}

/** Id de site do Firebase (global entre todos os projetos): `vxc-<slug>-<6 hexadecimais>`. */
export function newSiteId(slug: string): string {
  return `vxc-${slug}-${randomBytes(3).toString('hex')}`;
}

/** Os recursos do cliente com algo a mais (os outros campos ficam). */
function withResources(patch: NonNullable<Tenant['resources']>): (tenant: Tenant) => Tenant {
  return (tenant) => ({ ...tenant, resources: { ...tenant.resources, ...patch } });
}

function unionIds(existing: readonly string[] | undefined, added: readonly string[]): string[] {
  return [...new Set([...(existing ?? []), ...added])];
}

/** O que todo passo depois do `preflight` precisa: a configuração (que pode ter sido desligada) e a versão lida. */
function settingsOrFail(config: AppConfig): ProvisioningSettings {
  const result = resolveProvisioningSettings(config);
  if (!result.ready) throw new DefinitiveStepError('provisioning_disabled');
  return result.settings;
}

function releaseOf(run: RunDocument | undefined): ReleaseInfo {
  if (run?.release === undefined) throw new DefinitiveStepError('run_state_invalid');
  return run.release;
}

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new DefinitiveStepError('run_state_invalid');
  return value;
}

/** A base de cada passo: o motor faz a conferência, a trava, a fila e a falha; o passo só faz o trabalho. */
abstract class BaseStep implements ProvisioningStep {
  abstract readonly name: ProvisioningStepName;

  protected constructor(
    protected readonly engine: ProvisioningEngine,
    protected readonly config: AppConfig,
    protected readonly apis: ProvisioningApis,
  ) {}

  run(input: StepInput, context: StepContext): Promise<string> {
    return this.engine.run(this, input, context);
  }

  abstract execute(run: StepRun): Promise<StepOutcome>;
}

// --- 1. preflight -----------------------------------------------------------------------------------------------

/**
 * Configuração completa (senão `provisioning_disabled`, sem enfileirar nada), o que foi vendido cabe no nó, o manifesto
 * da versão conferido (assinatura e campos), a faixa de rede, o projeto do Firebase com vaga e os nomes. Nada é criado
 * fora do Firestore. Num `resume` depois de um `apply` começado (a VM pode existir, mesmo sem saídas gravadas), a
 * versão é a presa no cliente (`pinnedNodeVersion`), e não a de um `NODE_RELEASE` novo: uma versão nova nos metadados
 * não é instalada (PR-N7), e o `node.wait_ready` esperaria para sempre.
 */
@Injectable()
export class PreflightStep extends BaseStep {
  readonly name = 'preflight';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    private readonly store: ProvisioningStore,
    @InjectPinoLogger(PreflightStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, runId }: StepRun): Promise<StepOutcome> {
    const resolved = resolveProvisioningSettings(this.config);
    if (!resolved.ready) {
      this.logger.warn(
        { event: 'provisioning_unconfigured', tenantId: tenant.id, missing: resolved.missing },
        'provisionamento sem configuração',
      );
      throw new DefinitiveStepError('provisioning_disabled');
    }
    const settings = resolved.settings;
    const customer = hostingOf(tenant) === 'customer';
    if (!configurationFitsNode(tenant)) throw new DefinitiveStepError('configuration_unsupported');
    const adminEmail = tenant.adminEmail;
    if (
      adminEmail === undefined ||
      !isTenantEmail(adminEmail) ||
      adminEmail.toLowerCase() === settings.supportEmail.toLowerCase()
    ) {
      throw new DefinitiveStepError('admin_email_invalid');
    }
    // O checkout e o `customer.updated` já limitam a 120 (o nó recebe o nome inteiro, sem corte); só um cliente
    // gravado antes do limite chega aqui com mais, e para com o código, em vez de chegar ao executor ou ao nó.
    if (!isTenantName(tenant.company.legalName)) throw new DefinitiveStepError('tenant_name_invalid');
    if (billingModeOf(tenant) === 'contract' && !accessEmailConfigured(this.config)) {
      // O cliente de contrato direto só recebe o acesso pelo e-mail "ambiente pronto" (não passou pelo checkout, então
      // não tem a página de status aberta): sem o SMTP do cp-worker ou a página de status, não adianta criar o nó.
      throw new DefinitiveStepError('access_email_unconfigured');
    }

    const kind: RunKind = (tenant.provisioning?.attempts ?? 0) > 0 ? 'resume' : 'provision';
    await this.store.ensureRun(runId, tenant.id, kind);
    const nodeVersion = pinnedNodeVersion(tenant) ?? settings.nodeRelease;
    if (nodeVersion !== settings.nodeRelease) {
      // O responsável trocou a versão depois de um `apply` deste cliente: a VM pode já ter a anterior instalada.
      this.logger.info(
        { event: 'node_release_pinned', tenantId: tenant.id, nodeVersion, nodeRelease: settings.nodeRelease },
        'versão do nó mantida',
      );
    }
    const release = await readReleaseManifest(
      this.apis.storage,
      settings.releaseBucket,
      nodeVersion,
      this.apis.releaseKeys,
    );
    const nodeMail = await this.nodeMail(settings, tenant.id);
    await this.store.updateRun(runId, (run) => ({ ...run, release, nodeMail }));

    const firebaseProject = tenant.resources?.firebaseProject ?? (await this.pickFirebaseProject(settings));
    const siteId = tenant.resources?.siteId ?? newSiteId(tenant.slug);
    if (customer) {
      // Na VM do cliente: nem faixa de rede, nem zona, nem estado do Terraform. O projeto dos nós fica, porque o cofre
      // da senha do primeiro admin (`vx-<slug>-admin-bootstrap`) é o mesmo do gerenciado.
      return {
        kind: 'next',
        outputs: {
          nodeVersion,
          commit: release.commit,
          panelBundle: release.panel !== undefined,
          nodeMail: nodeMail !== undefined,
        },
        patch: (current) => ({
          ...withResources({
            nodesProject: settings.nodesProject,
            namePrefix: `vx-${current.slug}`,
            firebaseProject,
            siteId,
          })(current),
          provisioning: { ...(current.provisioning ?? { attempts: 0 }), nodeVersion },
        }),
      };
    }
    const subnetCidr = tenant.resources?.subnetCidr ?? subnetCidrOf(await this.store.allocateSubnetNumber());
    return {
      kind: 'next',
      outputs: {
        nodeVersion,
        commit: release.commit,
        panelBundle: release.panel !== undefined,
        nodeMail: nodeMail !== undefined,
      },
      patch: (current) => ({
        ...withResources({
          nodesProject: settings.nodesProject,
          zone: settings.nodesZone,
          namePrefix: `vx-${current.slug}`,
          subnetCidr,
          firebaseProject,
          siteId,
          tfstatePrefix: `tenants/${current.slug}`,
        })(current),
        provisioning: { ...(current.provisioning ?? { attempts: 0 }), nodeVersion },
      }),
    };
  }

  /**
   * O e-mail do nó desta execução. Sem `SMTP_HOST_NODES`, o nó nasce com `MAIL_TRANSPORT=none` e o provisionamento
   * segue (o aviso `node_mail_disabled` vai ao log). Com ele, a senha tem de estar no cofre do plano de controle, no
   * formato que o nó aceita, antes de qualquer recurso existir: um nó criado com o e-mail ligado e sem a senha não sobe,
   * e um criado sem o e-mail não o ganha depois (o `node.conf` é escrito na instalação). A senha é só conferida aqui.
   */
  private async nodeMail(settings: ProvisioningSettings, tenantId: string): Promise<RunDocument['nodeMail']> {
    if (settings.nodeMail === undefined) {
      this.logger.warn(
        { event: 'node_mail_disabled', tenantId },
        'nó sem e-mail: SMTP_HOST_NODES não está configurado, os avisos por e-mail do nó ficam desligados',
      );
      return undefined;
    }
    const read = await readNodeSmtpPassword(this.apis.secrets, settings.controlPlaneProject);
    if (!read.ok) throw new DefinitiveStepError(read.reason);
    return { ...settings.nodeMail };
  }

  /** O primeiro projeto do pool (na ordem da configuração) com menos de 36 sites. */
  private async pickFirebaseProject(settings: ProvisioningSettings): Promise<string> {
    for (const project of settings.firebaseProjects) {
      if ((await this.apis.firebase.countSites(project)) < SITES_PER_PROJECT) return project;
    }
    throw new DefinitiveStepError('firebase_pool_full');
  }
}

/**
 * A versão do nó que não pode mais mudar: a de um cliente cujo `apply` já começou (o `terraform.apply` a prende antes
 * de disparar o Job) ou cuja VM já está registrada. Um `apply` que criou a VM e falhou depois (ou cujas saídas não
 * chegaram) não grava `resources.instanceName`, mas a VM pode estar instalando aquela versão; trocar pela de um
 * `NODE_RELEASE` novo só mudaria os metadados (a instalação não atualiza sozinha, PR-N7), e o `node.wait_ready`
 * esperaria uma versão que nunca chega. Sem nenhum `apply` começado, `undefined`: vale a versão da configuração.
 */
export function pinnedNodeVersion(tenant: Tenant): string | undefined {
  const pinned =
    tenant.provisioning?.nodeVersionPinnedAt !== undefined || tenant.resources?.instanceName !== undefined;
  return pinned ? tenant.provisioning?.nodeVersion : undefined;
}

/**
 * O que o `envs/tenant` sabe criar hoje: o modo gerenciado, o porte P (perfil `standard`), sem agentes do Wazuh nas
 * instâncias do cliente (fora do CP-06) e com os limites nas faixas do nó (`node-fit.ts`, a mesma regra do console). O
 * resto para com `configuration_unsupported` para o responsável decidir, em vez de entregar menos do que foi vendido.
 * Na VM do cliente, o porte é a máquina dele e o modo é a licença: valem só os agentes e as faixas dos limites.
 */
export function configurationFitsNode(tenant: Tenant): boolean {
  return nodeFitProblems(tenant.configuration, tenant.limits, hostingOf(tenant)).length === 0;
}

/**
 * O e-mail "ambiente pronto" sai: o SMTP do cp-worker está completo e a página de status do site existe (o link de uso
 * único aponta para ela). É o único caminho do acesso de um cliente de contrato direto.
 */
export function accessEmailConfigured(config: AppConfig): boolean {
  return mailSenderConfigured(config) && statusPageUrl(config.SITE_SUCCESS_URL) !== undefined;
}

// --- 2. cloudflare.tunnel -----------------------------------------------------------------------------------------

/**
 * O túnel `vx-<slug>` (gerenciado pelo Cloudflare), o ingresso `api-<slug>` → `http://api:3000` e o CNAME com proxy
 * para `<id>.cfargotunnel.com` (um nível de subdomínio, dentro do certificado gratuito). Idempotente: procura pelo nome
 * antes de criar; o token não é lido aqui.
 */
@Injectable()
export class CloudflareTunnelStep extends BaseStep {
  readonly name = 'cloudflare.tunnel';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const cloudflare = this.apis.cloudflare(settings);
    const tunnel = await ensureTenantTunnel(cloudflare, tenant.slug);
    const { apiHost } = tenantHosts(publicSubdomainOf(tenant), settings);
    await cloudflare.putTunnelIngress(tunnel.id, apiHost, NODE_API_SERVICE);
    const recordId = await cloudflare.ensureDnsRecord(
      { type: 'CNAME', name: apiHost, content: `${tunnel.id}.cfargotunnel.com`, proxied: true },
      `verax-control: API do cliente ${tenant.slug}`,
    );
    return {
      kind: 'next',
      patch: (current) =>
        withResources({
          tunnelId: tunnel.id,
          dnsRecordIds: unionIds(current.resources?.dnsRecordIds, [recordId]),
        })(current),
    };
  }
}

/**
 * O túnel `vx-<slug>`: o que existe com esse nome ou um novo (dois pedidos ao mesmo tempo: o segundo acha o do
 * primeiro). Também o `claim` da VM do cliente o usa, se chegar antes deste passo: o token só existe com o túnel.
 */
export async function ensureTenantTunnel(cloudflare: CloudflareApi, slug: string): Promise<{ id: string }> {
  const name = `vx-${slug}`;
  const tunnel =
    (await cloudflare.findTunnel(name)) ??
    (await cloudflare.createTunnel(name)) ??
    (await cloudflare.findTunnel(name));
  if (tunnel === undefined) throw new DefinitiveStepError('cloudflare_tunnel_conflict');
  return tunnel;
}

// --- DNS do domínio do painel (passos 3 e 8) ---------------------------------------------------------------------

const RECORD_TYPES = new Set(['A', 'AAAA', 'CNAME', 'TXT']);
// eslint-disable-next-line no-control-regex -- recusa caractere de controle no conteúdo de um registro
const CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Cria no Cloudflare (sem proxy) os registros que o Firebase pede para o domínio do painel: os de
 * `requiredDnsUpdates.desired` e os da verificação do certificado. Só nomes dentro do domínio do painel deste cliente;
 * qualquer outro nome que a resposta trouxesse fica de fora (um nome da zona inteira não é do Firebase decidir).
 */
async function syncPanelDns(
  apis: ProvisioningApis,
  settings: ProvisioningSettings,
  tenant: TenantRecord,
  siteId: string,
  logger: PinoLogger,
): Promise<{
  recordIds: string[];
  status: Awaited<ReturnType<ProvisioningApis['firebase']['getCustomDomain']>>;
}> {
  const project = required(tenant.resources?.firebaseProject);
  const { panelHost } = tenantHosts(publicSubdomainOf(tenant), settings);
  const status = await apis.firebase.getCustomDomain(project, siteId, panelHost);
  const recordIds: string[] = [];
  const cloudflare = apis.cloudflare(settings);
  for (const record of status?.desiredRecords ?? []) {
    if (
      record.requiredAction !== undefined &&
      record.requiredAction !== 'ADD' &&
      record.requiredAction !== 'NONE'
    )
      continue;
    const name = record.domainName.replace(/\.$/, '').toLowerCase();
    const inside = name === panelHost || name.endsWith(`.${panelHost}`);
    if (!inside || !RECORD_TYPES.has(record.type) || record.rdata === '' || CONTROL.test(record.rdata)) {
      logger.warn(
        { event: 'panel_dns_record_skipped', tenantId: tenant.id, type: record.type },
        'registro ignorado',
      );
      continue;
    }
    const desired: DesiredDnsRecord = {
      type: record.type as DesiredDnsRecord['type'],
      name,
      // O ponto final de um nome (o destino de um CNAME) sai; o texto de um TXT vai como veio.
      content: record.type === 'CNAME' ? record.rdata.replace(/\.$/, '') : record.rdata,
      proxied: false,
    };
    recordIds.push(
      await cloudflare.ensureDnsRecord(desired, `verax-control: painel do cliente ${tenant.slug}`),
    );
  }
  return { recordIds, status };
}

// --- 3. firebase.site -------------------------------------------------------------------------------------------

/**
 * O site do painel (`vxc-<slug>-<hex>`) no projeto escolhido, o bundle da versão publicado com a CSP do cliente, o
 * domínio `<slug>.control...` e os registros que o Firebase pede. Sem o bundle no manifesto (o CP-09 ainda não o
 * publica), para com `panel_bundle_missing` antes de criar qualquer coisa no Firebase: o painel é o que o cliente abre
 * com a senha, e só uma versão nova resolve (decisão do CP-07, abaixo no STATUS).
 */
@Injectable()
export class FirebaseSiteStep extends BaseStep {
  readonly name = 'firebase.site';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    @InjectPinoLogger(FirebaseSiteStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, run }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const release = releaseOf(run);
    const panel = release.panel;
    if (panel === undefined) throw new DefinitiveStepError('panel_bundle_missing');
    const project = required(tenant.resources?.firebaseProject);
    let siteId = required(tenant.resources?.siteId);

    // O id do site é global no Firebase: um 409 de um site que não é deste projeto é de outro dono.
    for (let attempt = 0; ; attempt += 1) {
      const { created } = await this.apis.firebase.createSite(project, siteId);
      if (created || (await this.apis.firebase.siteExists(project, siteId))) break;
      if (attempt >= 2) throw new DefinitiveStepError('firebase_site_conflict');
      siteId = newSiteId(tenant.slug);
    }

    const { apiOrigin, panelHost } = tenantHosts(publicSubdomainOf(tenant), settings);
    const panelRelease = { release: release.release, panel };
    const result = await publishPanelRelease(
      this.apis.firebase,
      { siteId, slug: publicSubdomainOf(tenant), apiOrigin },
      panelRelease,
      () => loadPanelBundle(this.apis.storage, settings.releaseBucket, panelRelease),
    );
    if (result.published) {
      this.logger.info(
        { event: 'panel_published', tenantId: tenant.id, files: result.files, uploaded: result.uploaded },
        'painel publicado',
      );
    }
    await this.apis.firebase.createCustomDomain(project, siteId, panelHost);
    const { recordIds } = await syncPanelDns(
      this.apis,
      settings,
      { ...tenant, resources: { ...tenant.resources, siteId } },
      siteId,
      this.logger,
    );
    return {
      kind: 'next',
      patch: (current) =>
        withResources({ siteId, dnsRecordIds: unionIds(current.resources?.dnsRecordIds, recordIds) })(
          current,
        ),
    };
  }
}

// --- 4. terraform.apply -----------------------------------------------------------------------------------------

/**
 * Dispara o Job `cp-terraform` com as variáveis deste cliente (`executor-env.ts`, conferidas aqui e de novo no
 * `entrypoint.sh`). A execução fica gravada no documento do passo antes de avançar: uma entrega repetida não dispara
 * outra (um `apply` em dobro esperaria a trava do estado no bucket e não mudaria nada, mas gastaria minutos de Job).
 */
@Injectable()
export class TerraformApplyStep extends BaseStep {
  readonly name = 'terraform.apply';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    private readonly store: ProvisioningStore,
    private readonly tenants: TenantStore,
  ) {
    super(engine, config, apis);
  }

  async execute(stepRun: StepRun): Promise<StepOutcome> {
    const recorded = stepRun.step.outputs?.execution;
    if (typeof recorded !== 'string') {
      await this.pinNodeVersion(stepRun);
      const execution = await startApply(this.config, this.apis, stepRun);
      await this.store.updateStep(stepRun.runId, this.name, (current, now) => ({
        ...(current ?? this.store.newStep(now)),
        outputs: { ...current?.outputs, execution, executionSince: now.getTime(), executions: 1 },
        updatedAt: now,
      }));
    }
    return { kind: 'next', delayMs: WAITS.terraform.everyMs };
  }

  /**
   * Prende a versão desta execução no cliente antes de o Job existir (`pinnedNodeVersion`): se o `apply` criar a VM e
   * falhar depois, o `resume` instala a mesma versão, e não a de um `NODE_RELEASE` trocado no meio. Já presa, tem de
   * ser a da execução (o `preflight` a escolheu assim); outra é estado inconsistente, e nada é aplicado.
   */
  private async pinNodeVersion({ tenant, run, runId, now, requestId }: StepRun): Promise<void> {
    const version = releaseOf(run).release;
    const pinned = pinnedNodeVersion(tenant);
    if (pinned !== undefined && pinned !== version) throw new DefinitiveStepError('node_version_conflict');
    const result = await this.tenants.change(tenant.id, (current) => {
      if (current.state !== 'provisioning' || current.provisioning?.runId !== runId) return undefined;
      if (
        current.provisioning.nodeVersionPinnedAt !== undefined &&
        current.provisioning.nodeVersion === version
      ) {
        return undefined;
      }
      return {
        reason: 'provisioning_node_version_pinned',
        audit: { actor: 'system', requestId },
        mutate: (t) => ({
          ...t,
          provisioning: {
            ...(t.provisioning ?? { attempts: 0 }),
            nodeVersion: version,
            nodeVersionPinnedAt: t.provisioning?.nodeVersionPinnedAt ?? now,
          },
        }),
      };
    });
    const current = result.tenant;
    if (current.state !== 'provisioning' || current.provisioning?.runId !== runId) {
      // Suspenso, cancelado ou retomado em outra execução entre a leitura e agora: nada de Job; a repetição da task
      // vê o estado novo e para.
      throw new Error('cliente fora desta execução do provisionamento');
    }
  }
}

/** Monta as variáveis da execução e dispara o Job; devolve o nome curto da execução. */
async function startApply(
  config: AppConfig,
  apis: ProvisioningApis,
  { tenant, run, runId }: StepRun,
): Promise<string> {
  const settings = settingsOrFail(config);
  const release = releaseOf(run);
  const hosts = tenantHosts(publicSubdomainOf(tenant), settings);
  const env = executorEnv({
    action: 'apply',
    kind: run?.kind ?? 'provision',
    runId,
    slug: tenant.slug,
    plan: 'enterprise',
    limits: {
      maxCloudAccounts: tenant.limits.maxCloudAccounts,
      maxUsers: tenant.limits.maxUsers,
      monthlyGib: tenant.limits.monthlyGib,
      historyDays: tenant.limits.historyDays,
    },
    nodeVersion: release.release,
    nodePackageSha256: release.packageSha256,
    webOrigin: hosts.webOrigin,
    apiOrigin: hosts.apiOrigin,
    mailFrom: settings.mailFromNodes,
    subnetCidr: required(tenant.resources?.subnetCidr),
    adminEmail: required(tenant.adminEmail),
    tenantName: tenant.company.legalName,
    supportEmail: settings.supportEmail,
    imagesRepository: settings.imagesRepository,
    ...(run?.nodeMail === undefined ? {} : { nodeMail: run.nodeMail }),
  });
  return apis.runJobs.run(settings.job, env);
}

// --- 5. terraform.wait ------------------------------------------------------------------------------------------

/** As saídas do `envs/tenant` que o executor grava em `outputs.json` (nada de segredo nem dado pessoal). */
const terraformOutputsSchema = z.object({
  name_prefix: z.string().max(64),
  instance_name: z.string().regex(/^[a-z][a-z0-9-]{0,62}$/),
  zone: z.string().regex(/^[a-z]+-[a-z]+[0-9]-[a-z]$/),
  nat_ip: z.ipv4(),
  service_account_email: z.string().max(120),
  service_account_unique_id: z.string().regex(/^[0-9]{1,32}$/),
  secrets: z.record(z.string().max(40), z.string().max(80)),
  backups_bucket: z.string().max(80),
});
const executorResultSchema = z.object({
  status: z.enum(['succeeded', 'failed', 'refused', 'invalid']),
  code: z.string().regex(/^[a-z][a-z_]{0,39}$/),
});

/**
 * Consulta a execução a cada 30 s. Concluída: lê `runs/<slug>/<runId>/<execução>/outputs.json` (o cp-worker só lê
 * `runs/`) e guarda os recursos. Falhou: uma recusa do executor (`result.json`: variável fora do formato, a conta de
 * serviço do nó sendo recriada) para de vez; outra falha dispara o `apply` mais uma vez (o Terraform é idempotente) e,
 * na segunda, para com `terraform_failed`. Passou de 35 min, também conta como falha.
 */
@Injectable()
export class TerraformWaitStep extends BaseStep {
  readonly name = 'terraform.wait';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    private readonly store: ProvisioningStore,
    @InjectPinoLogger(TerraformWaitStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute(stepRun: StepRun): Promise<StepOutcome> {
    const { tenant, runId, now } = stepRun;
    const settings = settingsOrFail(this.config);
    const own = stepRun.step.outputs ?? {};
    const applied = (await this.store.getStep(runId, 'terraform.apply'))?.outputs ?? {};
    const execution = typeof own.execution === 'string' ? own.execution : applied.execution;
    const since = typeof own.executionSince === 'number' ? own.executionSince : applied.executionSince;
    const executions = typeof own.executions === 'number' ? own.executions : 1;
    if (typeof execution !== 'string' || !isExecutionName(execution) || typeof since !== 'number') {
      throw new DefinitiveStepError('run_state_invalid');
    }
    let state = await this.apis.runJobs.executionState(settings.job, execution);
    if (state === 'running' && now.getTime() - since >= WAITS.terraform.limitMs) state = 'failed';
    if (state === 'running') return { kind: 'wait', delayMs: WAITS.terraform.everyMs };

    const prefix = `runs/${tenant.slug}/${runId}/${execution}`;
    if (state === 'succeeded') {
      const raw = await this.apis.storage.read(settings.tfstateBucket, `${prefix}/outputs.json`, 64 * 1024);
      if (raw === undefined) throw new DefinitiveStepError('terraform_outputs_missing');
      const outputs = parseOutputs(raw, tenant.slug);
      return {
        kind: 'next',
        outputs: { execution, executions },
        patch: withResources({
          instanceName: outputs.instance_name,
          zone: outputs.zone,
          natIp: outputs.nat_ip,
          serviceAccountUniqueId: outputs.service_account_unique_id,
          backupsBucket: outputs.backups_bucket,
        }),
      };
    }
    const result = await this.apis.storage.read(settings.tfstateBucket, `${prefix}/result.json`, 4 * 1024);
    const code =
      result === undefined ? undefined : executorResultSchema.safeParse(tryJson(result)).data?.code;
    this.logger.warn(
      {
        event: 'terraform_execution_failed',
        tenantId: tenant.id,
        execution,
        executions,
        code: code ?? 'unknown',
      },
      'execução do Terraform falhou',
    );
    if (code !== undefined && EXECUTOR_REFUSALS.has(code))
      throw new DefinitiveStepError(`terraform_refused:${code}`);
    if (executions >= 2) throw new DefinitiveStepError('terraform_failed');
    const retried = await startApply(this.config, this.apis, stepRun);
    return {
      kind: 'wait',
      delayMs: WAITS.terraform.everyMs,
      outputs: { execution: retried, executionSince: now.getTime(), executions: executions + 1 },
    };
  }
}

function tryJson(raw: Buffer): unknown {
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch {
    return undefined;
  }
}

/** As saídas conferidas: o prefixo tem de ser o deste cliente, e o cofre do túnel, o dele. */
function parseOutputs(raw: Buffer, slug: string): z.infer<typeof terraformOutputsSchema> {
  const parsed = terraformOutputsSchema.safeParse(tryJson(raw));
  if (
    !parsed.success ||
    parsed.data.name_prefix !== `vx-${slug}` ||
    parsed.data.secrets['cloudflare-tunnel-token'] !== `vx-${slug}-cloudflare-tunnel-token`
  ) {
    throw new DefinitiveStepError('terraform_outputs_invalid');
  }
  return parsed.data;
}

// --- 6. secrets.smtp_password -----------------------------------------------------------------------------------

/**
 * Com o e-mail do nó ligado nesta execução (`run.nodeMail`, decidido no `preflight`), lê a senha da caixa de envio dos
 * nós no cofre do plano de controle (`cp-nodes-smtp-password`, `secretAccessor`) e a grava como versão nova de
 * `vx-<slug>-smtp-password` (`secretVersionAdder`, a única permissão do cp-worker nesse cofre: não lê de volta). A
 * instalação do nó espera essa versão antes de subir (`boot-install.sh`), por isso o passo vem logo depois do `apply`.
 * Sem o e-mail, não faz nada. A senha vive só na memória deste passo (e na máscara do logger); uma repetição depois
 * de gravar e antes de avançar grava de novo (uma versão a mais, inofensiva, como o token do túnel).
 */
@Injectable()
export class NodeSmtpPasswordStep extends BaseStep {
  readonly name = 'secrets.smtp_password';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    @InjectPinoLogger(NodeSmtpPasswordStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, run, now }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    if (run?.nodeMail === undefined) return { kind: 'next', outputs: { nodeMail: false } };
    const read = await readNodeSmtpPassword(this.apis.secrets, settings.controlPlaneProject);
    if (!read.ok) throw new DefinitiveStepError(read.reason);
    await this.apis.secrets.addVersion(
      settings.nodesProject,
      nodeSmtpPasswordSecret(tenant.slug),
      read.password,
    );
    this.logger.info(
      { event: 'node_smtp_password_copied', tenantId: tenant.id },
      'senha do e-mail no cofre do nó',
    );
    return {
      kind: 'next',
      outputs: { nodeMail: true },
      patch: withResources({ nodeMailPasswordAt: now }),
    };
  }
}

// --- 7. secrets.tunnel_token ------------------------------------------------------------------------------------

/**
 * Lê o token do túnel no Cloudflare e o grava como versão nova de `vx-<slug>-cloudflare-tunnel-token`
 * (`secretVersionAdder`, a única permissão do cp-worker nesse cofre). O token vive só na memória deste passo, na máscara
 * do logger. Sem `versions.list` no cofre, o passo não sabe se já gravou: uma repetição depois de gravar e antes de
 * avançar grava o mesmo token de novo (uma versão a mais, inofensiva; decisão do CP-06).
 */
@Injectable()
export class TunnelTokenStep extends BaseStep {
  readonly name = 'secrets.tunnel_token';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const tunnelId = required(tenant.resources?.tunnelId);
    const cloudflare = this.apis.cloudflare(settings);
    const token = await cloudflare.tunnelToken(tunnelId);
    try {
      await this.apis.secrets.addVersion(
        settings.nodesProject,
        `vx-${tenant.slug}-cloudflare-tunnel-token`,
        token,
      );
    } finally {
      cloudflare.forgetTunnelToken(token);
    }
    return { kind: 'next', delayMs: WAITS.nodeReady.everyMs };
  }
}

// --- 8. node.wait_ready -----------------------------------------------------------------------------------------

/**
 * Lê os guest attributes da VM a cada 60 s: `verax/ready` igual à versão pedida → pronto (mesmo com um `verax/error`
 * antigo, se o `DELETE` do boot não o apagou, risco do PR-N7); `verax/error=<código>` → `node_error:<código>`. Depois de
 * 40 min só avisa; para com `ready_timeout` em 90 min.
 */
@Injectable()
export class NodeWaitReadyStep extends BaseStep {
  readonly name = 'node.wait_ready';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    @InjectPinoLogger(NodeWaitReadyStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, step, waitedMs }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const version = required(tenant.provisioning?.nodeVersion);
    const attributes = await this.apis.compute.guestAttributes(
      settings.nodesProject,
      required(tenant.resources?.zone),
      required(tenant.resources?.instanceName),
    );
    if (attributes.get('ready') === version) return { kind: 'next' };
    const error = attributes.get('error');
    if (error !== undefined) {
      throw new DefinitiveStepError(`node_error:${NODE_ERROR_PATTERN.test(error) ? error : 'unknown'}`);
    }
    if (waitedMs >= WAITS.nodeReady.limitMs) throw new DefinitiveStepError('ready_timeout');
    if (waitedMs >= WAITS.nodeReady.slowMs && step.outputs?.slowWarned !== true) {
      this.logger.warn({ event: 'node_ready_slow', tenantId: tenant.id }, 'nó ainda instalando');
      return { kind: 'wait', delayMs: WAITS.nodeReady.everyMs, outputs: { slowWarned: true } };
    }
    return { kind: 'wait', delayMs: WAITS.nodeReady.everyMs };
  }
}

// --- enrollment.wait (só na VM do cliente) ------------------------------------------------------------------------

/**
 * No lugar do Terraform, dos cofres e da espera da VM, quando o ambiente roda na VM do cliente: espera o `report ready`
 * da VM (`tenant.enrollment.readyAt`, gravado depois de a senha do primeiro admin estar no cofre), a cada 60 s. Um
 * `report error` para com `node_error:<código>` (pronto vale mais que um erro antigo, como no `node.wait_ready`). Em 3
 * dias só avisa (`enrollment_slow`); em 30, para com `enrollment_timeout` (um código novo no console recomeça).
 */
@Injectable()
export class EnrollmentWaitStep extends BaseStep {
  readonly name = 'enrollment.wait';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    @InjectPinoLogger(EnrollmentWaitStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  execute({ tenant, step, waitedMs }: StepRun): Promise<StepOutcome> {
    settingsOrFail(this.config);
    const enrollment = tenant.enrollment;
    if (enrollment?.readyAt !== undefined) return Promise.resolve({ kind: 'next' });
    const error = enrollment?.lastError?.code;
    if (error !== undefined) {
      const code = ENROLLMENT_ERROR_PATTERN.test(error) ? error : 'unknown';
      return Promise.reject(new DefinitiveStepError(`node_error:${code}`));
    }
    if (waitedMs >= WAITS.enrollment.limitMs) {
      return Promise.reject(new DefinitiveStepError('enrollment_timeout'));
    }
    if (waitedMs >= WAITS.enrollment.slowMs && step.outputs?.slowWarned !== true) {
      this.logger.warn({ event: 'enrollment_slow', tenantId: tenant.id }, 'VM do cliente ainda sem registro');
      return Promise.resolve({
        kind: 'wait',
        delayMs: WAITS.enrollment.everyMs,
        outputs: { slowWarned: true },
      });
    }
    return Promise.resolve({ kind: 'wait', delayMs: WAITS.enrollment.everyMs });
  }
}

// --- 9. node.health ---------------------------------------------------------------------------------------------

/** A API pelo túnel (`/health` e `/health/ready`) e o painel no endereço do Firebase com HSTS: 10 tentativas de 30 s. */
@Injectable()
export class NodeHealthStep extends BaseStep {
  readonly name = 'node.health';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, poll }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const { apiOrigin } = tenantHosts(publicSubdomainOf(tenant), settings);
    const siteOrigin = `https://${required(tenant.resources?.siteId)}.web.app`;
    if (
      (await this.apis.probe.apiHealthy(apiOrigin)) &&
      (await this.apis.probe.panelServesHsts(siteOrigin))
    ) {
      return { kind: 'next' };
    }
    if (poll + 1 >= WAITS.health.tries) throw new DefinitiveStepError('health_failed');
    return { kind: 'wait', delayMs: WAITS.health.everyMs };
  }
}

// --- 10. panel.domain_wait --------------------------------------------------------------------------------------

/**
 * O domínio do painel a cada 2 min até o certificado e o host ficarem ativos (`CERT_ACTIVE` e `HOST_ACTIVE`), criando
 * no Cloudflare os registros que o Firebase passar a pedir. Em 2 h, avisa (`panel_domain_slow`; a página de status já
 * diz "o endereço está sendo emitido"); em 24 h, para com `domain_timeout`.
 */
@Injectable()
export class PanelDomainWaitStep extends BaseStep {
  readonly name = 'panel.domain_wait';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
    @InjectPinoLogger(PanelDomainWaitStep.name) private readonly logger: PinoLogger,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, step, waitedMs }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const siteId = required(tenant.resources?.siteId);
    const { recordIds, status } = await syncPanelDns(this.apis, settings, tenant, siteId, this.logger);
    const patch = (current: Tenant): Tenant =>
      withResources({ dnsRecordIds: unionIds(current.resources?.dnsRecordIds, recordIds) })(current);
    if (status === undefined) {
      // O domínio sumiu do site (apagado à mão): cria de novo e espera.
      const { panelHost } = tenantHosts(publicSubdomainOf(tenant), settings);
      await this.apis.firebase.createCustomDomain(
        required(tenant.resources?.firebaseProject),
        siteId,
        panelHost,
      );
    } else if (status.certState === 'CERT_ACTIVE' && status.hostState === 'HOST_ACTIVE') {
      return {
        kind: 'next',
        patch: (current) => withResources({ panelDomainActive: true })(patch(current)),
      };
    }
    if (waitedMs >= WAITS.domain.limitMs) throw new DefinitiveStepError('domain_timeout');
    if (waitedMs >= WAITS.domain.slowMs && step.outputs?.slowWarned !== true) {
      this.logger.warn(
        { event: 'panel_domain_slow', tenantId: tenant.id },
        'certificado do painel demorando',
      );
      return { kind: 'wait', delayMs: WAITS.domain.everyMs, patch, outputs: { slowWarned: true } };
    }
    return { kind: 'wait', delayMs: WAITS.domain.everyMs, patch };
  }
}

// --- 11. access.ready -------------------------------------------------------------------------------------------

/**
 * Confirma que a senha temporária do primeiro admin está no cofre (`vx-<slug>-admin-bootstrap`, versão `latest`
 * habilitada; o estado, sem ler o conteúdo) e leva o cliente a `waiting_customer_connection`: a página de status passa a
 * oferecer "Mostrar acesso" (CP-05). O e-mail "ambiente pronto" é o plano B do CP-05 (48 h, pelo `tick`).
 */
@Injectable()
export class AccessReadyStep extends BaseStep {
  readonly name = 'access.ready';

  constructor(
    engine: ProvisioningEngine,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(PROVISIONING_APIS) apis: ProvisioningApis,
  ) {
    super(engine, config, apis);
  }

  async execute({ tenant, poll }: StepRun): Promise<StepOutcome> {
    const settings = settingsOrFail(this.config);
    const state = await this.apis.secrets.latestVersionState(
      settings.nodesProject,
      `vx-${tenant.slug}-admin-bootstrap`,
    );
    if (state === 'ENABLED') return { kind: 'finish' };
    if (poll + 1 >= WAITS.bootstrap.tries) throw new DefinitiveStepError('bootstrap_missing');
    return { kind: 'wait', delayMs: WAITS.bootstrap.everyMs };
  }
}

/**
 * Os onze passos, na ordem do plano (mais o `secrets.smtp_password`, do e-mail dos nós), e a espera do registro da VM
 * do cliente, que só a sequência reduzida usa (`CUSTOMER_PROVISIONING_STEPS`).
 */
export const PROVISIONING_STEP_CLASSES = [
  PreflightStep,
  CloudflareTunnelStep,
  FirebaseSiteStep,
  TerraformApplyStep,
  TerraformWaitStep,
  NodeSmtpPasswordStep,
  TunnelTokenStep,
  NodeWaitReadyStep,
  EnrollmentWaitStep,
  NodeHealthStep,
  PanelDomainWaitStep,
  AccessReadyStep,
] as const;
