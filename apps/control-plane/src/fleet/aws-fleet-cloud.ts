import type { AwsApi } from '../aws/aws-api.js';
import { DefinitiveStepError } from '../provisioning/provisioning-engine.js';
import {
  MAX_BUNDLE_BYTES,
  openPanelBundle,
  type PanelBundle,
  siteHostingConfig,
} from '../provisioning/panel-bundle.js';
import { memoizedBundle } from '../provisioning/panel-publish.js';
import { readReleaseManifest } from '../provisioning/release-manifest.js';
import type { FleetCloud, NodeReleaseRequest } from './fleet-cloud.js';
import { ReleaseWithoutPanelError } from './fleet-cloud.js';
import {
  apiOriginOf,
  type ExcludedNode,
  type FleetHosts,
  type FleetPlan,
  type PlannedNode,
} from './fleet-plan.js';
import {
  type AwsNodeTarget,
  type NodeTarget,
  type PanelTarget,
  type RolloutRelease,
  SLUG_PATTERN,
} from './fleet.schema.js';
/** O que a frota lê dos releases (o GitHub em produção). */
export type ReleaseSource = Pick<GithubReleases, 'read' | 'listReleases'>;
import type { GithubReleases } from './github-releases.js';
import {
  findHeaderRulesLine,
  headerRulesLine,
  invalidationPathsFor,
  planSiteUpload,
  type SiteUpload,
  SiteConfigError,
  staleSiteKeys,
} from './s3-site.js';

/**
 * A frota na AWS (`CP_PLATFORM=aws`, decisão de 02/12/2026): os destinos saem das próprias contas, não do registro de
 * células e clientes da GCP.
 *
 * - **Nós** (conta Servidores): as EC2 com a etiqueta `verax-node` (o slug; `infra/aws/modules/node`). O nó `verax` (a
 *   própria Verax) é a canária (onda 0); os dos clientes vêm por último (onda 2). Pedir a versão é gravar
 *   `/verax/nodes/<slug>/config/release` no SSM e mandar o documento `verax-node-update` (Run Command), que baixa o
 *   `verax-install.sh` da versão, confere o SHA-256 do manifesto assinado e roda `--atualizar` (o instalador confere de
 *   novo a assinatura e faz o backup antes). O andamento é o do próprio comando (o comentário leva o id do pedido).
 * - **Demonstração** (onda 1): sem nó; "atualizar" é publicar o build de demonstração da versão (`demo-<commit>.tar.gz`
 *   do release) no bucket dela e invalidar a CloudFront. O pedido e a versão ficam nos metadados do `index.html`.
 * - **Endereços**: a etiqueta é o slug (o id interno: o SSM, o nome da EC2); a API e a pasta do painel são as do
 *   endereço público do cliente (`publicLabels`, do registro dos clientes; sem entrada, o próprio slug).
 * - **Painel de cada nó**: a pasta `sites/<rótulo público>/` do bucket dos painéis, depois do nó, só se a função viewer-response
 *   no ar já tiver as regras de cabeçalho (a CSP) desta versão; senão, `panel_function_outdated` (aplique o
 *   `infra/aws/envs/panel` com a função gerada de novo).
 *
 * Volta de versão (rollback) não existe no nó na AWS: o instalador recusa descer (`downgrade_refused`), e a frota recusa
 * antes (`aws_rollback_unsupported`). A janela de manutenção também não (`aws_window_unsupported`).
 */
export interface AwsFleetSettings {
  panelBucket: string;
  panelDistribution: string;
  panelFunction: string;
  /** A demonstração: o bucket e a distribuição (sem eles, ela fica fora da frota). */
  demoBucket?: string;
  demoDistribution?: string;
  demoOrigin: string;
  /** O documento do SSM que atualiza um nó (`infra/aws/envs/nodes`). */
  updateDocument: string;
  /** O slug do nó da própria Verax (a canária). */
  veraxSlug: string;
}

const NODE_TAG = 'verax-node';
const DEMO_KEY = 'demo';
const INDEX_KEY = 'index.html';
const COMMAND_STATES: Readonly<Record<string, string>> = {
  Pending: 'installing',
  InProgress: 'installing',
  Delayed: 'installing',
  Success: 'ok',
  Cancelled: 'failed',
  Cancelling: 'failed',
  TimedOut: 'failed',
  Failed: 'failed',
  DeliveryTimedOut: 'failed',
  ExecutionTimedOut: 'failed',
  Undeliverable: 'failed',
  Terminated: 'failed',
};
const UPLOAD_CONCURRENCY = 6;
const HEALTH_TIMEOUT_MS = 10_000;

/** A linha de erro do verax-install.sh (`fail`): `verax-install: ERRO (<código>): <motivo>`. */
const INSTALLER_ERROR = /verax-install: ERRO \(([a-z][a-z0-9_]{0,39})\):/g;

interface CommandInvocation {
  commandId: string;
  comment: string;
  status: string;
  requestedAt: number;
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

async function inPool<T>(items: readonly T[], size: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(size, items.length) }, async () => {
      while (next < items.length) {
        const item = items[next] as T;
        next += 1;
        await fn(item);
      }
    }),
  );
}

export class AwsFleetCloud implements FleetCloud {
  constructor(
    private readonly aws: AwsApi,
    private readonly releases: ReleaseSource,
    private readonly settings: AwsFleetSettings,
    private readonly fetchFn: typeof fetch = fetch,
    /** As chaves públicas de release (as do repositório; o teste passa as dele). */
    private readonly releaseKeys?: Readonly<Record<string, string>>,
  ) {}

  // --- O plano -------------------------------------------------------------------------------------------------------

  async discoverPlan(
    hosts: FleetHosts,
    publicLabels: ReadonlyMap<string, string> = new Map(),
  ): Promise<FleetPlan> {
    const tagged = asRecord(
      await this.aws.json('servidores', 'tagging', 'GetResources', {
        ResourceTypeFilters: ['ec2:instance'],
        TagFilters: [{ Key: NODE_TAG }],
      }),
    );
    const found: { slug: string; instanceId: string }[] = [];
    for (const item of asArray(tagged.ResourceTagMappingList)) {
      const record = asRecord(item);
      const arn = typeof record.ResourceARN === 'string' ? record.ResourceARN : '';
      const instanceId = /:instance\/(i-[0-9a-f]{8,17})$/.exec(arn)?.[1];
      const tag = asArray(record.Tags)
        .map(asRecord)
        .find((entry) => entry.Key === NODE_TAG);
      const slug = typeof tag?.Value === 'string' ? tag.Value : '';
      if (instanceId !== undefined && SLUG_PATTERN.test(slug)) found.push({ slug, instanceId });
    }
    const online = await this.onlineInstances(found.map((node) => node.instanceId));
    const nodes: PlannedNode[] = [];
    const excluded: ExcludedNode[] = [];
    const sorted = [...found].sort((a, b) =>
      a.slug === this.settings.veraxSlug
        ? -1
        : b.slug === this.settings.veraxSlug
          ? 1
          : a.slug.localeCompare(b.slug),
    );
    let order = 0;
    for (const node of sorted) {
      const verax = node.slug === this.settings.veraxSlug;
      const key = `aws-${node.slug}`;
      const label = verax ? 'Verax' : node.slug;
      if (!online.has(node.instanceId)) {
        excluded.push({ key, label, kind: 'dedicated', reason: 'node_not_running' });
        continue;
      }
      const target: AwsNodeTarget = { platform: 'aws', slug: node.slug, instanceId: node.instanceId };
      const publicLabel = publicLabels.get(node.slug) ?? node.slug;
      nodes.push({
        key,
        kind: 'dedicated',
        wave: verax ? 0 : 2,
        order: verax ? 0 : ++order,
        label,
        target,
        apiOrigin: apiOriginOf(publicLabel, hosts),
        panels: [{ platform: 'aws', slug: publicLabel }],
      });
    }
    if (this.demoConfigured()) {
      nodes.push({
        key: DEMO_KEY,
        kind: 'demo',
        wave: 1,
        order: 0,
        label: 'Demonstração',
        target: { platform: 'demo' },
        apiOrigin: this.settings.demoOrigin,
        panels: [],
      });
    } else {
      excluded.push({ key: DEMO_KEY, label: 'Demonstração', kind: 'demo', reason: 'demo_unconfigured' });
    }
    return { nodes, excluded };
  }

  private demoConfigured(): boolean {
    return this.settings.demoBucket !== undefined && this.settings.demoDistribution !== undefined;
  }

  private async onlineInstances(ids: readonly string[]): Promise<Set<string>> {
    if (ids.length === 0) return new Set();
    const result = asRecord(
      await this.aws.json('servidores', 'ssm', 'DescribeInstanceInformation', {
        Filters: [{ Key: 'InstanceIds', Values: [...ids] }],
        MaxResults: 50,
      }),
    );
    const online = new Set<string>();
    for (const item of asArray(result.InstanceInformationList)) {
      const record = asRecord(item);
      if (record.PingStatus === 'Online' && typeof record.InstanceId === 'string')
        online.add(record.InstanceId);
    }
    return online;
  }

  // --- O nó ----------------------------------------------------------------------------------------------------------

  async guestAttributes(target: NodeTarget): Promise<Map<string, string>> {
    if (!('platform' in target)) throw new DefinitiveStepError('target_platform_mismatch');
    if (target.platform === 'demo') return this.demoAttributes();
    const attributes = new Map<string, string>();
    const invocations = await this.invocations(target);
    const latest = invocations[0];
    if (latest !== undefined) {
      const [request, release] = latest.comment.split(' ');
      if (request !== undefined && release !== undefined) {
        const state = COMMAND_STATES[latest.status] ?? 'unknown';
        attributes.set('update-request', request);
        attributes.set('update-release', release);
        attributes.set('update-state', state);
        if (state === 'failed') attributes.set('update-error', await this.failureCode(target, latest));
      }
    }
    // A versão instalada: a da última atualização que deu certo; sem nenhuma, a do parâmetro (a da instalação).
    const succeeded = invocations.find((invocation) => invocation.status === 'Success');
    const installed = succeeded?.comment.split(' ')[1] ?? (await this.releaseParameter(target));
    if (installed !== undefined) attributes.set('ready', installed);
    return attributes;
  }

  /**
   * O motivo de uma atualização que falhou: o código da última linha de erro do instalador na saída do comando (o
   * `customer_bootstrap_failed`, o `backup_failed`...). Sem ela (o download ou a conferência do SHA-256 falharam antes,
   * ou a saída não chegou), o estado do SSM, como antes.
   */
  private async failureCode(target: AwsNodeTarget, invocation: CommandInvocation): Promise<string> {
    const fallback = invocation.status.toLowerCase().slice(0, 40);
    if (invocation.commandId === '') return fallback;
    try {
      const result = asRecord(
        await this.aws.json('servidores', 'ssm', 'GetCommandInvocation', {
          CommandId: invocation.commandId,
          InstanceId: target.instanceId,
        }),
      );
      const output = [result.StandardOutputContent, result.StandardErrorContent]
        .filter((part): part is string => typeof part === 'string')
        .join('\n');
      const codes = [...output.matchAll(INSTALLER_ERROR)].map((match) => match[1]);
      return codes.at(-1) ?? fallback;
    } catch {
      return fallback;
    }
  }

  private async releaseParameter(target: AwsNodeTarget): Promise<string | undefined> {
    try {
      const result = asRecord(
        await this.aws.json('servidores', 'ssm', 'GetParameter', {
          Name: `/verax/nodes/${target.slug}/config/release`,
        }),
      );
      const value = asRecord(result.Parameter).Value;
      return typeof value === 'string' ? value : undefined;
    } catch {
      return undefined;
    }
  }

  /** As execuções do documento de atualização nesta EC2, a mais recente primeiro (só as da frota). */
  private async invocations(target: AwsNodeTarget): Promise<CommandInvocation[]> {
    const result = asRecord(
      await this.aws.json('servidores', 'ssm', 'ListCommandInvocations', {
        InstanceId: target.instanceId,
        Filters: [{ key: 'DocumentName', value: this.settings.updateDocument }],
        MaxResults: 20,
      }),
    );
    const list: CommandInvocation[] = [];
    for (const item of asArray(result.CommandInvocations)) {
      const record = asRecord(item);
      const comment = typeof record.Comment === 'string' ? record.Comment : '';
      if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,79} node-v[0-9.]{5,16}$/.test(comment)) continue;
      const raw = record.RequestedDateTime;
      const requestedAt = typeof raw === 'number' ? raw : typeof raw === 'string' ? Date.parse(raw) : 0;
      list.push({
        commandId: typeof record.CommandId === 'string' ? record.CommandId : '',
        comment,
        status: typeof record.Status === 'string' ? record.Status : '',
        requestedAt,
      });
    }
    return list.sort((a, b) => b.requestedAt - a.requestedAt);
  }

  async requestRelease(target: NodeTarget, request: NodeReleaseRequest): Promise<void> {
    if (!('platform' in target)) throw new DefinitiveStepError('target_platform_mismatch');
    if (request.intent === 'rollback') throw new DefinitiveStepError('aws_rollback_unsupported');
    if (request.window !== undefined) throw new DefinitiveStepError('aws_window_unsupported');
    if (target.platform === 'demo') {
      await this.publishDemo(request);
      return;
    }
    if (request.installerSha256 === undefined) throw new DefinitiveStepError('release_without_installer');
    await this.aws.json('servidores', 'ssm', 'PutParameter', {
      Name: `/verax/nodes/${target.slug}/config/release`,
      Value: request.release,
      Type: 'String',
      Overwrite: true,
    });
    await this.aws.json('servidores', 'ssm', 'SendCommand', {
      DocumentName: this.settings.updateDocument,
      InstanceIds: [target.instanceId],
      Parameters: { release: [request.release], installerSha256: [request.installerSha256] },
      Comment: `${request.request} ${request.release}`,
      TimeoutSeconds: 600,
    });
  }

  async apiHealthy(apiOrigin: string): Promise<boolean> {
    const paths = apiOrigin === this.settings.demoOrigin ? ['/'] : ['/health', '/health/ready'];
    for (const path of paths) {
      try {
        const response = await this.fetchFn(`${apiOrigin}${path}`, {
          redirect: 'error',
          signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
        });
        await response.arrayBuffer().catch(() => undefined);
        if (response.status !== 200) return false;
      } catch {
        return false;
      }
    }
    return true;
  }

  // --- A demonstração ------------------------------------------------------------------------------------------------

  private async demoAttributes(): Promise<Map<string, string>> {
    const bucket = this.settings.demoBucket;
    const attributes = new Map<string, string>();
    if (bucket === undefined) return attributes;
    const metadata = await this.aws.s3Metadata(bucket, INDEX_KEY);
    const release = metadata?.['verax-release'];
    const request = metadata?.['verax-request'];
    if (release !== undefined) attributes.set('ready', release);
    if (release !== undefined && request !== undefined) {
      attributes.set('update-request', request);
      attributes.set('update-release', release);
      attributes.set('update-state', 'ok');
    }
    return attributes;
  }

  private async publishDemo(request: NodeReleaseRequest): Promise<void> {
    const bucket = this.settings.demoBucket;
    const distribution = this.settings.demoDistribution;
    if (bucket === undefined || distribution === undefined)
      throw new DefinitiveStepError('demo_unconfigured');
    const release = await this.readRelease(request.release);
    if (release.demo === undefined) throw new DefinitiveStepError('demo_bundle_missing');
    const archive = await this.releases.read('', release.demo.object, MAX_BUNDLE_BYTES);
    if (archive === undefined) throw new DefinitiveStepError('demo_bundle_missing');
    const opened = openPanelBundle(archive, release.demo.sha256);
    await this.upload(bucket, distribution, opened.files, opened.template, '', {
      'verax-release': request.release,
      'verax-request': request.request,
    });
  }

  // --- Os painéis ----------------------------------------------------------------------------------------------------

  panelBundle(release: RolloutRelease): () => Promise<PanelBundle> {
    return memoizedBundle(async () => {
      const archive = await this.releases.read('', release.panel.object, MAX_BUNDLE_BYTES);
      if (archive === undefined) throw new DefinitiveStepError('panel_bundle_missing');
      return openPanelBundle(archive, release.panel.sha256);
    });
  }

  private sitePrefix(site: PanelTarget): string {
    if (!('platform' in site)) throw new DefinitiveStepError('target_platform_mismatch');
    return `sites/${site.slug}/`;
  }

  async publishPanel(
    site: PanelTarget,
    apiOrigin: string,
    release: RolloutRelease,
    bundle: () => Promise<PanelBundle>,
  ): Promise<boolean> {
    const prefix = this.sitePrefix(site);
    const current = await this.aws.s3Metadata(this.settings.panelBucket, `${prefix}${INDEX_KEY}`);
    const marker = release.panel.sha256.slice(0, 16);
    if (current?.['verax-release'] === release.release && current['verax-panel'] === marker) return false;
    const opened = await bundle();
    // A configuração do cliente (a API dele na CSP) tem de sair do modelo, e a função no ar tem de ter estas regras.
    siteHostingConfig(opened.template, site.slug, apiOrigin);
    const live = findHeaderRulesLine(await this.aws.cloudfrontFunctionCode(this.settings.panelFunction));
    if (live !== headerRulesLine(opened.template)) throw new DefinitiveStepError('panel_function_outdated');
    await this.upload(
      this.settings.panelBucket,
      this.settings.panelDistribution,
      opened.files,
      opened.template,
      prefix,
      {
        'verax-release': release.release,
        'verax-panel': marker,
      },
    );
    return true;
  }

  async siteRelease(site: PanelTarget): Promise<string | undefined> {
    const metadata = await this.aws.s3Metadata(
      this.settings.panelBucket,
      `${this.sitePrefix(site)}${INDEX_KEY}`,
    );
    const value = metadata?.['verax-release'];
    return value !== undefined && /^node-v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(value)
      ? value
      : undefined;
  }

  /** Envia o site (o `index.html` por último, com os metadados da versão), apaga o que sobrou e invalida o cache. */
  private async upload(
    bucket: string,
    distribution: string,
    files: ReadonlyMap<string, Buffer>,
    template: string,
    prefix: string,
    metadata: Record<string, string>,
  ): Promise<void> {
    let uploads: SiteUpload[];
    try {
      uploads = planSiteUpload(files, template, prefix);
    } catch (error) {
      if (error instanceof SiteConfigError) throw new DefinitiveStepError(error.code);
      throw error;
    }
    const put = (item: SiteUpload, extra?: Record<string, string>): Promise<void> =>
      this.aws.s3Put(bucket, item.key, item.content, {
        contentType: item.contentType,
        cacheControl: item.cacheControl,
        sha256Base64: item.sha256Base64,
        ...(extra === undefined ? {} : { metadata: extra }),
      });
    const index = uploads.filter((item) => item.rel === INDEX_KEY);
    await inPool(
      uploads.filter((item) => item.rel !== INDEX_KEY),
      UPLOAD_CONCURRENCY,
      (item) => put(item),
    );
    for (const item of index) await put(item, metadata);
    // Na demonstração (prefixo vazio), só os arquivos do próprio site: nada fora dele vive no bucket.
    const stale = staleSiteKeys(await this.aws.s3List(bucket, prefix), uploads, prefix);
    for (const key of stale) await this.aws.s3Delete(bucket, key);
    await this.aws.cloudfrontInvalidate(
      distribution,
      invalidationPathsFor(uploads, prefix),
      // A referência é única por envio: uma nova tentativa da mesma versão não reaproveita a invalidação anterior.
      `${metadata['verax-request'] ?? metadata['verax-release'] ?? 'frota'}-${prefix || 'demo'}-${Date.now()}`.slice(
        0,
        120,
      ),
    );
  }

  // --- As versões ----------------------------------------------------------------------------------------------------

  async readRelease(release: string): Promise<RolloutRelease> {
    const info = await readReleaseManifest(
      this.releases,
      '',
      release,
      ...(this.releaseKeys === undefined ? [] : [this.releaseKeys]),
    );
    if (info.panel === undefined) throw new ReleaseWithoutPanelError();
    return {
      release: info.release,
      commit: info.commit,
      packageSha256: info.packageSha256,
      panel: info.panel,
      ...(info.demo === undefined ? {} : { demo: info.demo }),
      ...(info.installerSha256 === undefined ? {} : { installerSha256: info.installerSha256 }),
    };
  }

  listReleases(): Promise<string[]> {
    return this.releases.listReleases();
  }
}
