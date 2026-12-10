import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  demoUrl,
  hostingTemplate,
  manifestFor,
  panelBundle,
  panelUrl,
  sha256,
  TEST_COMMIT,
  TestReleaseKey,
  ustar,
} from '../../test/support/release-fixtures.js';
import type { AwsAccount, AwsApi } from '../aws/aws-api.js';
import { DefinitiveStepError } from '../provisioning/provisioning-engine.js';
import { AwsFleetCloud, type AwsFleetSettings, type ReleaseSource } from './aws-fleet-cloud.js';
import { headerRulesLine } from './s3-site.js';

const RELEASE = 'node-v1.8.0';
const HOSTS = { apiDomainPrefix: 'api-', zoneName: 'veraxsistemas.com.br' };
const SETTINGS: AwsFleetSettings = {
  panelBucket: 'verax-panel-111122223333',
  panelDistribution: 'E1EXEMPLO0000',
  panelFunction: 'verax-panel-viewer-response',
  demoBucket: 'verax-demo-111122223333',
  demoDistribution: 'EFYNCMAF44O2E',
  demoOrigin: 'https://control.veraxsistemas.com.br',
  updateDocument: 'verax-node-update',
  veraxSlug: 'verax',
};

/** O build de demonstração: a configuração sem o marcador (um site só). */
function demoBundle(): Buffer {
  const template = hostingTemplate().replace(
    'https://api-{tenant}.veraxsistemas.com.br',
    SETTINGS.demoOrigin,
  );
  return gzipSync(
    ustar([
      { path: './dist/index.html', content: '<!doctype html><title>Demo</title>' },
      { path: './dist/assets/demo-1.js', content: 'demo' },
      { path: './dist-hosting.json', content: template },
    ]),
  );
}

class FakeAws implements AwsApi {
  readonly calls: string[] = [];
  readonly objects = new Map<string, { body: Buffer; metadata: Record<string, string> }>();
  readonly parameters = new Map<string, string>();
  readonly commands: { comment: string; status: string; at: number; instance: string; output?: string }[] =
    [];
  functionCode = `var X = 1;\n${headerRulesLine(hostingTemplate())}\n`;
  tagged = [
    { id: 'i-0aaaaaaaaaaaaaaaa', slug: 'cliente-aws' },
    { id: 'i-0bbbbbbbbbbbbbbbb', slug: 'verax' },
    { id: 'i-0cccccccccccccccc', slug: 'parado' },
  ];
  online = new Set(['i-0aaaaaaaaaaaaaaaa', 'i-0bbbbbbbbbbbbbbbb']);

  json(account: AwsAccount, service: 'ssm' | 'tagging', target: string, body: unknown): Promise<unknown> {
    this.calls.push(`${account}:${service}:${target}`);
    const input = body as Record<string, unknown>;
    switch (target) {
      case 'GetResources':
        return Promise.resolve({
          ResourceTagMappingList: this.tagged.map((node) => ({
            ResourceARN: `arn:aws:ec2:us-east-1:154731538165:instance/${node.id}`,
            Tags: [{ Key: 'verax-node', Value: node.slug }],
          })),
        });
      case 'DescribeInstanceInformation':
        return Promise.resolve({
          InstanceInformationList: [...this.online].map((id) => ({ InstanceId: id, PingStatus: 'Online' })),
        });
      case 'PutParameter':
        this.parameters.set(String(input.Name), String(input.Value));
        return Promise.resolve({ Version: 2 });
      case 'GetParameter': {
        const value = this.parameters.get(String(input.Name));
        return value === undefined
          ? Promise.reject(new Error('ParameterNotFound'))
          : Promise.resolve({ Parameter: { Value: value } });
      }
      case 'SendCommand':
        this.commands.push({
          comment: String(input.Comment),
          status: 'InProgress',
          at: this.commands.length + 1,
          instance: (input.InstanceIds as string[])[0] ?? '',
        });
        return Promise.resolve({ Command: { CommandId: 'c' } });
      case 'ListCommandInvocations':
        return Promise.resolve({
          CommandInvocations: this.commands
            .filter((command) => command.instance === input.InstanceId)
            .map((command) => ({
              CommandId: `c${command.at}`,
              Comment: command.comment,
              Status: command.status,
              RequestedDateTime: command.at,
            })),
        });
      case 'GetCommandInvocation': {
        const command = this.commands.find(
          (item) => `c${item.at}` === input.CommandId && item.instance === input.InstanceId,
        );
        return command === undefined
          ? Promise.reject(new Error('InvocationDoesNotExist'))
          : Promise.resolve({ Status: command.status, StandardOutputContent: command.output ?? '' });
      }
      default:
        return Promise.reject(new Error(`inesperado: ${target}`));
    }
  }

  s3Put(
    bucket: string,
    key: string,
    body: Buffer,
    headers: {
      contentType: string;
      cacheControl: string;
      sha256Base64: string;
      metadata?: Record<string, string>;
    },
  ): Promise<void> {
    this.calls.push(`put:${bucket}/${key}:${headers.cacheControl}`);
    this.objects.set(`${bucket}/${key}`, { body, metadata: headers.metadata ?? {} });
    return Promise.resolve();
  }

  s3List(bucket: string, prefix: string): Promise<string[]> {
    return Promise.resolve(
      [...this.objects.keys()]
        .filter((key) => key.startsWith(`${bucket}/${prefix}`))
        .map((key) => key.slice(bucket.length + 1)),
    );
  }

  s3Delete(bucket: string, key: string): Promise<void> {
    this.calls.push(`delete:${bucket}/${key}`);
    this.objects.delete(`${bucket}/${key}`);
    return Promise.resolve();
  }

  s3Metadata(bucket: string, key: string): Promise<Record<string, string> | undefined> {
    return Promise.resolve(this.objects.get(`${bucket}/${key}`)?.metadata);
  }

  cloudfrontInvalidate(distribution: string, paths: readonly string[]): Promise<void> {
    this.calls.push(`invalidate:${distribution}:${paths.join(',')}`);
    return Promise.resolve();
  }

  cloudfrontFunctionCode(): Promise<string> {
    return Promise.resolve(this.functionCode);
  }
}

function harness(options: { demo?: boolean } = {}) {
  const key = new TestReleaseKey();
  const panel = panelBundle();
  const demo = demoBundle();
  const manifest = manifestFor(RELEASE, {
    panel: { url: panelUrl(RELEASE), sha256: sha256(panel) },
    ...(options.demo === false ? {} : { demo: { url: demoUrl(RELEASE), sha256: sha256(demo) } }),
    installerSha256: 'f'.repeat(64),
  });
  const assets = new Map<string, Buffer>([
    [`${RELEASE}/manifest.json`, manifest],
    [`${RELEASE}/manifest.json.sig`, key.sign(manifest)],
    [`${RELEASE}/panel-${TEST_COMMIT}.tar.gz`, panel],
    [`${RELEASE}/demo-${TEST_COMMIT}.tar.gz`, demo],
  ]);
  const releases: ReleaseSource = {
    read: (_bucket, object) => Promise.resolve(assets.get(object)),
    listReleases: () => Promise.resolve([RELEASE]),
  };
  const aws = new FakeAws();
  const health: string[] = [];
  const fetchFn = ((url: string) => {
    health.push(url);
    return Promise.resolve(new Response('ok', { status: 200 }));
  }) as unknown as typeof fetch;
  const cloud = new AwsFleetCloud(aws, releases, SETTINGS, fetchFn, key.keys);
  return { aws, cloud, health };
}

describe('frota na AWS', () => {
  it('monta o plano: a Verax primeiro, a Demonstração, os clientes, e fora quem não está no ar', async () => {
    const { cloud } = harness();
    const plan = await cloud.discoverPlan(HOSTS);
    expect(plan.nodes.map((node) => [node.key, node.wave, node.label, node.kind])).toEqual([
      ['aws-verax', 0, 'Verax', 'dedicated'],
      ['aws-cliente-aws', 2, 'cliente-aws', 'dedicated'],
      ['demo', 1, 'Demonstração', 'demo'],
    ]);
    expect(plan.nodes[1]?.apiOrigin).toBe('https://api-cliente-aws.veraxsistemas.com.br');
    expect(plan.nodes[1]?.panels).toEqual([{ platform: 'aws', slug: 'cliente-aws' }]);
    expect(plan.excluded).toEqual([
      { key: 'aws-parado', label: 'parado', kind: 'dedicated', reason: 'node_not_running' },
    ]);
  });

  it('o endereço público do cliente (do registro) vira a API e a pasta do painel; a etiqueta e o SSM ficam no slug', async () => {
    const { cloud } = harness();
    const customer = (await cloud.discoverPlan(HOSTS)).nodes.find((node) => node.wave === 2);
    const target = customer?.target;
    if (target === undefined || !('platform' in target) || target.platform !== 'aws') {
      throw new Error('nó de cliente ausente no plano de exemplo');
    }
    // Um subdomínio público FICTÍCIO para o nó de cliente do exemplo, pela etiqueta (o slug) dele.
    const plan = await cloud.discoverPlan(HOSTS, new Map([[target.slug, 'k3m9q2xa']]));
    const node = plan.nodes.find((entry) => entry.key === customer?.key);
    expect(node?.apiOrigin).toBe('https://api-k3m9q2xa.veraxsistemas.com.br');
    expect(node?.panels).toEqual([{ platform: 'aws', slug: 'k3m9q2xa' }]);
    expect(node?.target).toEqual(target);
    expect(node?.label).toBe(customer?.label);
    // Sem entrada no mapa, o endereço é o slug (a Verax).
    expect(plan.nodes[0]?.apiOrigin).toBe('https://api-verax.veraxsistemas.com.br');
  });

  it('pede a versão ao nó pelo SSM e acompanha o comando', async () => {
    const { aws, cloud } = harness();
    const target = { platform: 'aws' as const, slug: 'cliente-aws', instanceId: 'i-0aaaaaaaaaaaaaaaa' };
    aws.parameters.set('/verax/nodes/cliente-aws/config/release', 'node-v1.7.0');
    expect((await cloud.guestAttributes(target)).get('ready')).toBe('node-v1.7.0');
    const release = await cloud.readRelease(RELEASE);
    expect(release.installerSha256).toBe('f'.repeat(64));
    await cloud.requestRelease(target, {
      release: RELEASE,
      packageSha256: release.packageSha256,
      installerSha256: 'f'.repeat(64),
      request: 'R1-1',
      intent: 'upgrade',
    });
    expect(aws.parameters.get('/verax/nodes/cliente-aws/config/release')).toBe(RELEASE);
    let attributes = await cloud.guestAttributes(target);
    expect(attributes.get('update-request')).toBe('R1-1');
    expect(attributes.get('update-state')).toBe('installing');
    const command = aws.commands[0];
    if (command !== undefined) command.status = 'Success';
    attributes = await cloud.guestAttributes(target);
    expect(attributes.get('update-state')).toBe('ok');
    expect(attributes.get('update-release')).toBe(RELEASE);
    expect(attributes.get('ready')).toBe(RELEASE);
  });

  it('mostra o código de erro do instalador quando a atualização falha', async () => {
    const { aws, cloud } = harness();
    const target = { platform: 'aws' as const, slug: 'verax', instanceId: 'i-0bbbbbbbbbbbbbbbb' };
    const release = await cloud.readRelease(RELEASE);
    const request = { release: RELEASE, packageSha256: release.packageSha256, intent: 'upgrade' as const };
    await cloud.requestRelease(target, { ...request, installerSha256: 'f'.repeat(64), request: 'R1-1' });
    const first = aws.commands[0];
    if (first !== undefined) {
      first.status = 'Failed';
      first.output = [
        'verax-install: Esperando o nó, o Wazuh, o primeiro acesso e o túnel.',
        'verax-install: ERRO (customer_bootstrap_failed): o primeiro acesso (verax-customer-bootstrap) falhou.',
      ].join('\n');
    }
    let attributes = await cloud.guestAttributes(target);
    expect(attributes.get('update-state')).toBe('failed');
    expect(attributes.get('update-error')).toBe('customer_bootstrap_failed');

    // Sem a linha do instalador (o download falhou antes dele), o estado do SSM, como antes.
    await cloud.requestRelease(target, { ...request, installerSha256: 'f'.repeat(64), request: 'R1-2' });
    const second = aws.commands[1];
    if (second !== undefined) {
      second.status = 'Failed';
      second.output = 'curl: (22) The requested URL returned error: 404';
    }
    attributes = await cloud.guestAttributes(target);
    expect(attributes.get('update-error')).toBe('failed');
  });

  it('recusa voltar de versão, janela e versão sem instalador no nó da AWS', async () => {
    const { cloud } = harness();
    const target = { platform: 'aws' as const, slug: 'cliente-aws', instanceId: 'i-0aaaaaaaaaaaaaaaa' };
    const base = { release: RELEASE, packageSha256: 'a'.repeat(64), request: 'R1-1' };
    await expect(cloud.requestRelease(target, { ...base, intent: 'rollback' })).rejects.toThrow(
      new DefinitiveStepError('aws_rollback_unsupported'),
    );
    await expect(
      cloud.requestRelease(target, {
        ...base,
        intent: 'upgrade',
        installerSha256: 'f'.repeat(64),
        window: '01:00-05:00',
      }),
    ).rejects.toThrow(new DefinitiveStepError('aws_window_unsupported'));
    await expect(cloud.requestRelease(target, { ...base, intent: 'upgrade' })).rejects.toThrow(
      new DefinitiveStepError('release_without_installer'),
    );
  });

  it('publica a Demonstração da versão e a dá como atualizada', async () => {
    const { aws, cloud } = harness();
    await cloud.requestRelease(
      { platform: 'demo' },
      {
        release: RELEASE,
        packageSha256: 'a'.repeat(64),
        request: 'R1-1',
        intent: 'upgrade',
      },
    );
    expect(aws.calls.filter((call) => call.startsWith('put:'))).toEqual([
      'put:verax-demo-111122223333/assets/demo-1.js:public, max-age=31536000, immutable',
      'put:verax-demo-111122223333/index.html:no-cache',
    ]);
    expect(aws.calls).toContain('invalidate:EFYNCMAF44O2E:/,/index.html');
    const attributes = await cloud.guestAttributes({ platform: 'demo' });
    expect(attributes.get('update-state')).toBe('ok');
    expect(attributes.get('update-request')).toBe('R1-1');
    expect(await cloud.apiHealthy(SETTINGS.demoOrigin)).toBe(true);
  });

  it('para a Demonstração quando a versão não traz o build dela', async () => {
    const { cloud } = harness({ demo: false });
    await expect(
      cloud.requestRelease(
        { platform: 'demo' },
        {
          release: RELEASE,
          packageSha256: 'a'.repeat(64),
          request: 'R1-1',
          intent: 'upgrade',
        },
      ),
    ).rejects.toThrow(new DefinitiveStepError('demo_bundle_missing'));
  });

  it('publica o painel do cliente na pasta dele, apaga o que sobrou e não repete a mesma versão', async () => {
    const { aws, cloud } = harness();
    aws.objects.set('verax-panel-111122223333/sites/cliente-aws/assets/velho.js', {
      body: Buffer.from('x'),
      metadata: {},
    });
    const release = await cloud.readRelease(RELEASE);
    const site = { platform: 'aws' as const, slug: 'cliente-aws' };
    const origin = 'https://api-cliente-aws.veraxsistemas.com.br';
    expect(await cloud.publishPanel(site, origin, release, cloud.panelBundle(release))).toBe(true);
    expect(aws.calls).toContain('delete:verax-panel-111122223333/sites/cliente-aws/assets/velho.js');
    expect(aws.calls).toContain('invalidate:E1EXEMPLO0000:/,/index.html,/sites/cliente-aws/index.html');
    expect(await cloud.siteRelease(site)).toBe(RELEASE);
    expect(await cloud.publishPanel(site, origin, release, cloud.panelBundle(release))).toBe(false);
  });

  it('não envia nada se a função viewer-response no ar não tem a CSP da versão', async () => {
    const { aws, cloud } = harness();
    aws.functionCode = 'var HEADER_RULES = [];\n';
    const release = await cloud.readRelease(RELEASE);
    await expect(
      cloud.publishPanel(
        { platform: 'aws', slug: 'cliente-aws' },
        'https://api-cliente-aws.veraxsistemas.com.br',
        release,
        cloud.panelBundle(release),
      ),
    ).rejects.toThrow(new DefinitiveStepError('panel_function_outdated'));
    expect(aws.calls.some((call) => call.startsWith('put:'))).toBe(false);
  });

  it('a API do nó precisa responder /health e /health/ready', async () => {
    const { cloud, health } = harness();
    expect(await cloud.apiHealthy('https://api-verax.veraxsistemas.com.br')).toBe(true);
    expect(health).toEqual([
      'https://api-verax.veraxsistemas.com.br/health',
      'https://api-verax.veraxsistemas.com.br/health/ready',
    ]);
  });
});
