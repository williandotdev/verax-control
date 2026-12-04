import {
  cellIdSchema,
  isNodeRoleArn,
  isReaderExternalId,
  isNodeEgressIp,
  isPubsubSubscriptionName,
  isPubsubTopicName,
  isNodeServiceAccountId,
  isWebIdentityAudience,
  MAX_AUDIENCE_LENGTH,
  NODE_PLATFORMS,
  PLAN_LIMIT_BOUNDS,
  PLAN_LIMIT_KEYS,
  type PlanId,
  planIdSchema,
  type PlanLimitKey,
  planLimitRangeMessage,
  planOverrideProblems,
  type PlanOverrides,
  type ResolvedPlan,
  resolvePlan,
} from '@verax/shared';
import { readFileSync } from 'node:fs';
import { z } from 'zod';
import {
  apiAgentsEnvShape,
  wazuhAgentsConfigOf,
  wazuhAgentsFeedOf,
  workerAgentsEnvShape,
} from '../../agents/agents-config.js';
import { CASES_MODES } from '../../cases/cases-mode.js';
import {
  CredentialKeyError,
  MAX_KEY_VERSION,
  parsePrivateKeys,
  parsePublicKey,
  type VaultKeyring,
  type VaultPublicKey,
} from '../../credentials/credential-keys.js';
import {
  type CellConfig,
  cellApiHost,
  cellPanelOrigin,
  isCellDomain,
  isTenantSlug,
  NODE_MODES,
  type NodeMode,
} from './cell.js';
import {
  checkControlPlaneSyncEnv,
  controlPlaneSyncConfigOf,
  controlPlaneSyncEnvShape,
} from './control-plane-sync.js';
import { checkSsoEnv, ssoConfigOf, ssoEnvShape } from './sso.js';
import { wafBlockingEnvShape } from './waf-blocking.js';
import { webLogsEnvShape } from './web-logs.js';

const logLevels = ['fatal', 'error', 'warn', 'info', 'debug', 'trace'] as const;

/** Endpoint oficial de validação do token do Turnstile. */
export const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
/**
 * Chave do site do Turnstile: um dígito, `x` e de 20 a 40 caracteres (as reais começam com `0x`; as de teste da
 * Cloudflare, como `1x00000000000000000000AA`, com `1x`, `2x` ou `3x`). A mesma expressão do `install.sh` do nó.
 */
export const TURNSTILE_SITE_KEY_PATTERN = /^[0-9]x[0-9A-Za-z_-]{20,40}$/;

/**
 * Cofre de credenciais do nó (fase 2, PR-V1; `credentials/credential-keys.ts`). As variáveis são opcionais: sem elas,
 * a API e o worker sobem sem o cofre (o nó da Verax, que não guarda credencial, e o ambiente local). Com elas, vêm
 * sempre em par:
 * - a API recebe só a chave pública e a versão dela (`CREDENTIALS_PUBLIC_KEY` e `CREDENTIALS_KEY_VERSION`);
 * - o worker recebe o caminho do arquivo das privadas e a versão corrente (`CREDENTIALS_PRIVATE_KEYS_FILE` e
 *   `CREDENTIALS_KEY_CURRENT`). O arquivo fica no tmpfs do nó, montado só leitura no worker; as chaves nunca vêm pelo
 *   ambiente, que o Docker grava no disco na configuração do contêiner.
 */
const keyVersionFromEnv = z.coerce
  .number({ error: 'deve ser um inteiro positivo' })
  .int({ error: 'deve ser um inteiro positivo' })
  .min(1, { error: 'deve ser um inteiro positivo' })
  .max(MAX_KEY_VERSION, { error: 'deve ser um inteiro positivo' });

/** As duas variáveis do cofre que a API aceita. */
const API_VAULT_KEYS = new Set(['CREDENTIALS_PUBLIC_KEY', 'CREDENTIALS_KEY_VERSION']);

/**
 * A API nunca recebe chave privada do cofre: ela fica exposta pelo túnel e só cifra. Qualquer outra variável
 * `CREDENTIALS_*` (as do worker) e qualquer nome com `PRIVATE_KEY` impedem a partida, antes de qualquer outra
 * checagem. A mensagem cita só o nome da variável.
 */
function refusePrivateKeyVariables(source: unknown, ctx: z.RefinementCtx): unknown {
  if (typeof source !== 'object' || source === null) return source;
  for (const key of Object.keys(source)) {
    if ((key.startsWith('CREDENTIALS_') && !API_VAULT_KEYS.has(key)) || /PRIVATE_?KEY/i.test(key)) {
      ctx.addIssue({
        code: 'custom',
        path: [key],
        message: 'a API recebe só a chave pública do cofre de credenciais; a privada fica só no worker',
      });
    }
  }
  return source;
}

/** As duas variáveis de um par vêm juntas ou não vêm. */
function checkPair(
  env: Record<string, unknown>,
  keys: readonly [string, string],
  ctx: z.RefinementCtx,
): void {
  const [first, second] = keys;
  if ((env[first] === undefined) === (env[second] === undefined)) return;
  const missing = env[first] === undefined ? first : second;
  const present = missing === first ? second : first;
  ctx.addIssue({ code: 'custom', path: [missing], message: `obrigatória junto com ${present}` });
}

/** As variáveis de um grupo vêm todas juntas ou nenhuma: cada uma que falta é dita pelo nome. */
function checkTogether(env: Record<string, unknown>, keys: readonly string[], ctx: z.RefinementCtx): void {
  const present = keys.filter((key) => env[key] !== undefined);
  if (present.length === 0 || present.length === keys.length) return;
  for (const key of keys) {
    if (env[key] === undefined) {
      ctx.addIssue({ code: 'custom', path: [key], message: `obrigatória junto com ${present.join(', ')}` });
    }
  }
}

/**
 * O canal da célula com o plano de controle (CE-05), como o worker o recebe do `start.sh` em `NODE_MODE=cell`: o id da
 * célula (o mesmo do registro `cells/{id}` do plano de controle), a assinatura de comandos que só a VM da célula lê e o
 * tópico de relatórios em que só ela publica (o ambiente da célula, CE-03). Os três juntos, e só na célula; com eles,
 * entram as tarefas `cell-commands`, `cell-reports` e `cell-tenant-status`.
 */
const cellChannelEnvShape = {
  CELL_ID: cellIdSchema.optional(),
  CELL_COMMANDS_SUBSCRIPTION: z
    .string()
    .max(320)
    .refine(isPubsubSubscriptionName, { error: 'use projects/<projeto>/subscriptions/<nome>' })
    .optional(),
  CELL_REPORTS_TOPIC: z
    .string()
    .max(320)
    .refine(isPubsubTopicName, { error: 'use projects/<projeto>/topics/<nome>' })
    .optional(),
};
const CELL_CHANNEL_KEYS = ['CELL_ID', 'CELL_COMMANDS_SUBSCRIPTION', 'CELL_REPORTS_TOPIC'] as const;

/**
 * As pastas do primeiro administrador dos clientes da célula (CE-04, `start.sh`): a dos pedidos, onde o worker escreve
 * (`slug=` e `email=`, sem segredo), e a das respostas do host (`ok` ou `error`), só leitura no worker. As duas juntas, e
 * só na célula; o `start.sh` da célula as aponta.
 */
const absoluteDir = z.string().regex(/^\/[\w./-]+$/, { error: 'deve ser o caminho absoluto de uma pasta' });
const tenantBootstrapEnvShape = {
  TENANT_BOOTSTRAP_DIR: absoluteDir.optional(),
  TENANT_BOOTSTRAP_STATUS_DIR: absoluteDir.optional(),
};
const TENANT_BOOTSTRAP_KEYS = ['TENANT_BOOTSTRAP_DIR', 'TENANT_BOOTSTRAP_STATUS_DIR'] as const;

/** O canal da célula no worker: o id, a assinatura de comandos e o tópico de relatórios. */
export interface CellChannelConfig {
  cellId: string;
  commandsSubscription: string;
  reportsTopic: string;
}

/**
 * A API do manager do Wazuh do nó (perfil standard, PR-V6), como o worker a recebe do `start.sh`: o endereço (https,
 * pelo nome do serviço na rede `wazuh`), a CA do volume público dos certificados (a mesma do indexer) e a senha do
 * usuário `verax_stats`, que só tem `manager:read`. Os três juntos; com eles, entra a tarefa `wazuh-usage`.
 */
const wazuhApiEnvShape = {
  WAZUH_API_URL: z
    .url({ protocol: /^https$/, error: 'deve ser uma URL https:// (TLS obrigatório)' })
    .optional(),
  WAZUH_API_CA_FILE: z
    .string()
    .regex(/^\/[\w./-]+$/, { error: 'deve ser o caminho absoluto da CA do Wazuh' })
    .optional(),
  // A política de senha da API do Wazuh: de 8 a 64 caracteres (o install.sh gera 40).
  WAZUH_STATS_PASSWORD: z
    .string()
    .min(8, { error: 'deve ter de 8 a 64 caracteres' })
    .max(64, { error: 'deve ter de 8 a 64 caracteres' })
    .optional(),
};
const WAZUH_API_KEYS = Object.keys(wazuhApiEnvShape);

/**
 * O acesso do worker à API do manager (a tarefa `wazuh-usage`). A senha fica num campo privado: não vira JSON (o que o
 * logger serializa) nem aparece ao inspecionar o objeto; o worker ainda a registra como segredo vivo do logger.
 */
export class WazuhApiConfig {
  readonly #password: string;

  constructor(
    readonly url: string,
    readonly caFile: string,
    password: string,
  ) {
    this.#password = password;
  }

  password(): string {
    return this.#password;
  }

  toJSON(): { url: string; caFile: string } {
    return { url: this.url, caFile: this.caFile };
  }
}

/** A chave do cofre lida do ambiente; o erro vira um problema da configuração, sem o valor. */
function vaultKey<T>(build: () => T, path: string, ctx: z.RefinementCtx): T | null {
  try {
    return build();
  } catch (error) {
    if (!(error instanceof CredentialKeyError)) throw error;
    ctx.addIssue({ code: 'custom', path: [path], message: error.message });
    return null;
  }
}

/** A única variável do worker com `PRIVATE_KEY` no nome: o caminho do arquivo das privadas. */
const WORKER_KEYS_FILE_VARIABLE = 'CREDENTIALS_PRIVATE_KEYS_FILE';

/**
 * As chaves privadas do worker vêm só pelo arquivo (`CREDENTIALS_PRIVATE_KEYS_FILE`): qualquer outra variável com
 * `PRIVATE_KEY` no nome (a mesma régua da API) é recusada antes de qualquer outra checagem, porque o ambiente do
 * contêiner fica gravado no disco do nó. A mensagem cita só o nome da variável.
 */
function refuseKeysInEnvironment(source: unknown, ctx: z.RefinementCtx): unknown {
  if (typeof source !== 'object' || source === null) return source;
  for (const key of Object.keys(source)) {
    if (key !== WORKER_KEYS_FILE_VARIABLE && /PRIVATE_?KEY/i.test(key)) {
      ctx.addIssue({
        code: 'custom',
        path: [key],
        message: `as chaves privadas do cofre vêm por arquivo (${WORKER_KEYS_FILE_VARIABLE}), nunca pelo ambiente`,
      });
    }
  }
  return source;
}

/** O conteúdo do arquivo das chaves privadas; a falha de leitura cita a variável, não o caminho nem o conteúdo. */
function readPrivateKeysFile(path: string): string {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho da configuração, não do request
    return readFileSync(path, 'utf8');
  } catch {
    throw new CredentialKeyError('não foi possível ler o arquivo das chaves privadas');
  }
}

/**
 * IPs de saída do nó (o IP fixo do Cloud NAT, `NODE_EGRESS_IPS` no `node.conf`), separados por vírgula, cada um IPv4
 * com /32 conferido por partes (`isNodeEgressIp`). Contas cloud os mostra como o `NodeEgressIps` da pilha da AWS e o
 * filtro de IP recomendado para o token do Cloudflare. Não é segredo.
 */
const egressIpsFromEnv = z
  .string()
  .max(400)
  .transform((value) => value.split(',').map((ip) => ip.trim()))
  .pipe(
    z
      .array(z.string().refine(isNodeEgressIp, { error: 'use IPv4 com /32, separados por vírgula' }))
      .min(1)
      .max(16),
  );

/**
 * Papel de leitura sem chave da AWS (fase 2), na API e no worker. Nenhum é segredo, e o start.sh escreve cada um só
 * quando o node.conf tem a linha (e só no formato):
 * - `NODE_EGRESS_IPS`, os IPs de saída do nó (o IP fixo do NAT, no perfil standard): o `NodeEgressIps` da pilha da
 *   AWS e o filtro de IP recomendado para o token do Cloudflare; sem ele, a tela pede o IP à Verax. No worker, o
 *   `aws:SourceIp` da simulação da permissão demais (PR-V5'), que fica de fora sem ele;
 * - `NODE_SA_UNIQUE_ID`, o ID único da conta de serviço do nó no Google (21 dígitos, `terraform output`): o
 *   `NodeServiceAccountId` que Contas cloud mostra (PR-V3'; sem ele, a tela o pede à Verax). No worker, liga a
 *   conferência real da conexão (PR-V5'), e o `sub` do token do nó é conferido com ele na partida;
 * - `AWS_WEB_IDENTITY_AUDIENCE`, o audience do token; sem ele, vale o padrão do template (`AWS_READER_AUDIENCE`).
 */
const awsReaderEnvShape = {
  NODE_EGRESS_IPS: egressIpsFromEnv.optional(),
  NODE_SA_UNIQUE_ID: z
    .string()
    .refine(isNodeServiceAccountId, { error: 'deve ser o ID único da conta de serviço do nó (21 dígitos)' })
    .optional(),
  AWS_WEB_IDENTITY_AUDIENCE: z
    .string()
    .max(MAX_AUDIENCE_LENGTH)
    .refine(isWebIdentityAudience, {
      error:
        'deve ser https://<host>[/<caminho>], só com minúsculas no host e sem porta, consulta ou curinga',
    })
    .optional(),
};

/**
 * Onde o nó roda (`NODE_PLATFORM` do node.conf, que o start.sh passa à API e ao worker; sem a linha, `gcp`): na GCP,
 * a AWS e a GCP são lidas sem chave (o papel de leitura com o token do Google da VM, e a conta de serviço da VM no
 * Pub/Sub); na VM própria do cliente (`vm`), sem identidade de nuvem, com a chave de leitura que o admin cola em
 * Contas cloud (`aws_access_key` e `gcp_service_account_key`, no cofre); no nó na AWS (`aws`, uma EC2 da Verax), a AWS
 * sem chave (o papel de leitura, assumido com o papel da instância e o ExternalId do nó) e a GCP com a chave colada,
 * como na VM própria (`credentialKindAllowed`, em `packages/shared`).
 *
 * No nó na AWS, o start.sh passa também os dois valores da confiança do papel do cliente, que não são segredo e só
 * existem lá: o ExternalId do nó (`AWS_READER_EXTERNAL_ID`) e o papel da instância (`AWS_NODE_ROLE_ARN`), nos formatos
 * de `packages/shared/src/aws-reader.ts`. O worker entra no papel com os dois; a API os mostra para a pilha.
 */
const nodePlatformEnvShape = {
  NODE_PLATFORM: z.enum(NODE_PLATFORMS, { error: 'use gcp, vm ou aws' }).default('gcp'),
  AWS_READER_EXTERNAL_ID: z
    .string()
    .max(64)
    .refine(isReaderExternalId, {
      error: 'deve ter de 16 a 64 letras, números e hífen, começando por letra ou número',
    })
    .optional(),
  AWS_NODE_ROLE_ARN: z
    .string()
    .max(200)
    .refine(isNodeRoleArn, { error: 'deve ser arn:aws:iam::<conta>:role/verax/nodes/verax-node-<nome>' })
    .optional(),
};
const AWS_NODE_KEYS = ['AWS_READER_EXTERNAL_ID', 'AWS_NODE_ROLE_ARN'] as const;

/**
 * Fora da GCP (a VM própria e o nó na AWS), o nó é sempre dedicado e não tem a identidade do Google (que levaria o
 * worker ao metadata da GCP). O ExternalId e o papel da instância são obrigatórios no nó na AWS e só existem nele.
 */
function checkNodePlatformEnv(
  env: {
    NODE_PLATFORM: (typeof NODE_PLATFORMS)[number];
    NODE_MODE: NodeMode;
    NODE_SA_UNIQUE_ID?: string | undefined;
    AWS_READER_EXTERNAL_ID?: string | undefined;
    AWS_NODE_ROLE_ARN?: string | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  for (const key of AWS_NODE_KEYS) {
    if (env.NODE_PLATFORM === 'aws' && env[key] === undefined) {
      ctx.addIssue({ code: 'custom', path: [key], message: 'obrigatória com NODE_PLATFORM=aws' });
    }
    if (env.NODE_PLATFORM !== 'aws' && env[key] !== undefined) {
      ctx.addIssue({ code: 'custom', path: [key], message: 'só existe com NODE_PLATFORM=aws' });
    }
  }
  if (env.NODE_PLATFORM === 'gcp') return;
  const platform = env.NODE_PLATFORM;
  if (env.NODE_MODE === 'cell') {
    ctx.addIssue({
      code: 'custom',
      path: ['NODE_PLATFORM'],
      message: `${platform} não aceita NODE_MODE=cell`,
    });
  }
  if (env.NODE_SA_UNIQUE_ID !== undefined) {
    const where = platform === 'vm' ? 'a VM própria' : 'o nó na AWS';
    ctx.addIssue({
      code: 'custom',
      path: ['NODE_SA_UNIQUE_ID'],
      message: `não existe com NODE_PLATFORM=${platform} (${where} não tem conta de serviço do Google)`,
    });
  }
}

/**
 * As variáveis `AWS_*` que o worker conhece. No nó na AWS, a credencial do worker é o papel da instância, que o SDK
 * busca no metadata da EC2 pela cadeia padrão de credenciais: qualquer outra variável `AWS_*` no ambiente (uma chave, um
 * perfil, um arquivo de configuração, outro endereço do metadata ou do STS) passaria na frente dele ou o desviaria.
 */
const WORKER_AWS_VARIABLES: ReadonlySet<string> = new Set([
  'AWS_REGION',
  'AWS_WEB_IDENTITY_AUDIENCE',
  'AWS_WEB_LOGS_ENABLED',
  ...AWS_NODE_KEYS,
]);

/**
 * No nó na AWS, os nomes das variáveis `AWS_*` do ambiente que o worker não conhece (vazio fora dele). O worker e o
 * CLI `aws-sessions`, que roda dentro dele, recusam a partida com elas: o papel da instância é a única credencial.
 */
export function foreignAwsVariables(source: Readonly<Record<string, unknown>>): string[] {
  if (source.NODE_PLATFORM !== 'aws') return [];
  return Object.keys(source).filter((key) => key.startsWith('AWS_') && !WORKER_AWS_VARIABLES.has(key));
}

/** No worker do nó na AWS, cada variável `AWS_*` estranha impede a partida, citada só pelo nome. */
function refuseForeignAwsVariables(source: unknown, ctx: z.RefinementCtx): unknown {
  if (typeof source !== 'object' || source === null) return source;
  for (const key of foreignAwsVariables(source as Record<string, unknown>)) {
    ctx.addIssue({
      code: 'custom',
      path: [key],
      message:
        'não existe no nó na AWS: a credencial do worker é só o papel da instância (o metadata da EC2)',
    });
  }
  return source;
}

/**
 * Modo do nó (CE-02): `dedicated`, o nó de um cliente só (Dedicado, vCISO e o nó da Verax), e `cell`, a célula
 * compartilhada da Plataforma. Sem a linha no `node.conf`, `dedicated`: nada muda nos nós de hoje. Na célula, o plano
 * é de cada cliente (`TenantPlan`, gravado pelo plano de controle), e o `PLAN` do ambiente não vale.
 */
// A lista em si fica em `./cell.ts` (CE-01); daqui ela segue exportada para quem já a importava (CE-02).
export { NODE_MODES, type NodeMode };

/** Plano e ajustes, como ficam depois da validação do ambiente. */
interface PlanEnv {
  NODE_ENV: 'development' | 'test' | 'production';
  NODE_MODE?: NodeMode | undefined;
  PLAN?: PlanId | undefined;
  PLAN_MAX_CLOUD_ACCOUNTS?: number | undefined;
  PLAN_MAX_USERS?: number | undefined;
  PLAN_MONTHLY_GIB?: number | undefined;
  PLAN_HISTORY_DAYS?: number | undefined;
}

/** Variável de ambiente de cada ajuste do plano. */
export const PLAN_LIMIT_ENV = {
  maxCloudAccounts: 'PLAN_MAX_CLOUD_ACCOUNTS',
  maxUsers: 'PLAN_MAX_USERS',
  monthlyGib: 'PLAN_MONTHLY_GIB',
  historyDays: 'PLAN_HISTORY_DAYS',
} as const satisfies Record<PlanLimitKey, keyof PlanEnv>;

const planLimitFromEnv = (key: PlanLimitKey) => {
  const { min, max } = PLAN_LIMIT_BOUNDS[key];
  const error = planLimitRangeMessage(key);
  return z.coerce.number({ error }).int({ error }).min(min, { error }).max(max, { error }).optional();
};

/**
 * Plano do nó (fase 2) e modo do nó (CE-02), parte comum à API e ao worker. Vêm do `node.conf`, escrito pelo
 * `start.sh`. No nó dedicado, em produção, o `PLAN` é obrigatório; fora dela, o padrão é `interno` (sem limite). Os
 * ajustes são opcionais, menos no `enterprise`, que exige os quatro; o `interno` não aceita nenhum (ver
 * `packages/shared/src/plans.ts`). Na célula (`NODE_MODE=cell`), o `PLAN` e os ajustes são recusados: o plano é de cada
 * cliente.
 */
const planEnvShape = {
  NODE_MODE: z.enum(NODE_MODES, { error: 'use dedicated ou cell' }).default('dedicated'),
  PLAN: planIdSchema.optional(),
  PLAN_MAX_CLOUD_ACCOUNTS: planLimitFromEnv('maxCloudAccounts'),
  PLAN_MAX_USERS: planLimitFromEnv('maxUsers'),
  PLAN_MONTHLY_GIB: planLimitFromEnv('monthlyGib'),
  PLAN_HISTORY_DAYS: planLimitFromEnv('historyDays'),
};

function planOverridesOf(env: Omit<PlanEnv, 'NODE_ENV'>): PlanOverrides {
  const overrides: PlanOverrides = {};
  for (const key of PLAN_LIMIT_KEYS) {
    const value = env[PLAN_LIMIT_ENV[key]];
    if (value !== undefined) overrides[key] = value;
  }
  return overrides;
}

function checkPlanEnv(env: PlanEnv, ctx: z.RefinementCtx): void {
  if (env.NODE_MODE === 'cell') {
    for (const key of ['PLAN', ...Object.values(PLAN_LIMIT_ENV)] as const) {
      if (env[key] !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: [key],
          message:
            'não se aplica com NODE_MODE=cell: o plano é de cada cliente, gravado pelo plano de controle',
        });
      }
    }
    return;
  }
  if (env.NODE_ENV === 'production' && env.PLAN === undefined) {
    ctx.addIssue({ code: 'custom', path: ['PLAN'], message: 'obrigatória em produção' });
  }
  for (const { key, message } of planOverrideProblems(env.PLAN ?? 'interno', planOverridesOf(env))) {
    ctx.addIssue({ code: 'custom', path: [PLAN_LIMIT_ENV[key]], message });
  }
}

/** Sem `PLAN` (só fora de produção, ou na célula, onde ele não vale), o plano do ambiente é o `interno`. */
function withDefaultPlan<T extends { PLAN?: PlanId | undefined }>(env: T): T & { PLAN: PlanId } {
  return { ...env, PLAN: env.PLAN ?? 'interno' };
}

/** Plano em vigor no nó, com os ajustes do ambiente (a carga da configuração já validou a combinação). */
export function nodePlan(env: Omit<PlanEnv, 'NODE_ENV'> & { PLAN: PlanId }): ResolvedPlan {
  return resolvePlan(env.PLAN, planOverridesOf(env));
}

/**
 * Modo do nó (CE-01). `dedicated`, o padrão, é o nó de um cliente só, como sempre. `cell` é a célula compartilhada do
 * Plataforma: a API amarra cada requisição ao cliente do endereço (`Host`) e exige o domínio da célula e o subdomínio da
 * equipe da Verax. As duas variáveis da célula só existem nela.
 */
const nodeModeEnvShape = {
  // O NODE_MODE em si vem do planEnvShape (CE-02), que a API e o worker já incluem.
  CELL_DOMAIN: z
    .string()
    .refine(isCellDomain, {
      error: 'deve ser um domínio em minúsculas, sem ponto no fim (ex.: exemplo.com.br)',
    })
    .optional(),
  CELL_STAFF_SLUG: z.string().refine(isTenantSlug, { error: 'subdomínio inválido' }).optional(),
};

interface NodeModeEnv {
  NODE_MODE: NodeMode;
  CELL_DOMAIN?: string | undefined;
  CELL_STAFF_SLUG?: string | undefined;
}

/** As variáveis da célula: as duas com `NODE_MODE=cell`, nenhuma fora dele. */
function checkNodeModeEnv(env: NodeModeEnv, ctx: z.RefinementCtx): void {
  for (const key of ['CELL_DOMAIN', 'CELL_STAFF_SLUG'] as const) {
    if (env.NODE_MODE === 'cell' && env[key] === undefined) {
      ctx.addIssue({ code: 'custom', path: [key], message: 'obrigatória com NODE_MODE=cell' });
    }
    if (env.NODE_MODE !== 'cell' && env[key] !== undefined) {
      ctx.addIssue({ code: 'custom', path: [key], message: 'só existe com NODE_MODE=cell' });
    }
  }
}

/** A célula num objeto só (null no nó dedicado); a configuração já conferiu as duas variáveis. */
function cellConfigOf(env: NodeModeEnv): CellConfig | null {
  if (env.NODE_MODE !== 'cell' || env.CELL_DOMAIN === undefined || env.CELL_STAFF_SLUG === undefined)
    return null;
  return { domain: env.CELL_DOMAIN, staffSlug: env.CELL_STAFF_SLUG };
}

/** Transportes de e-mail: SES ou SMTP autenticado em produção, `none` no nó sem e-mail, caixa local em desenvolvimento. */
const MAIL_TRANSPORTS = ['ses', 'smtp', 'none', 'dev-mailbox'] as const;

/** A origem do painel (`WEB_ORIGIN`): o endereço dos links da API e dos avisos por e-mail do worker. */
const webOriginFromEnv = z.url({ protocol: /^https?$/, error: 'deve ser uma URL http(s) válida' });

/** O e-mail de envio (`MAIL_FROM`). */
const mailFromEnv = z.email({ error: 'deve ser um e-mail válido' });

/**
 * O servidor de envio, parte comum à API e ao worker (o mesmo transporte, `mail/mail.module.ts`): a região do SES e o
 * SMTP (só com MAIL_TRANSPORT=smtp), sempre com TLS. A senha é de aplicativo e vem do cofre de segredos do nó.
 */
const mailServerEnvShape = {
  AWS_REGION: z
    .string()
    .regex(/^[a-z]{2}-[a-z]+-[0-9]$/, { error: 'região AWS inválida' })
    .default('sa-east-1'),
  SMTP_HOST: z
    .string()
    .regex(/^[a-z0-9.-]+$/i, { error: 'nome de servidor inválido' })
    .optional(),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(465),
  SMTP_USER: z.string().min(1).optional(),
  SMTP_PASSWORD: z.string().min(1).optional(),
  // Pasta da caixa local. Vazio: `.dev-mailbox` na raiz do monorepo.
  DEV_MAILBOX_DIR: z.string().optional(),
};

interface MailEnv {
  NODE_ENV: 'development' | 'test' | 'production';
  MAIL_TRANSPORT: (typeof MAIL_TRANSPORTS)[number];
  SMTP_HOST?: string | undefined;
  SMTP_USER?: string | undefined;
  SMTP_PASSWORD?: string | undefined;
}

/** Regras do e-mail comuns à API e ao worker: a caixa local nunca em produção; o SMTP com servidor, usuário e senha. */
function checkMailEnv(env: MailEnv, ctx: z.RefinementCtx): void {
  if (env.NODE_ENV === 'production' && env.MAIL_TRANSPORT === 'dev-mailbox') {
    ctx.addIssue({
      code: 'custom',
      path: ['MAIL_TRANSPORT'],
      message: 'deve ser ses, smtp ou none em produção',
    });
  }
  if (env.MAIL_TRANSPORT === 'smtp') {
    for (const key of ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASSWORD'] as const) {
      if (!env[key])
        ctx.addIssue({ code: 'custom', path: [key], message: 'obrigatória com MAIL_TRANSPORT=smtp' });
    }
  }
}

/** TLS com verificação de certificado e de hostname até o banco (regra 5: nada de TLS sem validação). */
export function requiresVerifiedTls(databaseUrl: string): boolean {
  try {
    return new URL(databaseUrl).searchParams.get('sslmode') === 'verify-full';
  } catch {
    return false;
  }
}

/**
 * `CASES_MODE`, igual na API e no worker. Sem a linha, ligados (desde a 1.7.0, depois da medição em `shadow` na 1.5.0 e
 * na 1.6.0): o cliente vê os casos, trata em massa, e os e-mails dos alertas são por caso. O nó gerenciado não recebe
 * configuração remota, então é este padrão que liga; voltar é uma versão com outro padrão.
 */
const casesModeFromEnv = z.enum(CASES_MODES, { error: 'use off, shadow ou on' }).default('on');

/**
 * Variáveis de ambiente da API. A API não sobe se alguma obrigatória faltar ou for inválida.
 * Cada task que precisar de configuração nova acrescenta o campo aqui e no .env.example.
 */
const apiEnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']),
    LOG_LEVEL: z.enum(logLevels).default('info'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    // Quantos proxies confiáveis ficam na frente da API (o ALB conta 1). Define de onde sai o IP do cliente
    // na auditoria e no limite de tentativas: com 0, o X-Forwarded-For é ignorado e não pode ser forjado.
    // Em produção, atrás do ALB, precisa ser pelo menos 1 (com 0, todo mundo teria o IP do ALB e dividiria o
    // mesmo limite de tentativas). Mais que o número real de proxies deixaria o cliente forjar o próprio IP.
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
    WEB_ORIGIN: webOriginFromEnv,
    API_ORIGIN: z.url({ protocol: /^https?$/, error: 'deve ser uma URL http(s) válida' }),
    // Assina os cookies de sessão e cifra o segredo do TOTP. Gerado por `pnpm setup:env` (256 bits).
    BETTER_AUTH_SECRET: z
      .string({ error: 'obrigatória' })
      .min(32, { error: 'deve ter pelo menos 32 caracteres' }),
    // Chave HMAC dos tokens CSRF (T2.3), separada da chave de sessão.
    CSRF_SECRET: z.string({ error: 'obrigatória' }).min(32, { error: 'deve ter pelo menos 32 caracteres' }),
    // Limite de tentativas por IP nas rotas de autenticação. Só os testes desligam; produção exige ligado.
    AUTH_RATE_LIMIT_ENABLED: z
      .enum(['true', 'false'], { error: 'deve ser true ou false' })
      .default('true')
      .transform((value) => value === 'true'),
    // Checagem de senha vazada no Have I Been Pwned (k-anonimato). Só os testes desligam; produção exige.
    PASSWORD_BREACH_CHECK_ENABLED: z
      .enum(['true', 'false'], { error: 'deve ser true ou false' })
      .default('true')
      .transform((value) => value === 'true'),
    // E-mail (T2.6): só a redefinição de senha pelo link usa (contas novas nascem com senha temporária). SES ou SMTP
    // autenticado em produção, ou `none` no nó sem e-mail (quem esquece a senha pede uma temporária ao administrador);
    // caixa local em desenvolvimento (links nunca vão para o log).
    MAIL_TRANSPORT: z.enum(MAIL_TRANSPORTS).default('dev-mailbox'),
    MAIL_FROM: mailFromEnv,
    ...mailServerEnvShape,
    DATABASE_URL: z
      .string({ error: 'obrigatória' })
      .regex(/^postgres(ql)?:\/\/.+/, { error: 'deve ser uma URL postgresql://' }),
    // Cloudflare Turnstile nos formulários públicos do painel (login e "esqueci minha senha"). Com a chave secreta
    // definida, o token do widget passa a ser obrigatório nessas rotas; sem ela, nada é conferido (em produção, a API
    // avisa na partida). A chave do site é pública (vai ao painel por `GET /v1/auth/client-config`); as duas andam
    // juntas, porque uma sem a outra deixaria o painel sem login. A URL do siteverify só muda fora de produção, para
    // o servidor falso dos testes.
    TURNSTILE_SECRET_KEY: z.string().min(1).optional(),
    TURNSTILE_SITE_KEY: z
      .string()
      .regex(TURNSTILE_SITE_KEY_PATTERN, { error: 'chave do site do Turnstile em formato inválido' })
      .optional(),
    TURNSTILE_SITEVERIFY_URL: z
      .url({ protocol: /^https?$/, error: 'deve ser uma URL http(s) válida' })
      .default(TURNSTILE_SITEVERIFY_URL),
    // Tópico do nó para o sink de um projeto GCP de cliente, sem o projeto do cliente no fim:
    // `projects/<projeto-do-nó>/topics/<prefixo>-security-`, o nome que o módulo do Terraform dá (logs.tf). O start.sh
    // escreve no nó; sem ele (ambiente local), Contas cloud mostra o comando do sink com o tópico a preencher. Não é
    // segredo.
    GCP_SINK_TOPIC_PREFIX: z
      .string()
      .regex(/^projects\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/topics\/[a-z][a-z0-9-]{3,18}-security-$/, {
        error: 'deve ser projects/<projeto>/topics/<prefixo>-security-',
      })
      .optional(),
    ...planEnvShape,
    ...awsReaderEnvShape,
    ...webLogsEnvShape,
    ...wafBlockingEnvShape,
    ...nodePlatformEnvShape,
    // Cofre de credenciais (fase 2): só a chave pública corrente, para cifrar o que o admin cola.
    CREDENTIALS_PUBLIC_KEY: z.string().optional(),
    CREDENTIALS_KEY_VERSION: keyVersionFromEnv.optional(),
    // Agentes do Wazuh nas instâncias do cliente (WAZUH_AGENTS=true no node.conf; desligado por padrão): o endereço,
    // o cliente do nó, as faixas liberadas, o limite, a CA e a senha de registro (agents/agents-config.ts).
    ...apiAgentsEnvShape,
    // Célula compartilhada (CE-01): o domínio e o subdomínio da equipe, só com NODE_MODE=cell (do planEnvShape).
    ...nodeModeEnvShape,
    // Entrada única no SIEM pelo console do responsável (na célula, no endereço da equipe; no nó dedicado, só no da
    // Verax, com PLAN=interno): a origem do console, o cliente e a chave pública fixada, e os interruptores da equipe
    // (`./sso.ts`).
    ...ssoEnvShape,
    // Casos (agrupamento dos alertas), o mesmo valor do worker: `off` (padrão), as rotas deles não existem; `shadow`, só a
    // equipe da Verax lê; `on`, todos os papéis leem os do próprio cliente (`cases/cases-mode.ts`).
    CASES_MODE: casesModeFromEnv,
  })
  .superRefine((env, ctx) => {
    checkPlanEnv(env, ctx);
    checkNodeModeEnv(env, ctx);
    checkNodePlatformEnv(env, ctx);
    checkSsoEnv(env, ctx);
    // Na célula, o WEB_ORIGIN e o API_ORIGIN são os endereços da equipe da Verax (o Better Auth usa o API_ORIGIN como
    // base). Iguais aos derivados do domínio, para nenhum valor solto apontar para outro lugar; os de cada cliente saem
    // do `Host` de cada requisição.
    const cell = cellConfigOf(env);
    if (cell !== null && env.WEB_ORIGIN !== cellPanelOrigin(cell, cell.staffSlug)) {
      ctx.addIssue({
        code: 'custom',
        path: ['WEB_ORIGIN'],
        message: 'na célula, deve ser o painel da equipe: https://<CELL_STAFF_SLUG>.control.<CELL_DOMAIN>',
      });
    }
    if (cell !== null && env.API_ORIGIN !== `https://${cellApiHost(cell, cell.staffSlug)}`) {
      ctx.addIssue({
        code: 'custom',
        path: ['API_ORIGIN'],
        message: 'na célula, deve ser a API da equipe: https://api-<CELL_STAFF_SLUG>.<CELL_DOMAIN>',
      });
    }
    checkPair(env, ['CREDENTIALS_PUBLIC_KEY', 'CREDENTIALS_KEY_VERSION'], ctx);
    // O problema é apontado na chave presente: a que falta sairia só como "não definida".
    if (env.TURNSTILE_SECRET_KEY !== undefined && env.TURNSTILE_SITE_KEY === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['TURNSTILE_SECRET_KEY'],
        message: 'exige TURNSTILE_SITE_KEY (as duas chaves andam juntas, ou nenhuma)',
      });
    }
    if (env.TURNSTILE_SITE_KEY !== undefined && env.TURNSTILE_SECRET_KEY === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['TURNSTILE_SITE_KEY'],
        message: 'exige TURNSTILE_SECRET_KEY (as duas chaves andam juntas, ou nenhuma)',
      });
    }
    if (env.NODE_ENV === 'production' && env.TURNSTILE_SITEVERIFY_URL !== TURNSTILE_SITEVERIFY_URL) {
      ctx.addIssue({
        code: 'custom',
        path: ['TURNSTILE_SITEVERIFY_URL'],
        message: 'só muda fora de produção (servidor falso dos testes)',
      });
    }
    for (const key of ['WEB_ORIGIN', 'API_ORIGIN'] as const) {
      if (env.NODE_ENV === 'production' && !env[key].startsWith('https://')) {
        ctx.addIssue({ code: 'custom', path: [key], message: 'deve usar https em produção' });
      }
    }
    if (env.NODE_ENV === 'production' && !env.PASSWORD_BREACH_CHECK_ENABLED) {
      ctx.addIssue({
        code: 'custom',
        path: ['PASSWORD_BREACH_CHECK_ENABLED'],
        message: 'deve ficar ligado em produção',
      });
    }
    checkMailEnv(env, ctx);
    if (env.NODE_ENV === 'production' && env.TRUST_PROXY_HOPS === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_PROXY_HOPS'],
        message: 'deve contar o ALB (1) em produção',
      });
    }
    if (env.NODE_ENV === 'production' && !env.AUTH_RATE_LIMIT_ENABLED) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_RATE_LIMIT_ENABLED'],
        message: 'deve ficar ligado em produção',
      });
    }
    if (env.NODE_ENV === 'production' && !requiresVerifiedTls(env.DATABASE_URL)) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'deve usar sslmode=verify-full em produção (TLS com certificado conferido)',
      });
    }
  })
  .transform(
    (
      {
        CREDENTIALS_PUBLIC_KEY,
        CREDENTIALS_KEY_VERSION,
        WAZUH_AGENTS,
        WAZUH_AGENTS_ADDRESS,
        WAZUH_AGENTS_TENANT,
        WAZUH_AGENTS_SOURCES,
        WAZUH_AGENTS_MAX,
        WAZUH_AGENTS_CA,
        WAZUH_AGENTS_ENROLLMENT_PASSWORD,
        CELL_DOMAIN,
        CELL_STAFF_SLUG,
        SSO_ISSUER,
        SSO_CLIENT_ID,
        SSO_PUBLIC_KEY,
        ...env
      },
      ctx,
    ) => {
      const cell = cellConfigOf({ NODE_MODE: env.NODE_MODE, CELL_DOMAIN, CELL_STAFF_SLUG });
      // A entrada única num objeto só, com a chave já lida (o texto das variáveis não fica na configuração).
      const sso = ssoConfigOf({
        NODE_MODE: env.NODE_MODE,
        PLAN: env.PLAN,
        SSO_ISSUER,
        SSO_CLIENT_ID,
        SSO_PUBLIC_KEY,
        STAFF_PASSWORD_LOGIN_DISABLED: env.STAFF_PASSWORD_LOGIN_DISABLED,
        STAFF_CUSTOMER_VIEW: env.STAFF_CUSTOMER_VIEW,
      });
      // A chave pública já validada no lugar do texto em base64; sem o par, a API sobe sem o cofre.
      let credentialsPublicKey: VaultPublicKey | null = null;
      if (CREDENTIALS_PUBLIC_KEY !== undefined && CREDENTIALS_KEY_VERSION !== undefined) {
        credentialsPublicKey = vaultKey(
          () => parsePublicKey(CREDENTIALS_PUBLIC_KEY, CREDENTIALS_KEY_VERSION),
          'CREDENTIALS_PUBLIC_KEY',
          ctx,
        );
      }
      // Os agentes num objeto só (null, desligados); o texto das variáveis não fica na configuração.
      const wazuhAgents = wazuhAgentsConfigOf(
        {
          WAZUH_AGENTS,
          WAZUH_AGENTS_ADDRESS,
          WAZUH_AGENTS_TENANT,
          WAZUH_AGENTS_SOURCES,
          WAZUH_AGENTS_MAX,
          WAZUH_AGENTS_CA,
          WAZUH_AGENTS_ENROLLMENT_PASSWORD,
        },
        ctx,
      );
      return { ...withDefaultPlan(env), credentialsPublicKey, wazuhAgents, cell, sso };
    },
  );

export const envSchema = z.preprocess(refusePrivateKeyVariables, apiEnvSchema);

export type Env = z.infer<typeof envSchema>;

/**
 * Variáveis do worker do sync de alertas (T5.3): o banco, o log, o intervalo, o plano, o arquivo das chaves privadas do
 * cofre de credenciais e o e-mail dos avisos (fase 2, PR-16). Nada de autenticação, porque o worker não atende
 * requisição. O indexer tem configuração própria (`loadIndexerConfig`).
 */
const workerEnvObjectSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']),
    LOG_LEVEL: z.enum(logLevels).default('info'),
    DATABASE_URL: z
      .string({ error: 'obrigatória' })
      .regex(/^postgres(ql)?:\/\/.+/, { error: 'deve ser uma URL postgresql://' }),
    /** Intervalo entre execuções do sync. */
    SYNC_INTERVAL_SECONDS: z.coerce.number().int().min(15).max(3600).default(60),
    /**
     * De onde o worker lê, separado por vírgula: `wazuh` (alertas das contas AWS, pelo indexer) e `gcp` (auditoria da
     * GCP, pelas assinaturas do Pub/Sub cadastradas nas contas). O nó da Verax (perfil `lean`, sem Wazuh) usa só `gcp`;
     * o nó de cliente (perfil `standard`) usa `gcp,wazuh`, com o indexer do próprio nó (`INDEXER_AUTH=node`).
     * `cloudflare` (auditoria das contas do Cloudflare, com o token guardado no cofre) exige o cofre de credenciais.
     */
    SYNC_SOURCES: z
      .string()
      .default('wazuh')
      .transform((value) => [...new Set(value.split(',').map((source) => source.trim()))])
      .pipe(
        z
          .array(z.enum(['wazuh', 'gcp', 'cloudflare'], { error: 'fontes aceitas: wazuh, gcp e cloudflare' }))
          .min(1),
      ),
    /**
     * Intervalo da auditoria de cada conta do Cloudflare (o laço da tarefa segue o `SYNC_INTERVAL_SECONDS`; a conta
     * lida há menos que isso fica para a volta seguinte).
     */
    CLOUDFLARE_AUDIT_INTERVAL_SECONDS: z.coerce.number().int().min(60).max(3600).default(300),
    ...planEnvShape,
    // Conexão da AWS pelo papel de leitura sem chave (PR-V5'): com o ID da conta de serviço do nó, a tarefa aws-check
    // confere de verdade (token do Google, STS e S3); sem ele, responde `check_unavailable`.
    ...awsReaderEnvShape,
    ...webLogsEnvShape,
    ...wafBlockingEnvShape,
    ...nodePlatformEnvShape,
    // Cofre de credenciais (fase 2): o arquivo com as chaves privadas de todas as versões ativas (uma por linha,
    // `<versão>:<PEM em base64>`), montado só leitura no worker, e a versão corrente. Só o worker decifra.
    CREDENTIALS_PRIVATE_KEYS_FILE: z.string().min(1, { error: 'deve ser o caminho do arquivo' }).optional(),
    CREDENTIALS_KEY_CURRENT: keyVersionFromEnv.optional(),
    // Agentes do Wazuh (WAZUH_AGENTS=true no node.conf): o arquivo da lista que o host exporta do manager e o cliente
    // do nó, a quem os agentes pertencem. Sempre juntos.
    ...workerAgentsEnvShape,
    // Avisos por e-mail (fase 2, PR-16): o mesmo transporte da API, mais a origem do painel para os links. Sem
    // MAIL_TRANSPORT (o nó sem e-mail, que o start.sh deixa sem nenhuma dessas linhas), `none`: os avisos ficam na fila
    // como `skipped`. Com o e-mail ligado, o remetente e a origem do painel são obrigatórios.
    MAIL_TRANSPORT: z.enum(MAIL_TRANSPORTS).default('none'),
    MAIL_FROM: mailFromEnv.optional(),
    ...mailServerEnvShape,
    WEB_ORIGIN: webOriginFromEnv.optional(),
    // Wazuh no nó (perfil standard, PR-V4'): a pasta dos sinais sem segredo entre o worker e o host (a geração das
    // contas AWS, a aplicação no manager e o token do Google). Com ela, entra a tarefa `wazuh-config`.
    WAZUH_SIGNAL_DIR: z
      .string()
      .regex(/^\/[\w./-]+$/, { error: 'deve ser o caminho absoluto da pasta dos sinais do Wazuh' })
      .optional(),
    // API do manager do Wazuh do nó (perfil standard, PR-V6): o endereço, a CA e a senha do verax_stats, os três juntos.
    // Com eles, entra a tarefa `wazuh-usage` (o medidor da AWS e a saúde da ingestão).
    ...wazuhApiEnvShape,
    // Canal da célula com o plano de controle (CE-05, só com NODE_MODE=cell): os três juntos.
    ...cellChannelEnvShape,
    // O primeiro administrador dos clientes da célula (CE-04 e CE-05): as duas pastas, juntas e só na célula.
    ...tenantBootstrapEnvShape,
    // Estado do nó nos guest attributes da VM (nó de cliente, CUSTOMER_MODE=true no node.conf): a tarefa `node-status`
    // publica a versão, as contas conectadas, o último evento e o disco livre. VERAX_NODE_COMMIT é o commit instalado (o de
    // /etc/verax/images.env), obrigatório com NODE_STATUS=true. Sem as duas, nada muda (o nó da Verax).
    NODE_STATUS: z
      .enum(['true', 'false'], { error: 'use true ou false' })
      .default('false')
      .transform((value) => value === 'true'),
    VERAX_NODE_COMMIT: z
      .string()
      .regex(/^[0-9a-f]{40}$/, { error: 'deve ser o commit instalado (40 caracteres hexadecimais)' })
      .optional(),
    // Sincronização com o plano de controle (nó dedicado de cliente, CUSTOMER_MODE=true no node.conf): a tarefa
    // `control-plane-sync` conta o que o nó aplicou e traz as fontes de log que a Verax cadastrou no console. Na VM
    // própria, a chave do nó vem por arquivo (`common/config/control-plane-sync.ts`).
    ...controlPlaneSyncEnvShape,
    // Casos (agrupamento dos alertas): `off` (padrão), nenhuma tarefa deles roda; `shadow` e `on`, os alertas ganham caso
    // (`cases/cases-mode.ts`).
    CASES_MODE: casesModeFromEnv,
  })
  .superRefine((env, ctx) => {
    checkPlanEnv(env, ctx);
    checkMailEnv(env, ctx);
    checkNodePlatformEnv(env, ctx);
    checkControlPlaneSyncEnv(env, ctx);
    // Os avisos ainda montam os links com um WEB_ORIGIN só: na célula, levariam o cliente ao painel de outro. Até os
    // links serem por cliente, a célula não manda aviso (ficam na fila como `skipped`, como no nó sem e-mail).
    if (env.NODE_MODE === 'cell' && env.MAIL_TRANSPORT !== 'none') {
      ctx.addIssue({
        code: 'custom',
        path: ['MAIL_TRANSPORT'],
        message: 'deve ser none com NODE_MODE=cell (os links dos avisos ainda não são por cliente)',
      });
    }
    if (env.MAIL_TRANSPORT !== 'none') {
      for (const key of ['MAIL_FROM', 'WEB_ORIGIN'] as const) {
        if (env[key] === undefined) {
          ctx.addIssue({
            code: 'custom',
            path: [key],
            message: 'obrigatória com o e-mail ligado (MAIL_TRANSPORT)',
          });
        }
      }
    }
    if (
      env.NODE_ENV === 'production' &&
      env.WEB_ORIGIN !== undefined &&
      !env.WEB_ORIGIN.startsWith('https://')
    ) {
      ctx.addIssue({ code: 'custom', path: ['WEB_ORIGIN'], message: 'deve usar https em produção' });
    }
    checkPair(env, ['CREDENTIALS_PRIVATE_KEYS_FILE', 'CREDENTIALS_KEY_CURRENT'], ctx);
    checkPair(env, ['WAZUH_AGENTS_FILE', 'WAZUH_AGENTS_TENANT'], ctx);
    checkTogether(env, WAZUH_API_KEYS, ctx);
    checkTogether(env, CELL_CHANNEL_KEYS, ctx);
    checkTogether(env, TENANT_BOOTSTRAP_KEYS, ctx);
    if (env.NODE_MODE !== 'cell') {
      for (const key of [...CELL_CHANNEL_KEYS, ...TENANT_BOOTSTRAP_KEYS]) {
        if (env[key] !== undefined) {
          ctx.addIssue({ code: 'custom', path: [key], message: 'só existe com NODE_MODE=cell' });
        }
      }
    }
    if (env.NODE_STATUS && env.VERAX_NODE_COMMIT === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['VERAX_NODE_COMMIT'],
        message: 'obrigatória com NODE_STATUS=true (a versão publicada nos guest attributes)',
      });
    }
    if (env.SYNC_SOURCES.includes('cloudflare') && env.CREDENTIALS_PRIVATE_KEYS_FILE === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['SYNC_SOURCES'],
        message:
          'a fonte cloudflare lê o token do cofre de credenciais: exige CREDENTIALS_PRIVATE_KEYS_FILE e CREDENTIALS_KEY_CURRENT',
      });
    }
    // Fora da GCP (a VM própria e o nó na AWS), sem a identidade do Google, o Pub/Sub é lido com a chave da conta de
    // serviço de leitura de cada conta, que só abre com o cofre.
    if (
      env.NODE_PLATFORM !== 'gcp' &&
      env.SYNC_SOURCES.includes('gcp') &&
      env.CREDENTIALS_PRIVATE_KEYS_FILE === undefined
    ) {
      const where = env.NODE_PLATFORM === 'vm' ? 'na VM própria' : 'no nó na AWS';
      ctx.addIssue({
        code: 'custom',
        path: ['SYNC_SOURCES'],
        message: `${where}, a fonte gcp lê a chave da conta de serviço do cofre de credenciais: exige CREDENTIALS_PRIVATE_KEYS_FILE e CREDENTIALS_KEY_CURRENT`,
      });
    }
    if (env.NODE_ENV === 'production' && !requiresVerifiedTls(env.DATABASE_URL)) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'deve usar sslmode=verify-full em produção (TLS com certificado conferido)',
      });
    }
  })
  .transform(
    (
      {
        CREDENTIALS_PRIVATE_KEYS_FILE,
        CREDENTIALS_KEY_CURRENT,
        WAZUH_AGENTS_FILE,
        WAZUH_AGENTS_TENANT,
        NODE_STATUS,
        VERAX_NODE_COMMIT,
        WAZUH_API_URL,
        WAZUH_API_CA_FILE,
        WAZUH_STATS_PASSWORD,
        CELL_ID,
        CELL_COMMANDS_SUBSCRIPTION,
        CELL_REPORTS_TOPIC,
        TENANT_BOOTSTRAP_DIR,
        TENANT_BOOTSTRAP_STATUS_DIR,
        CONTROL_PLANE_SYNC,
        CONTROL_PLANE_USERS,
        CONTROL_PLANE_ORIGIN,
        CONTROL_PLANE_NODE_KEY_FILE,
        ...env
      },
      ctx,
    ) => {
      // As chaves já lidas do arquivo (um objeto que não vira JSON nem texto de log); o caminho não fica na configuração.
      let credentialsKeyring: VaultKeyring | null = null;
      if (CREDENTIALS_PRIVATE_KEYS_FILE !== undefined && CREDENTIALS_KEY_CURRENT !== undefined) {
        credentialsKeyring = vaultKey(
          () => parsePrivateKeys(readPrivateKeysFile(CREDENTIALS_PRIVATE_KEYS_FILE), CREDENTIALS_KEY_CURRENT),
          'CREDENTIALS_PRIVATE_KEYS_FILE',
          ctx,
        );
      }
      const wazuhAgents = wazuhAgentsFeedOf({ WAZUH_AGENTS_FILE, WAZUH_AGENTS_TENANT });
      // A tarefa `node-status` só existe com o interruptor (e a versão, que o superRefine exige com ele).
      const nodeStatus =
        NODE_STATUS && VERAX_NODE_COMMIT !== undefined ? { version: VERAX_NODE_COMMIT } : null;
      // A tarefa `wazuh-usage` só existe com os três (o superRefine exige todos ou nenhum); a senha não fica solta.
      const wazuhApi =
        WAZUH_API_URL !== undefined && WAZUH_API_CA_FILE !== undefined && WAZUH_STATS_PASSWORD !== undefined
          ? new WazuhApiConfig(WAZUH_API_URL, WAZUH_API_CA_FILE, WAZUH_STATS_PASSWORD)
          : null;
      // O canal da célula só existe com os três (o superRefine exige todos ou nenhum, e só na célula).
      const cellChannel: CellChannelConfig | null =
        CELL_ID !== undefined && CELL_COMMANDS_SUBSCRIPTION !== undefined && CELL_REPORTS_TOPIC !== undefined
          ? {
              cellId: CELL_ID,
              commandsSubscription: CELL_COMMANDS_SUBSCRIPTION,
              reportsTopic: CELL_REPORTS_TOPIC,
            }
          : null;
      const tenantBootstrap =
        TENANT_BOOTSTRAP_DIR !== undefined && TENANT_BOOTSTRAP_STATUS_DIR !== undefined
          ? { requestsDir: TENANT_BOOTSTRAP_DIR, statusDir: TENANT_BOOTSTRAP_STATUS_DIR }
          : null;
      // A sincronização num objeto só (null, desligada), com a chave do nó já lida; o caminho não fica na configuração.
      const controlPlaneSync = controlPlaneSyncConfigOf(
        {
          CONTROL_PLANE_SYNC,
          CONTROL_PLANE_USERS,
          CONTROL_PLANE_ORIGIN,
          CONTROL_PLANE_NODE_KEY_FILE,
          NODE_MODE: env.NODE_MODE,
          NODE_PLATFORM: env.NODE_PLATFORM,
          NODE_SA_UNIQUE_ID: env.NODE_SA_UNIQUE_ID,
          VERAX_NODE_COMMIT,
        },
        ctx,
      );
      return {
        ...withDefaultPlan(env),
        credentialsKeyring,
        wazuhAgents,
        nodeStatus,
        controlPlaneSync,
        wazuhApi,
        cellChannel,
        tenantBootstrap,
      };
    },
  );

export const workerEnvSchema = z.preprocess(
  (source, ctx) => refuseForeignAwsVariables(refuseKeysInEnvironment(source, ctx), ctx),
  workerEnvObjectSchema,
);

export type WorkerEnv = z.infer<typeof workerEnvSchema>;
