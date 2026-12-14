import {
  cloudflareOauthClientIdSchema,
  cloudflareOauthScopeSchema,
  cloudflareOauthScopesSchema,
  isCloudflareOauthRedirectUri,
  isSharedIntelCidr,
  tenantSlugSchema,
} from '@verax/shared';
import { z } from 'zod';
import { cloudflareOauthRedirectUri } from '../../cloudflare-oauth/redirect-uri.js';
import { parseEd25519PrivateKey, parseEd25519PublicKey } from '../../internal/internal-token.js';

const logLevels = ['fatal', 'error', 'warn', 'info', 'debug', 'trace'] as const;

/**
 * Papel do processo: a mesma imagem sobe como `cp-public` (rotas públicas), `cp-worker` (passos internos) ou
 * `cp-admin` (console do responsável, com login próprio: tabelas de preços e de custos, publicação e DRE).
 */
export const ROLES = ['public', 'worker', 'admin'] as const;
export type Role = (typeof ROLES)[number];

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

export function otherRoles(role: Role): Role[] {
  return ROLES.filter((candidate) => candidate !== role);
}

/**
 * Onde o plano de controle roda: `gcp` (Cloud Run, Firestore, Cloud Tasks, Secret Manager e tokens do Google; o
 * padrão) ou `aws` (desde 02/12/2026, a saída da GCP: os três papéis em contêineres no mesmo servidor, o estado no
 * PostgreSQL de `DATABASE_URL`, a fila de passos e o relógio no próprio cp-worker, os segredos do console no ambiente e
 * os tokens internos assinados com Ed25519, `internal/internal-token.ts`).
 */
/** Nome de um bucket do S3 (a regra da AWS, sem `..`). */
const awsBucket = z
  .string()
  .regex(/^(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, { error: 'nome de bucket do S3 inválido' });
/** Id de uma distribuição da CloudFront. */
const cloudfrontId = z
  .string()
  .regex(/^[A-Z0-9]{8,32}$/, { error: 'id de distribuição da CloudFront inválido' });

export const CP_PLATFORMS = ['gcp', 'aws'] as const;
export type CpPlatform = (typeof CP_PLATFORMS)[number];

/** `true`/`false` com padrão. O `.default()` vem antes do `.transform()`: depois dele, o padrão sairia sem converter. */
const boolean = (fallback: 'true' | 'false') =>
  z
    .enum(['true', 'false'], { error: 'deve ser true ou false' })
    .default(fallback)
    .transform((value) => value === 'true');

const httpsUrl = z.url({ protocol: /^https$/, error: 'deve ser uma URL https válida' });

/** Lista separada por vírgula; itens repetidos contam uma vez. */
const list = <T extends z.ZodType<string, string>>(item: T, min = 1) =>
  z
    .string()
    .transform((value) => [...new Set(value.split(',').map((part) => part.trim()))].filter(Boolean))
    .pipe(z.array(item).min(min, { error: 'deve ter ao menos um item' }));

const email = z.email({ error: 'deve ser um e-mail válido' });
const serviceAccountEmail = z.string().regex(/^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/, {
  error: 'deve ser o e-mail de uma conta de serviço',
});

/**
 * Remetente de e-mail como o SMTP aceita no `From`: `endereco@dominio` ou `Nome <endereco@dominio>`. O nome não
 * pode ter `<`, `>`, aspas, barra invertida nem quebra de linha (ou vai inteiro entre aspas); o endereço é um e-mail.
 */
const MAILBOX_NAME_PATTERN = /^(?:"[^"\\\r\n]{1,64}"|[^<>"\\\r\n]{1,64})$/;
function isMailbox(value: string): boolean {
  if (value.includes('\r') || value.includes('\n')) return false;
  if (!value.endsWith('>')) return email.safeParse(value).success;
  const open = value.lastIndexOf('<');
  if (open < 0) return false;
  const name = value.slice(0, open).trim();
  const address = value.slice(open + 1, -1);
  return (name === '' || MAILBOX_NAME_PATTERN.test(name)) && email.safeParse(address).success;
}
const mailbox = z
  .string()
  .max(400)
  .refine(isMailbox, { error: 'deve ser um e-mail válido ou "Nome <e-mail>"' });

/** Identificadores da GCP e do Cloudflare, no formato exigido por cada serviço. */
const gcpProjectId = z
  .string()
  .regex(/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/, { error: 'ID de projeto GCP inválido' });
const gcpRegion = z.string().regex(/^[a-z]+-[a-z]+[0-9]$/, { error: 'região GCP inválida' });
const gcpZone = z.string().regex(/^[a-z]+-[a-z]+[0-9]-[a-z]$/, { error: 'zona GCP inválida' });
const gcsBucket = z
  .string()
  .regex(/^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/, { error: 'nome de bucket inválido' });
const gcpResourceName = z.string().regex(/^[a-z][a-z0-9-]{0,62}$/, { error: 'nome de recurso inválido' });
const cloudflareId = z.string().regex(/^[0-9a-f]{32}$/, { error: 'deve ter 32 dígitos hexadecimais' });
// Classe única e tamanho limitado: tempo linear, sem backtracking (o DNS valida o resto).
const hostname = z
  .string()
  .regex(/^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$/i, { error: 'nome de domínio inválido' });
const hostPort = z.string().regex(/^[a-z0-9.-]+:[0-9]{1,5}$/i, { error: 'deve ter o formato host:porta' });
/** Endereço IP ou bloco CIDR (v4 ou v6), para a lista de proxies confiáveis. */
const ipOrCidr = z.union([z.ipv4(), z.cidrv4(), z.ipv6(), z.cidrv6()], {
  error: 'deve ser um endereço IP ou um bloco CIDR',
});
/** Versão de um release do nó (letras, números, ponto e traço); com o provisionamento ligado, `node-vX.Y.Z`. */
const releaseVersion = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, { error: 'versão inválida (letras, números, ponto, traço)' });

/** Uma origem https sem nada além dela (`https://host`, minúsculas, sem porta, caminho, consulta nem usuário). */
export function isHttpsOrigin(value: string): boolean {
  if (value.length > 200) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.port === '' && url.origin === value;
  } catch {
    return false;
  }
}

/**
 * Chave do site do Turnstile: um dígito, `x` e de 20 a 40 caracteres (as reais começam com `0x`; as de teste da
 * Cloudflare, como `1x00000000000000000000AA`, com `1x`, `2x` ou `3x`). A mesma expressão da API do nó
 * (`apps/api/src/common/config/env.schema.ts`).
 */
export const TURNSTILE_SITE_KEY_PATTERN = /^[0-9]x[0-9A-Za-z_-]{20,40}$/;
/** Chave de site real da Cloudflare: com ela, o `hostname` do siteverify precisa ser o do console. */
export const REAL_TURNSTILE_SITE_KEY_PREFIX = '0x';

const REDIRECT_URI_ERROR =
  'deve ser um endereço https completo e canônico, sem consulta nem fragmento (ex.: https://api-equipe.exemplo.com.br/v1/auth/sso/callback)';

/**
 * Um endereço de retorno da entrada única: https, sem porta, usuário, consulta nem fragmento, e já na forma canônica
 * (o que o `URL` devolve é igual ao texto). Comparado por igualdade exata com o `redirect_uri` de cada pedido.
 */
export function isExactRedirectUri(value: string): boolean {
  if (value.length > 200) return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.port === '' &&
      url.username === '' &&
      url.password === '' &&
      url.search === '' &&
      url.hash === '' &&
      url.pathname.length > 1 &&
      url.href === value
    );
  } catch {
    return false;
  }
}

/** O endereço público da sincronização do nó (`NODE_SYNC_PATH` no cp-public), o audience do token do nó gerenciado. */
export const DEFAULT_NODE_SYNC_AUDIENCE = 'https://conta.veraxsistemas.com.br/v1/node-sync';

/**
 * O audience do token de identidade do nó gerenciado: https, sem porta, usuário, consulta nem fragmento, já na forma
 * canônica e terminando no caminho da rota (`/v1/node-sync`). Comparado por igualdade exata com o `aud` do token.
 */
export function isNodeSyncAudience(value: string): boolean {
  return isExactRedirectUri(value) && new URL(value).pathname === '/v1/node-sync';
}

/**
 * Versão do nó que o provisionamento instala: o release `node-vX.Y.Z` do manifesto assinado (`scripts/node-release.sh`),
 * o mesmo formato da variável `node_version` do `envs/tenant` e do `boot-install.sh` (PR-N7).
 */
export const NODE_RELEASE_PATTERN = /^node-v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/;
export function isNodeRelease(value: string): boolean {
  return NODE_RELEASE_PATTERN.test(value);
}

const MAIL_LOCAL_BODY = /^[A-Za-z0-9_+.'-]*$/;
const MAIL_LOCAL_END = /^[A-Za-z0-9_+-]$/;
const MAIL_DOMAIN_LABEL = /^[A-Za-z0-9][A-Za-z0-9-]*$/;
const MAIL_TOP_LABEL = /^[A-Za-z]{2,}$/;

/**
 * O e-mail na forma do `z.email()` do zod 4 e das `validation` do `envs/tenant` (a expressão
 * `^[A-Za-z0-9_'+.-]*[A-Za-z0-9_+-]@([A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$`, sem ponto no começo nem dois pontos
 * seguidos), conferida por partes, sem quantificador aninhado: a parte local, cada rótulo do domínio e o último, só de
 * letras. O apóstrofo é aceito aqui; `isNodeMailAddress` o recusa.
 */
export function isMailAddress(value: string): boolean {
  if (value.length > 254 || value.startsWith('.') || value.includes('..')) return false;
  const at = value.indexOf('@');
  if (at <= 0 || at !== value.lastIndexOf('@')) return false;
  const local = value.slice(0, at);
  const labels = value.slice(at + 1).split('.');
  const top = labels.pop();
  return (
    MAIL_LOCAL_BODY.test(local) &&
    MAIL_LOCAL_END.test(local.slice(-1)) &&
    labels.length >= 1 &&
    labels.every((label) => MAIL_DOMAIN_LABEL.test(label)) &&
    top !== undefined &&
    MAIL_TOP_LABEL.test(top)
  );
}

/**
 * Remetente dos e-mails do nó (MAIL_FROM do node.conf): só o endereço, sem "Nome <...>" e sem apóstrofo, que a
 * instalação sem operador recusa (o arquivo de ambiente do `start.sh` não o comporta; `re_mail` do `boot-install.sh`).
 */
export function isNodeMailAddress(value: string): boolean {
  return !value.includes("'") && isMailAddress(value);
}

const HOST_LABEL = /^[a-z0-9-]{1,63}$/;

/**
 * Servidor de envio dos nós de clientes (`SMTP_HOST_NODES`): um nome de domínio em minúsculas, com dois rótulos ou
 * mais, cada um de 1 a 63 caracteres sem hífen nas pontas, até 253 no total. A mesma regra do `envs/tenant`
 * (`smtp_host`) e do `boot-install.sh` (`verax-smtp-host`), conferida por partes, sem quantificador aninhado.
 */
export function isNodeSmtpHost(value: string): boolean {
  if (value.length > 253) return false;
  const labels = value.split('.');
  return (
    labels.length >= 2 &&
    labels.every((label) => HOST_LABEL.test(label) && !label.startsWith('-') && !label.endsWith('-'))
  );
}

/** Usuário do servidor de envio dos nós (`SMTP_USER_NODES`): o que cabe numa linha do node.conf, sem aspas nem espaço. */
const NODE_SMTP_USER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9@._+-]{0,253}$/;
export function isNodeSmtpUser(value: string): boolean {
  return NODE_SMTP_USER_PATTERN.test(value);
}

/**
 * Senha da caixa de envio dos nós (o conteúdo de `cp-nodes-smtp-password`), conferida antes de ir para o cofre de cada
 * nó: de 1 a 512 caracteres, só ASCII visível e sem aspa simples. O `start.sh` do nó a escreve entre aspas simples no
 * arquivo de ambiente da API e do worker e recusa aspa simples e quebra de linha: uma senha fora disso deixaria o nó sem
 * subir. Nunca vai para erro nem log.
 */
const NODE_SMTP_PASSWORD_PATTERN = /^[\x21-\x26\x28-\x7e]{1,512}$/;
export function isNodeSmtpPassword(value: string): boolean {
  return NODE_SMTP_PASSWORD_PATTERN.test(value);
}

/**
 * Registro das imagens do Verax (API e migrations) que o nó do cliente usa, pelo digest do manifesto: o GHCR público
 * do repositório (`ghcr.io/<dono>/<repositório>`, sem login e sem limpeza) ou o Artifact Registry do projeto da Verax
 * (`<região>-docker.pkg.dev/<projeto>/<registro>`). Os mesmos dois formatos do `boot-install.sh` e do `envs/tenant`.
 */
const GHCR_REPOSITORY_PATTERN = /^ghcr\.io\/[a-z0-9-]{1,39}\/[a-z0-9._-]{1,100}$/;
const ARTIFACT_REGISTRY_PATTERN =
  /^[a-z0-9-]+-docker\.pkg\.dev\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/[a-z0-9-]{1,63}$/;
export function isNodeImagesRepository(value: string): boolean {
  return GHCR_REPOSITORY_PATTERN.test(value) || ARTIFACT_REGISTRY_PATTERN.test(value);
}
/** O padrão (decisão do CP-07, à espera do responsável): o GHCR público deste repositório, que o PR-N7 já aceita. */
export const DEFAULT_NODE_IMAGES_REPOSITORY = 'ghcr.io/williandotdev/verax-control';

/**
 * Chaves da Stripe: a chave restrita (`rk_`) é a esperada; a completa (`sk_`) passa no formato, mas o responsável
 * foi orientado a não usá-la (plano §9). O trecho `test`/`live` decide o modo e é conferido com `STRIPE_LIVE`.
 */
const stripeSecretKey = z
  .string()
  .regex(/^(sk|rk)_(test|live)_[A-Za-z0-9]{8,}$/, { error: 'chave da Stripe em formato inválido' });
/** O id de uma alíquota de imposto da Stripe (`txr_...`). */
export const stripeTaxRateIdSchema = z
  .string()
  .regex(/^txr_[A-Za-z0-9_]{3,255}$/, { error: 'alíquota da Stripe em formato inválido (txr_...)' });
const stripeWebhookSecret = z
  .string()
  .regex(/^whsec_[A-Za-z0-9]{8,}$/, { error: 'segredo de webhook da Stripe em formato inválido' });

/**
 * Variáveis que passam a ser obrigatórias com `PROVISIONING_ENABLED=true` (plano §2.5), em qualquer papel. Desde o
 * CP-07, `IMAGES_PROJECT_ID` não está mais aqui: o registro das imagens do nó é `NODE_IMAGES_REPOSITORY` (com padrão),
 * e o projeto do Artifact Registry só importa a quem escolher ele.
 */
export const PROVISIONING_REQUIRED = [
  'NODES_PROJECT_ID',
  'NODES_REGION',
  'NODES_ZONE',
  'TFSTATE_BUCKET',
  'TERRAFORM_JOB_NAME',
  'RELEASE_BUCKET',
  'NODE_RELEASE',
  'MAIL_FROM_NODES',
] as const;

/**
 * As que só o cp-worker precisa para provisionar (CP-07): o token e a zona do Cloudflare (túnel e DNS), os projetos do
 * Firebase dos painéis e o e-mail da conta de suporte da Verax em cada nó (CP-10). Conferidas na partida só no papel
 * worker com `PROVISIONING_ENABLED=true`: o cp-public nunca recebe o token do Cloudflare (`ROLE_ONLY`).
 */
export const PROVISIONING_WORKER_REQUIRED = [
  'CLOUDFLARE_API_TOKEN',
  'CLOUDFLARE_ACCOUNT_ID',
  'CLOUDFLARE_ZONE_ID',
  'FIREBASE_PANEL_PROJECTS',
  'BOOTSTRAP_SUPPORT_EMAIL',
] as const;

const envShape = {
  // Papel
  ROLE: z.enum(ROLES, { error: 'deve ser public, worker ou admin' }),
  NODE_ENV: z.enum(['development', 'test', 'production']),
  LOG_LEVEL: z.enum(logLevels).default('info'),
  // O Cloud Run define PORT (8080 por padrão); o valor precisa bater com a porta do contêiner.
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),

  // Plataforma (ver `CP_PLATFORMS`). Na AWS: o banco (`DATABASE_URL`, os três papéis), a chave privada do token
  // interno de cada papel (`INTERNAL_TOKEN_PRIVATE_KEY`, uma por contêiner) e, só no cp-worker, as três chaves
  // públicas que ele aceita. Os segredos do console (ADMIN_TOTP_KEY, ADMIN_SSO_SIGNING_KEY e
  // ADMIN_TURNSTILE_SECRET_KEY) vêm do ambiente do cp-admin, no lugar dos cofres do Secret Manager.
  CP_PLATFORM: z.enum(CP_PLATFORMS, { error: 'deve ser gcp ou aws' }).default('gcp'),
  DATABASE_URL: z
    .string()
    .regex(/^postgres(ql)?:\/\/\S+$/, { error: 'deve ser uma URL postgresql://' })
    .optional(),
  INTERNAL_TOKEN_PRIVATE_KEY: z.string().min(40).max(4096).optional(),
  INTERNAL_PUBLIC_KEY_PUBLIC: z.string().min(40).max(4096).optional(),
  INTERNAL_PUBLIC_KEY_ADMIN: z.string().min(40).max(4096).optional(),
  INTERNAL_PUBLIC_KEY_WORKER: z.string().min(40).max(4096).optional(),
  ADMIN_TOTP_KEY: z.string().min(1).max(4096).optional(),
  ADMIN_SSO_SIGNING_KEY: z.string().min(1).max(8192).optional(),
  ADMIN_TURNSTILE_SECRET_KEY: z.string().min(1).max(4096).optional(),
  // A frota na AWS (só o cp-worker, `fleet/aws-fleet-cloud.ts`): o arquivo das credenciais temporárias dos papéis da
  // frota que o host renova (`infra/aws/envs/control-plane`, `fleet-credentials.sh`), o bucket, a distribuição e a
  // função viewer-response dos painéis (`infra/aws/envs/panel`), a demonstração (`infra/aws/envs/demo`; sem o bucket
  // e a distribuição, ela fica fora da frota), o documento do SSM que atualiza um nó (`infra/aws/envs/nodes`), o
  // repositório dos releases e o slug do nó da própria Verax (a canária). Sem o arquivo e o bucket dos painéis, a
  // frota fica desligada (`fleet_unconfigured`), como sem RELEASE_BUCKET na GCP.
  FLEET_AWS_CREDENTIALS_FILE: z
    .string()
    .regex(/^\/[A-Za-z0-9._/-]{1,200}$/, { error: 'deve ser um caminho absoluto' })
    .optional(),
  FLEET_PANEL_BUCKET: awsBucket.optional(),
  FLEET_PANEL_DISTRIBUTION: cloudfrontId.optional(),
  FLEET_PANEL_FUNCTION: z
    .string()
    .regex(/^[A-Za-z0-9_-]{1,64}$/)
    .default('verax-panel-viewer-response'),
  FLEET_DEMO_BUCKET: awsBucket.optional(),
  FLEET_DEMO_DISTRIBUTION: cloudfrontId.optional(),
  FLEET_DEMO_ORIGIN: z
    .string()
    .refine(isHttpsOrigin, { error: 'deve ser só a origem https da demonstração' })
    .default('https://control.veraxsistemas.com.br'),
  FLEET_UPDATE_DOCUMENT: z
    .string()
    .regex(/^[A-Za-z0-9_.-]{3,128}$/)
    .default('verax-node-update'),
  FLEET_GITHUB_REPOSITORY: z
    .string()
    .regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/)
    .default('williandotdev/verax-control'),
  FLEET_VERAX_SLUG: z
    .string()
    .regex(/^[a-z][a-z0-9-]{1,14}[a-z0-9]$/)
    .default('verax'),

  // IP do cliente (limites por IP, logs). O Cloud Run acrescenta ao X-Forwarded-For o IP de quem se conectou a
  // ele, e esse acréscimo ninguém forja. O IP do cliente é o primeiro endereço não confiável, de trás para a
  // frente (`req.ip` do Express, com a regra de `common/http/client-ip.ts`):
  // - TRUST_PROXY_HOPS: quantos saltos, contados do contêiner, são confiáveis só pela posição. No Cloud Run é 1
  //   (o front end do próprio Cloud Run), e é o padrão, sem depender do Terraform. Com 0 (só fora do Cloud Run),
  //   o X-Forwarded-For é ignorado. Contar 2 para "pular" o Hosting seria forjável: quem chama o run.app direto
  //   está um salto mais perto e escolheria o próprio IP;
  // - TRUSTED_PROXIES: endereços ou blocos CIDR confiáveis em qualquer posição: as saídas do Firebase Hosting
  //   (Fastly) que se conectam ao Cloud Run. Sem a lista, uma requisição pelo Hosting tem como "cliente" a saída
  //   do Hosting, e os limites por IP se juntam num balde só (degradação, não forja). O responsável preenche com
  //   os endereços que aparecem em `req.ip` nos logs do cp-public (ou a lista pública da Fastly); um chamador
  //   direto do run.app continua identificado pelo IP que o Cloud Run acrescentou, o dele.
  // O cabeçalho Fastly-Client-IP não é usado: chamando o run.app direto, qualquer um o forjaria.
  // O Terraform não define nenhuma das duas; o responsável põe TRUSTED_PROXIES (e TRUST_PROXY_HOPS, só se quiser
  // algo diferente do padrão) em `service_env`, as variáveis comuns aos dois serviços. O console do responsável
  // (cp-admin) não as recebe: lá a lista fica vazia de propósito (confiar na CDN deixaria quem tem um serviço nela
  // forjar o X-Forwarded-For no run.app e escapar do limite do login; admin-auth.controller.ts).
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(1),
  TRUSTED_PROXIES: list(ipOrCidr).optional(),

  // Site (CP-03): origens aceitas no CORS e páginas de retorno do Checkout. Os links dos textos legais no aceite do
  // Checkout saem da origem de SITE_SUCCESS_URL (`/termos`, `/privacidade`, `/dpa`). As versões dos textos não são
  // variáveis: saem das publicadas pelo console no Firestore (`legal/legal-store.ts`). Uma `TERMS_VERSION`,
  // `PRIVACY_VERSION` ou `DPA_VERSION` antiga ainda no ambiente é ignorada (o schema não a conhece).
  // Site e Stripe ficam opcionais mesmo no cp-public: sem o grupo completo (`CHECKOUT_REQUIRED`, em
  // checkout/checkout-settings.ts), o serviço sobe, avisa quais faltam e o checkout responde 503.
  SITE_ORIGINS: list(httpsUrl).optional(),
  SITE_SUCCESS_URL: httpsUrl.optional(),
  SITE_CANCEL_URL: httpsUrl.optional(),

  // Stripe (CP-03 e CP-04). Chaves de teste e de produção são segredos distintos; STRIPE_LIVE diz qual vale (e o
  // webhook ignora evento do outro modo). Sem STRIPE_WEBHOOK_SECRET e STRIPE_SECRET_KEY o webhook responde 503 sem
  // ler nada (a Stripe repete por até 3 dias); a partida avisa quais faltam.
  STRIPE_SECRET_KEY: stripeSecretKey.optional(),
  STRIPE_WEBHOOK_SECRET: stripeWebhookSecret.optional(),
  STRIPE_LIVE: boolean('false'),
  // Os preços não são variáveis: saem da tabela de preços publicada no Firestore (preço configurável). Uma
  // `STRIPE_PRICE_LOOKUP_*` antiga ainda no ambiente é ignorada (o schema não a conhece).
  STRIPE_PORTAL_LOGIN_URL: httpsUrl.optional(),
  // A alíquota de imposto da Stripe (`txr_...`, exclusiva) que o checkout aplica quando a tabela de preços vigente é
  // `exclusive` (o "+ impostos"): o `stripe-setup` a cria e imprime o id. No cp-public, o checkout a confere na Stripe
  // a cada sessão; no cp-admin, sem ela a publicação de uma tabela `exclusive` é recusada. Só o id: o percentual fica
  // na Stripe e no modelo de custos, nunca no repositório.
  STRIPE_TAX_RATE_ID: stripeTaxRateIdSchema.optional(),

  // Estado e filas. O banco gratuito do Firestore é o `(default)`; o projeto vem do ambiente do Cloud Run, e só
  // precisa ser informado com o emulador (testes e desenvolvimento), que não tem metadados de projeto.
  FIRESTORE_DATABASE: z
    .string()
    .regex(/^(\(default\)|[a-z0-9-]{4,63})$/, { error: 'nome de banco do Firestore inválido' })
    .default('(default)'),
  FIRESTORE_PROJECT_ID: gcpProjectId.optional(),
  FIRESTORE_EMULATOR_HOST: hostPort.optional(),
  // Cloud Tasks (CP-04): a fila é `projects/<TASKS_PROJECT_ID>/locations/<TASKS_LOCATION>/queues/<nome>`. Sem o grupo
  // inteiro (`STEP_QUEUE_REQUIRED`, em queue/step-queue.module.ts) o serviço sobe e avisa quais faltam, e o webhook
  // que precisar enfileirar responde 500 (a Stripe repete a entrega). O Terraform deriva todas (run.tf).
  TASKS_PROJECT_ID: gcpProjectId.optional(),
  TASKS_LOCATION: gcpRegion.optional(),
  TASKS_QUEUE_PROVISIONING: gcpResourceName.optional(),
  TASKS_QUEUE_LIFECYCLE: gcpResourceName.optional(),
  // Quem chama o cp-worker (contrato com identities.tf e run.tf do Terraform): as tasks e o Scheduler levam o token
  // OIDC da conta `cp-invoker`, a única cujo token chega ao worker; WORKER_SA_EMAIL e SCHEDULER_SA_EMAIL apontam as
  // duas para ela. O worker (CP-07) confere no token `aud == WORKER_URL` e `email` em
  // {WORKER_SA_EMAIL, SCHEDULER_SA_EMAIL} ∪ OWNER_PRINCIPALS; quem enfileira no Cloud Tasks (CP-04 e CP-07) usa
  // WORKER_SA_EMAIL como conta do token (o cp-public e o cp-worker só têm `actAs` na cp-invoker). Tudo isso o
  // Terraform deriva; o responsável não define nenhuma delas em `service_env`.
  // Na AWS o cp-worker fica na rede interna dos contêineres (`http://cp-worker:8080`): lá o http é aceito.
  WORKER_URL: z.url({ protocol: /^https?$/, error: 'deve ser uma URL http(s) válida' }).optional(),
  WORKER_SA_EMAIL: serviceAccountEmail.optional(),
  SCHEDULER_SA_EMAIL: serviceAccountEmail.optional(),
  // Os responsáveis (e-mails). Obrigatória no cp-admin (quem entra no console) e no cp-worker (o e-mail do token de
  // quem chama direto e o `actor` que o console manda nas operações do responsável, em todas as plataformas). Na AWS,
  // cada papel lê a sua cópia no SSM (/verax-cp/admin/ e /verax-cp/worker/), com a mesma lista.
  OWNER_PRINCIPALS: list(email).optional(),
  // Console do responsável (cp-admin, só ROLE=admin, obrigatória nele): o projeto da GCP do cofre do login próprio do
  // console, lido pela API do Secret Manager na hora do uso (nunca montado como variável): `cp-admin-totp-key` (a chave
  // mestra que cifra o segredo do TOTP e assina os códigos de recuperação). O Terraform (admin.tf) a deriva do próprio
  // projeto. Quem pode entrar continua em OWNER_PRINCIPALS, também obrigatória no admin.
  ADMIN_SECRETS_PROJECT_ID: gcpProjectId.optional(),
  // Entrada única no SIEM da Verax (cp-admin, só ROLE=admin; docs/ARQUITETURA.md, "Entrada única"): o console é o
  // provedor de identidade do painel da equipe na célula. SSO_ISSUER é a origem pública do console (o `iss` dos tokens,
  // `https://admin...`, sem caminho) e SSO_REDIRECT_URIS a lista EXATA dos endereços de retorno aceitos (o
  // `/v1/auth/sso/callback` da API da equipe na célula), as duas juntas; sem elas, o `/sso/*` responde indisponível. A
  // chave de assinatura não é variável: fica no cofre `cp-admin-sso-signing-key`, lida pela API do Secret Manager.
  SSO_ISSUER: z
    .string()
    .refine(isHttpsOrigin, {
      error: 'deve ser só a origem https, sem caminho (ex.: https://admin.exemplo.com.br)',
    })
    .optional(),
  SSO_REDIRECT_URIS: list(z.string().refine(isExactRedirectUri, { error: REDIRECT_URI_ERROR })).optional(),
  // Cloudflare Turnstile no login do console (cp-admin, só ROLE=admin; `admin/auth/turnstile.ts`). Ligado só com a
  // chave do site: sem ela, o login segue como sempre. A chave do site é pública (vai às telas por
  // `GET /v1/admin/client-config`); a secreta não é variável: fica no cofre `cp-admin-turnstile-key`, lida pela
  // API do Secret Manager (cofre vazio com a chave do site definida: o login responde 503, fechado). Com uma chave real
  // (`0x…`), o `hostname` que o siteverify devolve precisa ser ADMIN_CONSOLE_HOSTNAME (o domínio do console, que o
  // Terraform deriva de `admin_hosting_domain`); com as chaves de teste da Cloudflare, a conferência não se aplica.
  ADMIN_TURNSTILE_SITE_KEY: z
    .string()
    .regex(TURNSTILE_SITE_KEY_PATTERN, { error: 'chave do site do Turnstile em formato inválido' })
    .optional(),
  ADMIN_CONSOLE_HOSTNAME: hostname.optional(),

  // Provisionamento (CP-07): desligado até existir o projeto dos nós; ligado, exige o grupo inteiro na partida
  // (`PROVISIONING_REQUIRED` e, no worker, `PROVISIONING_WORKER_REQUIRED`). Desligado, o passo `preflight` termina o
  // cliente em `provisioning_failed` com `provisioning_disabled`, sem enfileirar mais nada; o `resume` do responsável
  // retoma depois de ligar.
  PROVISIONING_ENABLED: boolean('false'),
  NODES_PROJECT_ID: gcpProjectId.optional(),
  NODES_REGION: gcpRegion.optional(),
  NODES_ZONE: gcpZone.optional(),
  TFSTATE_BUCKET: gcsBucket.optional(),
  TERRAFORM_JOB_NAME: gcpResourceName.optional(),
  // Projeto do Artifact Registry das imagens do nó (o `cpImagesAccessGranter` do envs/control-plane). O
  // provisionamento não a usa: o registro de cada nó é `NODE_IMAGES_REPOSITORY`.
  IMAGES_PROJECT_ID: gcpProjectId.optional(),
  // Bucket de releases: `<NODE_RELEASE>/manifest.json`, a assinatura e o bundle do painel (o `preflight` e o
  // `firebase.site` leem; a assinatura é conferida com as chaves de release de `infra/node/keys`).
  RELEASE_BUCKET: gcsBucket.optional(),
  // Com o provisionamento ligado, precisa ser `node-vX.Y.Z` (`NODE_RELEASE_PATTERN`).
  NODE_RELEASE: releaseVersion.optional(),
  // Com o provisionamento ligado, precisa ser só o endereço, sem apóstrofo (`NODE_MAIL_PATTERN`).
  MAIL_FROM_NODES: mailbox.optional(),
  // E-mail dos nós de clientes (avisos e "esqueci minha senha"): a caixa de envio comum a todos os nós gerenciados, de
  // qualquer provedor SMTP com TLS. Opcional: sem o servidor, os nós nascem com `MAIL_TRANSPORT=none` (o `preflight`
  // avisa no log). Com ele, o usuário é obrigatório, e a senha fica no cofre `cp-nodes-smtp-password` do projeto do
  // plano de controle (lido pela API do Secret Manager na hora de copiar para o cofre de cada nó, nunca montado como
  // variável). Uma caixa à parte da do plano de controle (`SMTP_*`): a senha fica em cada nó de cliente, e a do plano de
  // controle manda os e-mails de cobrança e o plano B da revelação.
  SMTP_HOST_NODES: z
    .string()
    .refine(isNodeSmtpHost, { error: 'deve ser o nome do servidor, em minúsculas (smtp.exemplo.com)' })
    .optional(),
  SMTP_PORT_NODES: z.coerce
    .number({ error: 'deve ser uma porta de 1 a 65535' })
    .int({ error: 'deve ser uma porta de 1 a 65535' })
    .min(1, { error: 'deve ser uma porta de 1 a 65535' })
    .max(65535, { error: 'deve ser uma porta de 1 a 65535' })
    .default(465),
  SMTP_USER_NODES: z
    .string()
    .refine(isNodeSmtpUser, { error: 'deve ter só letras, números e @ . _ + - (até 254)' })
    .optional(),
  // De onde cada nó de cliente baixa a API e as migrations (decisão do CP-07, à espera do responsável): o GHCR público
  // por padrão. O Artifact Registry do projeto da Verax apaga, depois de 30 dias, as versões fora das 3 mais recentes,
  // e um cliente novo numa versão mais antiga não instalaria.
  NODE_IMAGES_REPOSITORY: z
    .string()
    .refine(isNodeImagesRepository, {
      error: 'deve ser ghcr.io/<dono>/<repositório> ou <região>-docker.pkg.dev/<projeto>/<registro>',
    })
    .default(DEFAULT_NODE_IMAGES_REPOSITORY),
  // A conta de suporte da Verax em cada nó de cliente (CP-10): `bootstrap_support_email` do envs/tenant. Só o
  // cp-worker a recebe.
  BOOTSTRAP_SUPPORT_EMAIL: email.optional(),

  // Cloudflare e Firebase (CP-07).
  CLOUDFLARE_API_TOKEN: z.string().min(1).optional(),
  CLOUDFLARE_ACCOUNT_ID: cloudflareId.optional(),
  CLOUDFLARE_ZONE_ID: cloudflareId.optional(),
  CLOUDFLARE_ZONE_NAME: hostname.default('veraxsistemas.com.br'),
  PANEL_DOMAIN_SUFFIX: hostname.default('control.veraxsistemas.com.br'),
  API_DOMAIN_PREFIX: z
    .string()
    .regex(/^[a-z0-9]([a-z0-9-]{0,30})$/, { error: 'prefixo de subdomínio inválido' })
    .default('api-'),
  FIREBASE_PANEL_PROJECTS: list(gcpProjectId).optional(),

  // Acesso e e-mail (CP-05). COOKIE_KEY assina o cookie da página de status: 32 bytes ou mais (só o cp-public).
  // O grupo do SMTP é só do cp-worker (`ROLE_ONLY`): SMTP_HOST e SMTP_PORT têm padrão no `worker_env` do
  // Terraform, SMTP_USER e MAIL_FROM o responsável define lá, e SMTP_PASSWORD vem do Secret Manager.
  COOKIE_KEY: z.string().min(32, { error: 'deve ter pelo menos 32 caracteres' }).optional(),
  // A conta do cp-public (contrato com identities.tf e run.tf, que a derivam): o cp-worker aceita o token dela só na
  // revelação da senha (`POST /internal/access/reveal`), a única rota interna que o cp-public chama; o token das tasks
  // e do Scheduler (a cp-invoker) não serve nessa rota, e o do cp-public não serve nos passos (`worker-caller.ts`).
  PUBLIC_SA_EMAIL: serviceAccountEmail.optional(),
  SMTP_HOST: hostname.optional(),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(465),
  SMTP_USER: z.string().min(1).optional(),
  SMTP_PASSWORD: z.string().min(1).optional(),
  MAIL_FROM: mailbox.optional(),
  // Nunca vai a log: só a métrica de alerta cita "owner".
  OWNER_ALERT_EMAIL: email.optional(),
  // A conta que assina o link da exportação sob pedido (CP-11) com `signBlob`: só `storage.objects.get` nos backups
  // dos nós, e o cp-worker só assina como ela (GUIA, "Exportação sob pedido"). Sem ela, a exportação responde 503: o
  // plano de controle não alcança os backups de nenhum cliente até o responsável decidir criar a conta.
  EXPORT_SIGNER_SA_EMAIL: serviceAccountEmail.optional(),
  // A sincronização do nó dedicado (`node-sync/`): o `aud` que o token de identidade do nó gerenciado tem de trazer, o
  // endereço público da rota (`https://<origem do cp-public>/v1/node-sync`, que o nó pede ao servidor de metadados).
  // O cp-public o confere sem a assinatura (barra lixo sem acordar o worker) e o cp-worker com ela. O padrão é o
  // endereço de produção: o Terraform não precisa defini-lo. Os dois papéis usam; o console, não.
  NODE_SYNC_AUDIENCE: z
    .string()
    .refine(isNodeSyncAudience, {
      error:
        'deve ser o endereço https da rota, sem consulta nem fragmento (ex.: https://conta.exemplo.com.br/v1/node-sync)',
    })
    .default(DEFAULT_NODE_SYNC_AUDIENCE),
  // A conta da AWS dos nós (a conta Servidores, `infra/aws/envs/nodes`), só no cp-worker: o nó na AWS se identifica
  // com a assinatura do papel da instância (`node-sync/aws-node-identity.ts`), e só passa a sessão de um papel
  // `verax-node-<slug>` desta conta. Sem ela, a sincronização do nó na AWS responde 503 (os outros nós não mudam).
  NODE_SYNC_AWS_ACCOUNT_ID: z
    .string()
    .regex(/^\d{12}$/, { error: 'deve ser o ID da conta da AWS (12 dígitos)' })
    .optional(),
  // "Conectar com Cloudflare" por OAuth (`cloudflare-oauth/`), desligado sem CLOUDFLARE_OAUTH_CLIENT_ID. Nada aqui é
  // segredo: o app não tem segredo, e o nó do cliente faz a troca e guarda os tokens. Os três papéis recebem o mesmo: o
  // cp-public repassa o retorno, o cp-worker manda a configuração ao nó e o cp-admin deixa de aceitar token colado.
  // - CLOUDFLARE_OAUTH_SCOPES: separados por vírgula, só de leitura, com o da renovação (obrigatória com o CLIENT_ID);
  // - CLOUDFLARE_OAUTH_TENANT_SLUGS: os subdomínios liberados, separados por vírgula. Vazia ou ausente, ninguém; `*`
  //   sozinho, todos os clientes do servidor gerenciado.
  // O endereço de retorno sai da origem de NODE_SYNC_AUDIENCE (a do cp-public) e tem de ser o registrado no app.
  CLOUDFLARE_OAUTH_CLIENT_ID: cloudflareOauthClientIdSchema.optional(),
  CLOUDFLARE_OAUTH_SCOPES: list(cloudflareOauthScopeSchema).pipe(cloudflareOauthScopesSchema).optional(),
  CLOUDFLARE_OAUTH_TENANT_SLUGS: list(z.union([z.literal('*'), tenantSlugSchema]), 0)
    .refine((slugs) => slugs.length <= 1 || !slugs.includes('*'), { error: '* só sozinho' })
    .optional(),
  // Inteligência compartilhada (`shared-intel/`, fase 1): o cp-worker pede aos nós os indicadores dos incidentes
  // confirmados e publica a lista assinada. Desligada por padrão: só liga depois da linha nova dos Termos e do DPA
  // publicada. Ligada, exige a chave de assinatura (Ed25519, PKCS #8 em PEM ou DER base64; só o cp-worker a lê, e a
  // parte pública tem de estar fixada no código do nó, `SHARED_INTEL_PUBLIC_KEYS`). SHARED_INTEL_EXCLUDED_CIDRS: os
  // endereços da própria Verax (além dos IPs de saída dos nós, que o plano de controle já conhece) e a lista de
  // permissão, separados por vírgula; nenhum indicador que caia neles é publicado.
  SHARED_INTEL_ENABLED: boolean('false'),
  SHARED_INTEL_SIGNING_KEY: z.string().min(1).max(4096).optional(),
  // A conversa com a IA nos casos de uso (`detection-ai/`, docs/ARQUITETURA.md): o cofre da chave da API que o
  // responsável cadastra no console. O cp-admin só cifra (a chave pública RSA, em PEM numa linha só ou o DER em
  // base64) e o cp-worker, o único que chama a IA, só decifra (a privada PKCS#8, no mesmo formato de
  // INTERNAL_TOKEN_PRIVATE_KEY). Sem a pública, o console recusa cadastrar (503); sem a privada, a IA fica desligada
  // para todos. Nenhuma das duas é a chave da IA: ela fica só cifrada no banco do plano de controle.
  AI_KEY_VAULT_PUBLIC_KEY: z.string().min(40).max(4096).optional(),
  AI_KEY_VAULT_PRIVATE_KEY: z.string().min(40).max(8192).optional(),
  SHARED_INTEL_EXCLUDED_CIDRS: list(
    z.string().refine((value) => isSharedIntelCidr(value), {
      error: 'deve ser uma faixa IPv4 ou IPv6 (ex.: 203.0.113.0/24)',
    }),
    0,
  ).optional(),
  // A conta do console do responsável (`cp-admin`, CP-11): o cp-worker aceita o token dela só nas operações do
  // responsável (`delete-now`, `export`, `resume`, cancelar, suspender e reativar um contrato direto), com quem agiu no
  // corpo. O console usa `WORKER_URL` para chamar.
  ADMIN_SA_EMAIL: serviceAccountEmail.optional(),
  // As contas das assinaturas push dos relatórios das células (CE-06): uma por célula, `vxc-<célula>-push`, criada pelo
  // ambiente da célula (envs/celula) e listada pelo Terraform do plano de controle (`cell_push_service_accounts`). O
  // cp-worker aceita o token delas só em `POST /internal/cells/:cellId/reports`, e cada uma só na rota da própria célula
  // (o registro `cells/{id}.pushServiceAccount`). Sem a lista, a rota recusa tudo (403).
  CELL_PUSH_SA_EMAILS: list(serviceAccountEmail).optional(),
};

export type EnvKey = keyof typeof envShape;

/**
 * Variáveis que só um dos papéis recebe: as mesmas listas de `secrets.tf` (quem lê cada segredo) e `run.tf` (o
 * mapa de variáveis só do worker) em `infra/gcp/envs/control-plane`.
 * - `secrets`: um segredo montado no papel errado é erro de configuração e derruba a partida. O cp-public nunca
 *   carrega a senha do SMTP nem o token do Cloudflare; o cp-worker, nem o segredo do webhook nem a chave do cookie;
 * - `settings`: variável comum do outro papel é tirada do ambiente na partida, com um aviso no log (`loadConfig`),
 *   para uma variável compartilhada por engano não derrubar o serviço. `SMTP_PORT` tem padrão e não entra: sem
 *   `SMTP_HOST` ela não significa nada.
 * Um grupo novo de um papel só (ex.: outro segredo do cp-public) entra aqui, não em regra solta no `superRefine`.
 */
export const ROLE_ONLY: Readonly<Record<Role, { secrets: readonly EnvKey[]; settings: readonly EnvKey[] }>> =
  {
    public: { secrets: ['STRIPE_WEBHOOK_SECRET', 'COOKIE_KEY'], settings: [] },
    worker: {
      secrets: [
        'SMTP_PASSWORD',
        'CLOUDFLARE_API_TOKEN',
        'SHARED_INTEL_SIGNING_KEY',
        'AI_KEY_VAULT_PRIVATE_KEY',
      ],
      settings: [
        'SHARED_INTEL_ENABLED',
        'SHARED_INTEL_EXCLUDED_CIDRS',
        'NODE_SYNC_AWS_ACCOUNT_ID',
        'SMTP_HOST',
        'SMTP_USER',
        'MAIL_FROM',
        'BOOTSTRAP_SUPPORT_EMAIL',
        'EXPORT_SIGNER_SA_EMAIL',
        'SMTP_HOST_NODES',
        'SMTP_USER_NODES',
        'CELL_PUSH_SA_EMAILS',
        'INTERNAL_PUBLIC_KEY_PUBLIC',
        'INTERNAL_PUBLIC_KEY_ADMIN',
        'INTERNAL_PUBLIC_KEY_WORKER',
        'FLEET_AWS_CREDENTIALS_FILE',
        'FLEET_PANEL_BUCKET',
        'FLEET_PANEL_DISTRIBUTION',
        'FLEET_DEMO_BUCKET',
        'FLEET_DEMO_DISTRIBUTION',
      ],
    },
    admin: {
      secrets: ['ADMIN_TOTP_KEY', 'ADMIN_SSO_SIGNING_KEY', 'ADMIN_TURNSTILE_SECRET_KEY'],
      settings: [
        'ADMIN_SECRETS_PROJECT_ID',
        'SSO_ISSUER',
        'SSO_REDIRECT_URIS',
        'ADMIN_TURNSTILE_SITE_KEY',
        'ADMIN_CONSOLE_HOSTNAME',
        'AI_KEY_VAULT_PUBLIC_KEY',
      ],
    },
  };

/**
 * Segredos que o papel admin nunca recebe, além dos de um papel só: o console não fala com a Stripe nesta versão (a
 * conferência dos preços na Stripe é do `stripe-setup` e do checkout), então a chave da Stripe fica fora dele.
 */
export const ADMIN_FORBIDDEN_SECRETS = ['STRIPE_SECRET_KEY'] as const satisfies readonly EnvKey[];

/**
 * Variáveis de ambiente do plano de controle (plano §2.5), validadas na partida: o processo não sobe se alguma
 * obrigatória faltar ou for inválida. Os grupos que só os PRs seguintes usam (site, Stripe, filas, provisionamento,
 * Cloudflare e Firebase, acesso e e-mail) já entram aqui como opcionais com o formato conferido, para que uma
 * configuração errada apareça na partida, e não no meio de um checkout. Cada PR que passar a depender de um grupo
 * decide se ele derruba a partida no papel certo ou só desliga a função: o checkout (CP-03) escolheu desligar
 * (503 `checkout_unavailable`), para o serviço subir e responder `/health` antes de o responsável completar a
 * configuração do site e da Stripe. A porta de entrada é `loadConfig`, que aplica `ROLE_ONLY.settings` antes.
 */
export const envSchema = z.object(envShape).superRefine((env, ctx) => {
  const production = env.NODE_ENV === 'production';
  checkPlatform(env, ctx);
  if (production && env.TRUST_PROXY_HOPS === 0) {
    ctx.addIssue({
      code: 'custom',
      path: ['TRUST_PROXY_HOPS'],
      message: 'deve contar o front end do Cloud Run (1) em produção',
    });
  }
  if (production && env.FIRESTORE_EMULATOR_HOST !== undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['FIRESTORE_EMULATOR_HOST'],
      message: 'não pode apontar para o emulador em produção',
    });
  }
  if (env.FIRESTORE_EMULATOR_HOST !== undefined && env.FIRESTORE_PROJECT_ID === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['FIRESTORE_PROJECT_ID'],
      message: 'obrigatória com FIRESTORE_EMULATOR_HOST',
    });
  }
  if (env.STRIPE_SECRET_KEY !== undefined) {
    const liveKey = env.STRIPE_SECRET_KEY.includes('_live_');
    if (env.STRIPE_LIVE && !liveKey) {
      ctx.addIssue({
        code: 'custom',
        path: ['STRIPE_SECRET_KEY'],
        message: 'chave de teste com STRIPE_LIVE=true',
      });
    }
    if (!env.STRIPE_LIVE && liveKey) {
      ctx.addIssue({
        code: 'custom',
        path: ['STRIPE_SECRET_KEY'],
        message: 'chave de produção com STRIPE_LIVE=false',
      });
    }
  }
  if (env.PROVISIONING_ENABLED) {
    const required: readonly EnvKey[] =
      env.ROLE === 'worker'
        ? [...PROVISIONING_REQUIRED, ...PROVISIONING_WORKER_REQUIRED]
        : PROVISIONING_REQUIRED;
    for (const key of required) {
      if (env[key] === undefined) {
        ctx.addIssue({ code: 'custom', path: [key], message: 'obrigatória com PROVISIONING_ENABLED=true' });
      }
    }
    // O que vai para o Terraform do nó tem o formato do envs/tenant e da instalação sem operador.
    if (env.NODE_RELEASE !== undefined && !isNodeRelease(env.NODE_RELEASE)) {
      ctx.addIssue({
        code: 'custom',
        path: ['NODE_RELEASE'],
        message: 'com PROVISIONING_ENABLED=true, deve ser a versão do nó (node-vX.Y.Z)',
      });
    }
    if (env.MAIL_FROM_NODES !== undefined && !isNodeMailAddress(env.MAIL_FROM_NODES)) {
      ctx.addIssue({
        code: 'custom',
        path: ['MAIL_FROM_NODES'],
        message: 'com PROVISIONING_ENABLED=true, deve ser só o endereço, sem nome e sem apóstrofo',
      });
    }
  }
  // Segredo de outro papel: recusado. (As variáveis comuns de outro papel já saíram em `loadConfig`.)
  for (const other of otherRoles(env.ROLE)) {
    for (const key of ROLE_ONLY[other].secrets) {
      if (env[key] !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: [key],
          message: `segredo só do papel ${other}; não pode estar no papel ${env.ROLE}`,
        });
      }
    }
  }
  if (env.ROLE === 'admin') {
    for (const key of ADMIN_FORBIDDEN_SECRETS) {
      if (env[key] !== undefined) {
        ctx.addIssue({ code: 'custom', path: [key], message: 'o papel admin não recebe este segredo' });
      }
    }
    // Sem o projeto dos cofres do login (na GCP), o console não abre a chave do TOTP: não sobe.
    if (env.CP_PLATFORM === 'gcp' && env.ADMIN_SECRETS_PROJECT_ID === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_SECRETS_PROJECT_ID'],
        message: 'obrigatória com ROLE=admin',
      });
    }
  }
  // Sem a lista de responsáveis, o console não confere quem entra e o cp-worker recusa (403) toda operação do
  // responsável, inclusive as do console (o `actor` nunca está na lista vazia): nenhum dos dois sobe. Na AWS, em
  // 04/12/2026, o cp-worker subiu sem ela e o console só via "O cp-worker recusou o console".
  if (env.ROLE !== 'public' && env.OWNER_PRINCIPALS === undefined) {
    ctx.addIssue({ code: 'custom', path: ['OWNER_PRINCIPALS'], message: `obrigatória com ROLE=${env.ROLE}` });
  }
  // Turnstile do console com uma chave real: sem o domínio do console, o token resolvido em qualquer outro site com a
  // mesma chave (o painel, por exemplo) valeria aqui. Não sobe.
  const siteKey = env.ADMIN_TURNSTILE_SITE_KEY;
  if (
    siteKey !== undefined &&
    TURNSTILE_SITE_KEY_PATTERN.test(siteKey) &&
    siteKey.startsWith(REAL_TURNSTILE_SITE_KEY_PREFIX) &&
    env.ADMIN_CONSOLE_HOSTNAME === undefined
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['ADMIN_CONSOLE_HOSTNAME'],
      message: 'obrigatória com uma chave real (0x…) em ADMIN_TURNSTILE_SITE_KEY',
    });
  }
  // A entrada única: a origem do console e os endereços de retorno andam juntos.
  if ((env.SSO_ISSUER === undefined) !== (env.SSO_REDIRECT_URIS === undefined)) {
    const missing = env.SSO_ISSUER === undefined ? 'SSO_ISSUER' : 'SSO_REDIRECT_URIS';
    const present = missing === 'SSO_ISSUER' ? 'SSO_REDIRECT_URIS' : 'SSO_ISSUER';
    ctx.addIssue({ code: 'custom', path: [missing], message: `obrigatória com ${present}` });
  }
  // A conexão do Cloudflare por OAuth: o app e os escopos andam juntos, e o endereço de retorno tem a forma canônica.
  const oauthClient = env.CLOUDFLARE_OAUTH_CLIENT_ID !== undefined;
  if (oauthClient !== (env.CLOUDFLARE_OAUTH_SCOPES !== undefined)) {
    const missing = oauthClient ? 'CLOUDFLARE_OAUTH_SCOPES' : 'CLOUDFLARE_OAUTH_CLIENT_ID';
    const present = oauthClient ? 'CLOUDFLARE_OAUTH_CLIENT_ID' : 'CLOUDFLARE_OAUTH_SCOPES';
    ctx.addIssue({ code: 'custom', path: [missing], message: `obrigatória com ${present}` });
  }
  if (
    oauthClient &&
    isNodeSyncAudience(env.NODE_SYNC_AUDIENCE) &&
    !isCloudflareOauthRedirectUri(cloudflareOauthRedirectUri(env))
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['NODE_SYNC_AUDIENCE'],
      message: 'com CLOUDFLARE_OAUTH_CLIENT_ID, a origem deve ser um domínio público em minúsculas',
    });
  }
  // A inteligência compartilhada ligada assina a lista: sem uma chave privada Ed25519, não sobe.
  if (env.ROLE === 'worker' && env.SHARED_INTEL_ENABLED) {
    const key = env.SHARED_INTEL_SIGNING_KEY;
    if (key === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['SHARED_INTEL_SIGNING_KEY'],
        message: 'obrigatória com SHARED_INTEL_ENABLED=true',
      });
    } else {
      try {
        parseEd25519PrivateKey(key);
      } catch {
        ctx.addIssue({
          code: 'custom',
          path: ['SHARED_INTEL_SIGNING_KEY'],
          message: 'deve ser uma chave privada Ed25519 (PKCS #8 em DER base64 ou PEM)',
        });
      }
    }
  }
  // O grupo do SMTP é do worker (quem envia e-mail): informado o servidor, o resto é obrigatório.
  if (env.ROLE === 'worker' && env.SMTP_HOST !== undefined) {
    for (const key of ['SMTP_USER', 'SMTP_PASSWORD', 'MAIL_FROM'] as const) {
      if (env[key] === undefined) {
        ctx.addIssue({ code: 'custom', path: [key], message: 'obrigatória com SMTP_HOST' });
      }
    }
  }
  // O e-mail dos nós: o servidor e o usuário andam juntos (a senha fica no cofre e é conferida no `preflight`).
  if (env.ROLE === 'worker' && (env.SMTP_HOST_NODES === undefined) !== (env.SMTP_USER_NODES === undefined)) {
    const missing = env.SMTP_HOST_NODES === undefined ? 'SMTP_HOST_NODES' : 'SMTP_USER_NODES';
    const other = missing === 'SMTP_HOST_NODES' ? 'SMTP_USER_NODES' : 'SMTP_HOST_NODES';
    ctx.addIssue({ code: 'custom', path: [missing], message: `obrigatória com ${other}` });
  }
});

export type Env = z.infer<typeof envSchema>;

type ParsedEnv = z.infer<z.ZodObject<typeof envShape>>;

/**
 * As regras de cada plataforma. Na GCP, o `WORKER_URL` é https (o Cloud Run) e nada da AWS é aceito. Na AWS: o banco,
 * a URL do cp-worker e a chave do token interno em todos os papéis, as três chaves públicas no cp-worker, e nada que
 * só exista na GCP (provisionamento, Firestore, Cloud Tasks).
 */
function checkPlatform(env: ParsedEnv, ctx: z.RefinementCtx): void {
  const issue = (key: EnvKey, message: string): void => {
    ctx.addIssue({ code: 'custom', path: [key], message });
  };
  if (env.CP_PLATFORM === 'gcp') {
    if (env.WORKER_URL !== undefined && !env.WORKER_URL.startsWith('https:')) {
      issue('WORKER_URL', 'deve ser https com CP_PLATFORM=gcp');
    }
    for (const key of [
      'DATABASE_URL',
      'INTERNAL_TOKEN_PRIVATE_KEY',
      'INTERNAL_PUBLIC_KEY_PUBLIC',
      'INTERNAL_PUBLIC_KEY_ADMIN',
      'INTERNAL_PUBLIC_KEY_WORKER',
      'ADMIN_TOTP_KEY',
      'ADMIN_SSO_SIGNING_KEY',
      'ADMIN_TURNSTILE_SECRET_KEY',
      'FLEET_AWS_CREDENTIALS_FILE',
      'FLEET_PANEL_BUCKET',
      'FLEET_PANEL_DISTRIBUTION',
      'FLEET_DEMO_BUCKET',
      'FLEET_DEMO_DISTRIBUTION',
    ] as const) {
      if (env[key] !== undefined) issue(key, 'só com CP_PLATFORM=aws');
    }
    return;
  }
  // A frota na AWS: o arquivo das credenciais e o bucket e a distribuição dos painéis andam juntos; a demonstração,
  // o bucket e a distribuição dela.
  const fleet = ['FLEET_AWS_CREDENTIALS_FILE', 'FLEET_PANEL_BUCKET', 'FLEET_PANEL_DISTRIBUTION'] as const;
  if (fleet.some((key) => env[key] !== undefined)) {
    for (const key of fleet)
      if (env[key] === undefined) issue(key, `obrigatória junto com ${fleet.join(', ')}`);
  }
  if ((env.FLEET_DEMO_BUCKET === undefined) !== (env.FLEET_DEMO_DISTRIBUTION === undefined)) {
    issue('FLEET_DEMO_BUCKET', 'FLEET_DEMO_BUCKET e FLEET_DEMO_DISTRIBUTION vão juntas');
  }
  for (const key of ['DATABASE_URL', 'WORKER_URL', 'INTERNAL_TOKEN_PRIVATE_KEY'] as const) {
    if (env[key] === undefined) issue(key, 'obrigatória com CP_PLATFORM=aws');
  }
  if (env.PROVISIONING_ENABLED)
    issue('PROVISIONING_ENABLED', 'o provisionamento da GCP não existe com CP_PLATFORM=aws');
  for (const key of ['FIRESTORE_EMULATOR_HOST', 'TASKS_PROJECT_ID'] as const) {
    if (env[key] !== undefined) issue(key, 'não se aplica com CP_PLATFORM=aws');
  }
  // A Stripe foi descontinuada (02/12/2026): na AWS não há checkout nem webhook.
  for (const key of ['STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET'] as const) {
    if (env[key] !== undefined) issue(key, 'a Stripe foi descontinuada; não se aplica com CP_PLATFORM=aws');
  }
  const privateKey = env.INTERNAL_TOKEN_PRIVATE_KEY;
  if (privateKey !== undefined) {
    try {
      parseEd25519PrivateKey(privateKey);
    } catch {
      issue(
        'INTERNAL_TOKEN_PRIVATE_KEY',
        'deve ser uma chave privada Ed25519 (PKCS #8 em DER base64 ou PEM)',
      );
    }
  }
  if (env.ROLE === 'worker') {
    for (const key of [
      'INTERNAL_PUBLIC_KEY_PUBLIC',
      'INTERNAL_PUBLIC_KEY_ADMIN',
      'INTERNAL_PUBLIC_KEY_WORKER',
    ] as const) {
      const value = env[key];
      if (value === undefined) {
        issue(key, 'obrigatória no papel worker com CP_PLATFORM=aws');
        continue;
      }
      try {
        parseEd25519PublicKey(value);
      } catch {
        issue(key, 'deve ser uma chave pública Ed25519 (SPKI em DER base64 ou PEM)');
      }
    }
  }
}
