import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PROVISIONING_REQUIRED, PROVISIONING_WORKER_REQUIRED, ROLE_ONLY } from './env.schema.js';
import { ConfigValidationError, loadConfig } from './load-config.js';

const validEnv = { ROLE: 'public', NODE_ENV: 'development' };
/** Os responsáveis (fictícios): obrigatórios no cp-worker e no cp-admin. */
const owners = { OWNER_PRINCIPALS: 'responsavel@verax.example' };
const validProductionEnv = { ROLE: 'worker', NODE_ENV: 'production', ...owners };

/** Chaves falsas montadas em partes para o gitleaks não as ver como chaves reais. */
const testKey = ['rk', 'test', 'chaveDeTeste1234567890'].join('_');
const liveKey = ['rk', 'live', 'chaveDeProducao1234567890'].join('_');
const webhookSecret = ['whsec', 'segredoDeWebhookDeTeste1234'].join('_');
const cookieKey = 'chave-do-cookie-de-teste-com-mais-de-32-caracteres';

function problemsOf(env: NodeJS.ProcessEnv): readonly string[] {
  try {
    loadConfig(env, () => undefined);
  } catch (error) {
    if (error instanceof ConfigValidationError) return error.problems;
    throw error;
  }
  throw new Error('loadConfig deveria ter falhado');
}

function warningsOf(env: NodeJS.ProcessEnv): string[] {
  const warnings: string[] = [];
  loadConfig(env, (message) => warnings.push(message));
  return warnings;
}

/**
 * O ambiente que o Terraform (`infra/gcp/envs/control-plane`: `run.tf` e `secrets.tf`) dá a cada serviço, com
 * valores fictícios: as variáveis comuns aos dois, as só do worker (SMTP) e os segredos que cada um lê.
 * TRUST_PROXY_HOPS não vem de lá: é o padrão do app.
 */
const terraformSharedEnv = {
  NODE_ENV: 'production',
  LOG_LEVEL: 'info',
  SITE_ORIGINS: 'https://veraxsistemas.com.br,https://www.veraxsistemas.com.br',
  SITE_SUCCESS_URL: 'https://veraxsistemas.com.br/checkout/sucesso?cs={CHECKOUT_SESSION_ID}',
  SITE_CANCEL_URL: 'https://veraxsistemas.com.br/#planos',
  STRIPE_LIVE: 'false',
  // O `run.tf` ainda passa os dois `lookup_key` dos planos fixos; com o preço configurável o app os ignora (o schema
  // não os conhece), até o PR da infraestrutura do cp-admin tirá-los de lá.
  STRIPE_PRICE_LOOKUP_ESSENCIAL: 'verax_control_essencial_mensal',
  STRIPE_PRICE_LOOKUP_PROFISSIONAL: 'verax_control_profissional_mensal',
  PROVISIONING_ENABLED: 'false',
  CLOUDFLARE_ZONE_NAME: 'veraxsistemas.com.br',
  PANEL_DOMAIN_SUFFIX: 'control.veraxsistemas.com.br',
  API_DOMAIN_PREFIX: 'api-',
  FIRESTORE_DATABASE: '(default)',
  TASKS_LOCATION: 'southamerica-east1',
  TASKS_QUEUE_PROVISIONING: 'provisioning',
  TASKS_QUEUE_LIFECYCLE: 'lifecycle',
  WORKER_URL: 'https://cp-worker-111111111111.southamerica-east1.run.app',
  // As duas apontam para a cp-invoker, a única identidade cujo token chega ao cp-worker (identities.tf).
  WORKER_SA_EMAIL: 'cp-invoker@projeto-demo.iam.gserviceaccount.com',
  SCHEDULER_SA_EMAIL: 'cp-invoker@projeto-demo.iam.gserviceaccount.com',
  OWNER_PRINCIPALS: 'responsavel@verax.example',
  OWNER_ALERT_EMAIL: 'alertas@verax.example',
  TERRAFORM_JOB_NAME: 'cp-terraform',
  NODES_REGION: 'southamerica-east1',
  NODES_ZONE: 'southamerica-east1-b',
  FIREBASE_PANEL_PROJECTS: 'projeto-demo',
  // As versões dos textos legais saíram do ambiente (vêm do console, pelo Firestore); um `service_env` antigo que ainda
  // as tenha não derruba a partida: o app as ignora (o schema não as conhece).
  TERMS_VERSION: '2026-11-04',
  PRIVACY_VERSION: '2026-11-04',
  DPA_VERSION: '2026-11-04',
  STRIPE_PORTAL_LOGIN_URL: 'https://billing.stripe.com/p/login/test_demo',
};
const cpPublicEnv = {
  ...terraformSharedEnv,
  ROLE: 'public',
  STRIPE_SECRET_KEY: testKey,
  STRIPE_WEBHOOK_SECRET: webhookSecret,
  COOKIE_KEY: cookieKey,
};
const cpWorkerEnv = {
  ...terraformSharedEnv,
  ROLE: 'worker',
  SMTP_HOST: 'smtp.zoho.com',
  SMTP_PORT: '465',
  SMTP_USER: 'nao-responda@verax.example',
  MAIL_FROM: 'Verax Control <nao-responda@verax.example>',
  STRIPE_SECRET_KEY: testKey,
  CLOUDFLARE_API_TOKEN: 'token-de-teste-do-cloudflare',
  SMTP_PASSWORD: 'senha-de-aplicativo-de-teste',
};

describe('loadConfig (CP-01)', () => {
  it('aceita o mínimo (papel e ambiente) e aplica os padrões do Cloud Run', () => {
    const config = loadConfig(validEnv);
    expect(config).toMatchObject({
      ROLE: 'public',
      PORT: 8080,
      LOG_LEVEL: 'info',
      TRUST_PROXY_HOPS: 1,
      FIRESTORE_DATABASE: '(default)',
      STRIPE_LIVE: false,
      PROVISIONING_ENABLED: false,
      CLOUDFLARE_ZONE_NAME: 'veraxsistemas.com.br',
      PANEL_DOMAIN_SUFFIX: 'control.veraxsistemas.com.br',
      API_DOMAIN_PREFIX: 'api-',
      SMTP_PORT: 465,
    });
    expect(config.TRUSTED_PROXIES).toBeUndefined();
    expect(Object.isFrozen(config)).toBe(true);
  });

  it('sem ROLE o processo não sobe; papel desconhecido é recusado', () => {
    expect(problemsOf({ NODE_ENV: 'development' })).toEqual(['ROLE: obrigatória e não definida']);
    expect(problemsOf({ ...validEnv, ROLE: 'operador' })).toEqual(['ROLE: deve ser public, worker ou admin']);
    expect(loadConfig({ ...validEnv, ...owners, ROLE: 'worker' }).ROLE).toBe('worker');
  });

  it('OWNER_PRINCIPALS: obrigatória no cp-worker e no cp-admin, em todas as plataformas; o cp-public não precisa', () => {
    // O cp-worker confere nela o e-mail de quem chama direto e o `actor` que o console manda: sem ela, recusaria toda
    // operação do responsável em silêncio (403), como na AWS em 04/12/2026.
    expect(problemsOf({ ROLE: 'worker', NODE_ENV: 'production' })).toEqual([
      'OWNER_PRINCIPALS: obrigatória e não definida',
    ]);
    expect(problemsOf({ ROLE: 'worker', NODE_ENV: 'production', OWNER_PRINCIPALS: ' , ' })).toEqual([
      'OWNER_PRINCIPALS: deve ter ao menos um item',
    ]);
    expect(loadConfig(validProductionEnv).OWNER_PRINCIPALS).toEqual(['responsavel@verax.example']);
    expect(loadConfig(validEnv).OWNER_PRINCIPALS).toBeUndefined();
  });

  it('TRUST_PROXY_HOPS: 1 por padrão (o front end do Cloud Run), nunca 0 em produção', () => {
    expect(loadConfig(validProductionEnv).TRUST_PROXY_HOPS).toBe(1);
    expect(problemsOf({ ...validProductionEnv, TRUST_PROXY_HOPS: '0' })).toEqual([
      'TRUST_PROXY_HOPS: deve contar o front end do Cloud Run (1) em produção',
    ]);
    expect(loadConfig({ ...validEnv, TRUST_PROXY_HOPS: '0' }).TRUST_PROXY_HOPS).toBe(0);
    expect(
      problemsOf({ ...validEnv, TRUST_PROXY_HOPS: '6' }).some((p) => p.startsWith('TRUST_PROXY_HOPS:')),
    ).toBe(true);
  });

  it('TRUSTED_PROXIES: endereços e blocos CIDR, v4 e v6; o resto é recusado', () => {
    const config = loadConfig({
      ...validEnv,
      TRUSTED_PROXIES: '198.51.100.0/24, 203.0.113.7,2001:db8::/32, 2001:db8:ff::1',
    });
    expect(config.TRUSTED_PROXIES).toEqual([
      '198.51.100.0/24',
      '203.0.113.7',
      '2001:db8::/32',
      '2001:db8:ff::1',
    ]);
    for (const bad of ['hosting.example', '198.51.100.0/40', '300.1.1.1', '198.51.100.0/24,lixo']) {
      expect(
        problemsOf({ ...validEnv, TRUSTED_PROXIES: bad }).some((p) => p.startsWith('TRUSTED_PROXIES')),
      ).toBe(true);
    }
  });

  it('emulador do Firestore: proibido em produção e exige o id do projeto fora dela', () => {
    expect(problemsOf({ ...validEnv, FIRESTORE_EMULATOR_HOST: '127.0.0.1:8681' })).toEqual([
      'FIRESTORE_PROJECT_ID: obrigatória e não definida',
    ]);
    const local = loadConfig({
      ...validEnv,
      FIRESTORE_EMULATOR_HOST: '127.0.0.1:8681',
      FIRESTORE_PROJECT_ID: 'demo-verax-cp',
    });
    expect(local.FIRESTORE_PROJECT_ID).toBe('demo-verax-cp');
    expect(problemsOf({ ...validEnv, FIRESTORE_EMULATOR_HOST: 'sem-porta' })).toContain(
      'FIRESTORE_EMULATOR_HOST: deve ter o formato host:porta',
    );
    expect(
      problemsOf({
        ...validProductionEnv,
        FIRESTORE_EMULATOR_HOST: '127.0.0.1:8681',
        FIRESTORE_PROJECT_ID: 'demo-verax-cp',
      }),
    ).toEqual(['FIRESTORE_EMULATOR_HOST: não pode apontar para o emulador em produção']);
  });

  it('Stripe: a chave precisa bater com STRIPE_LIVE, e o formato é conferido', () => {
    expect(loadConfig({ ...validEnv, STRIPE_SECRET_KEY: testKey }).STRIPE_SECRET_KEY).toBe(testKey);
    expect(problemsOf({ ...validEnv, STRIPE_SECRET_KEY: liveKey })).toEqual([
      'STRIPE_SECRET_KEY: chave de produção com STRIPE_LIVE=false',
    ]);
    expect(problemsOf({ ...validEnv, STRIPE_SECRET_KEY: testKey, STRIPE_LIVE: 'true' })).toEqual([
      'STRIPE_SECRET_KEY: chave de teste com STRIPE_LIVE=true',
    ]);
    expect(loadConfig({ ...validEnv, STRIPE_SECRET_KEY: liveKey, STRIPE_LIVE: 'true' }).STRIPE_LIVE).toBe(
      true,
    );
    expect(problemsOf({ ...validEnv, STRIPE_SECRET_KEY: 'chave-qualquer' })).toEqual([
      'STRIPE_SECRET_KEY: chave da Stripe em formato inválido',
    ]);
    expect(problemsOf({ ...validEnv, STRIPE_WEBHOOK_SECRET: 'abc' })).toEqual([
      'STRIPE_WEBHOOK_SECRET: segredo de webhook da Stripe em formato inválido',
    ]);
  });

  it('PROVISIONING_ENABLED=true exige o grupo inteiro na partida; false deixa tudo opcional', () => {
    expect(loadConfig(validEnv).PROVISIONING_ENABLED).toBe(false);
    expect(problemsOf({ ...validEnv, PROVISIONING_ENABLED: 'true' })).toEqual(
      PROVISIONING_REQUIRED.map((key) => `${key}: obrigatória e não definida`),
    );
    const complete = {
      ...validEnv,
      PROVISIONING_ENABLED: 'true',
      NODES_PROJECT_ID: 'projeto-dos-nos-demo',
      NODES_REGION: 'southamerica-east1',
      NODES_ZONE: 'southamerica-east1-b',
      TFSTATE_BUCKET: 'projeto-dos-nos-demo-tfstate',
      TERRAFORM_JOB_NAME: 'cp-terraform',
      IMAGES_PROJECT_ID: 'projeto-da-verax-demo',
      RELEASE_BUCKET: 'projeto-da-verax-demo-releases',
      NODE_RELEASE: 'node-v1.2.3',
      MAIL_FROM_NODES: 'nao-responda@verax.example',
    };
    expect(loadConfig(complete).NODES_ZONE).toBe('southamerica-east1-b');
    expect(problemsOf({ ...complete, NODES_ZONE: 'southamerica-east1' })).toEqual([
      'NODES_ZONE: zona GCP inválida',
    ]);
    // O que vai para o Terraform do nó (CP-07): a versão no formato do release e o remetente só com o endereço.
    expect(problemsOf({ ...complete, NODE_RELEASE: 'v2026.11.0' })).toEqual([
      'NODE_RELEASE: com PROVISIONING_ENABLED=true, deve ser a versão do nó (node-vX.Y.Z)',
    ]);
    for (const sender of ['Verax <nao-responda@verax.example>', "o'neil@verax.example"]) {
      expect(problemsOf({ ...complete, MAIL_FROM_NODES: sender })).toEqual([
        'MAIL_FROM_NODES: com PROVISIONING_ENABLED=true, deve ser só o endereço, sem nome e sem apóstrofo',
      ]);
    }
    // Desligado, nada disso é conferido (o NODE_RELEASE antigo continua aceito).
    expect(loadConfig({ ...validEnv, NODE_RELEASE: 'v2026.11.0' }).NODE_RELEASE).toBe('v2026.11.0');
  });

  it('no worker, o provisionamento ligado exige também o Cloudflare, o Firebase e a conta de suporte (CP-07)', () => {
    const worker = {
      ROLE: 'worker',
      NODE_ENV: 'development',
      ...owners,
      PROVISIONING_ENABLED: 'true',
      NODES_PROJECT_ID: 'projeto-dos-nos-demo',
      NODES_REGION: 'southamerica-east1',
      NODES_ZONE: 'southamerica-east1-b',
      TFSTATE_BUCKET: 'projeto-dos-nos-demo-tfstate',
      TERRAFORM_JOB_NAME: 'cp-terraform',
      RELEASE_BUCKET: 'projeto-da-verax-demo-releases',
      NODE_RELEASE: 'node-v1.2.3',
      MAIL_FROM_NODES: 'nao-responda@verax.example',
    };
    expect(problemsOf(worker)).toEqual(
      PROVISIONING_WORKER_REQUIRED.map((key) => `${key}: obrigatória e não definida`),
    );
    const complete = {
      ...worker,
      CLOUDFLARE_API_TOKEN: 'token-do-cloudflare-de-teste',
      CLOUDFLARE_ACCOUNT_ID: '0'.repeat(32),
      CLOUDFLARE_ZONE_ID: '1'.repeat(32),
      FIREBASE_PANEL_PROJECTS: 'paineis-demo-1',
      BOOTSTRAP_SUPPORT_EMAIL: 'suporte@verax.example',
    };
    const config = loadConfig(complete);
    // O registro das imagens do nó: o GHCR público por padrão (decisão do CP-07); o Artifact Registry também serve.
    expect(config.NODE_IMAGES_REPOSITORY).toBe('ghcr.io/williandotdev/verax-control');
    expect(
      loadConfig({
        ...complete,
        NODE_IMAGES_REPOSITORY: 'us-east1-docker.pkg.dev/projeto-demo/verax-control',
      }).NODE_IMAGES_REPOSITORY,
    ).toBe('us-east1-docker.pkg.dev/projeto-demo/verax-control');
    expect(
      problemsOf({ ...complete, NODE_IMAGES_REPOSITORY: 'docker.io/williandotdev/verax-control' }),
    ).toEqual([
      'NODE_IMAGES_REPOSITORY: deve ser ghcr.io/<dono>/<repositório> ou <região>-docker.pkg.dev/<projeto>/<registro>',
    ]);
    // A conta de suporte é só do worker: no public, sai com aviso, sem derrubar.
    expect(warningsOf({ ...validEnv, BOOTSTRAP_SUPPORT_EMAIL: 'suporte@verax.example' })).toHaveLength(1);
    // A conta do console (o grupo `console` das operações do responsável): só uma conta de serviço.
    expect(
      loadConfig({ ...complete, ADMIN_SA_EMAIL: 'cp-admin@projeto-demo.iam.gserviceaccount.com' })
        .ADMIN_SA_EMAIL,
    ).toBe('cp-admin@projeto-demo.iam.gserviceaccount.com');
    expect(problemsOf({ ...complete, ADMIN_SA_EMAIL: 'responsavel@verax.example' })).toEqual([
      'ADMIN_SA_EMAIL: deve ser o e-mail de uma conta de serviço',
    ]);
  });

  it('listas separadas por vírgula: origens do site, projetos do Firebase e principais', () => {
    const config = loadConfig({
      ...validEnv,
      SITE_ORIGINS:
        'https://veraxsistemas.com.br, https://www.veraxsistemas.com.br,https://veraxsistemas.com.br',
      FIREBASE_PANEL_PROJECTS: 'paineis-demo-1,paineis-demo-2',
      OWNER_PRINCIPALS: 'responsavel@verax.example',
    });
    expect(config.SITE_ORIGINS).toEqual(['https://veraxsistemas.com.br', 'https://www.veraxsistemas.com.br']);
    expect(config.FIREBASE_PANEL_PROJECTS).toEqual(['paineis-demo-1', 'paineis-demo-2']);
    expect(config.OWNER_PRINCIPALS).toEqual(['responsavel@verax.example']);
    expect(problemsOf({ ...validEnv, SITE_ORIGINS: 'http://veraxsistemas.com.br' })).toEqual([
      'SITE_ORIGINS.0: deve ser uma URL https válida',
    ]);
  });

  it('NODE_SYNC_AUDIENCE: o endereço de produção por padrão; só https, canônico e no caminho da rota', () => {
    expect(loadConfig(validEnv).NODE_SYNC_AUDIENCE).toBe('https://conta.veraxsistemas.com.br/v1/node-sync');
    expect(loadConfig(cpWorkerEnv, () => undefined).NODE_SYNC_AUDIENCE).toBe(
      'https://conta.veraxsistemas.com.br/v1/node-sync',
    );
    expect(
      loadConfig({ ...validEnv, NODE_SYNC_AUDIENCE: 'https://conta.exemplo.example/v1/node-sync' })
        .NODE_SYNC_AUDIENCE,
    ).toBe('https://conta.exemplo.example/v1/node-sync');
    for (const value of [
      'http://conta.exemplo.example/v1/node-sync',
      'https://conta.exemplo.example',
      'https://conta.exemplo.example/v1/node-sync/',
      'https://conta.exemplo.example/v1/node-sync?x=1',
      'https://conta.exemplo.example:8443/v1/node-sync',
      'https://conta.exemplo.example/v1/node-enrollment/report',
    ]) {
      expect(problemsOf({ ...validEnv, NODE_SYNC_AUDIENCE: value }), value).toHaveLength(1);
    }
  });

  it('o ambiente que o Terraform dá ao cp-public sobe sem SMTP, sem aviso e com os saltos padrão', () => {
    expect(warningsOf(cpPublicEnv)).toEqual([]);
    const config = loadConfig(cpPublicEnv, () => undefined);
    expect(config).toMatchObject({ ROLE: 'public', NODE_ENV: 'production', TRUST_PROXY_HOPS: 1 });
    expect(config.SMTP_HOST).toBeUndefined();
    expect(config.SMTP_PASSWORD).toBeUndefined();
    expect(config.STRIPE_WEBHOOK_SECRET).toBe(webhookSecret);
    expect(config.COOKIE_KEY).toBe(cookieKey);
    expect(Object.keys(config).filter((key) => key.startsWith('STRIPE_PRICE_LOOKUP_'))).toEqual([]);
    expect(Object.keys(config).filter((key) => key.endsWith('_VERSION'))).toEqual([]);
  });

  it('o ambiente que o Terraform dá ao cp-worker sobe com o grupo do SMTP completo', () => {
    expect(warningsOf(cpWorkerEnv)).toEqual([]);
    const config = loadConfig(cpWorkerEnv, () => undefined);
    expect(config).toMatchObject({
      ROLE: 'worker',
      SMTP_HOST: 'smtp.zoho.com',
      SMTP_PORT: 465,
      MAIL_FROM: 'Verax Control <nao-responda@verax.example>',
    });
    expect(config.STRIPE_WEBHOOK_SECRET).toBeUndefined();
    expect(config.COOKIE_KEY).toBeUndefined();
  });

  it('no worker, SMTP exige usuário, senha e remetente quando o servidor é informado', () => {
    expect(problemsOf({ ...validProductionEnv, SMTP_HOST: 'smtp.zoho.com' })).toEqual([
      'SMTP_USER: obrigatória e não definida',
      'SMTP_PASSWORD: obrigatória e não definida',
      'MAIL_FROM: obrigatória e não definida',
    ]);
    expect(problemsOf({ ...validEnv, COOKIE_KEY: 'curta' })).toEqual([
      'COOKIE_KEY: deve ter pelo menos 32 caracteres',
    ]);
  });

  it('no public, as variáveis comuns do SMTP são ignoradas com aviso; os segredos do worker são recusados', () => {
    const shared = {
      ...validEnv,
      SMTP_HOST: 'smtp.zoho.com',
      SMTP_USER: 'x@verax.example',
      MAIL_FROM: 'x@verax.example',
    };
    expect(warningsOf(shared)).toEqual([
      'SMTP_HOST: só o papel worker usa; ignorada no papel public',
      'SMTP_USER: só o papel worker usa; ignorada no papel public',
      'MAIL_FROM: só o papel worker usa; ignorada no papel public',
    ]);
    const config = loadConfig(shared, () => undefined);
    expect(config.SMTP_HOST).toBeUndefined();
    expect(config.SMTP_USER).toBeUndefined();
    expect(config.MAIL_FROM).toBeUndefined();

    expect(
      problemsOf({ ...validEnv, SMTP_PASSWORD: 'senha-de-teste', CLOUDFLARE_API_TOKEN: 'token-de-teste' }),
    ).toEqual([
      'SMTP_PASSWORD: segredo só do papel worker; não pode estar no papel public',
      'CLOUDFLARE_API_TOKEN: segredo só do papel worker; não pode estar no papel public',
    ]);
  });

  it('e-mail dos nós: opcional; o servidor e o usuário andam juntos, no formato do node.conf, só no worker', () => {
    const config = loadConfig(cpWorkerEnv, () => undefined);
    expect(config.SMTP_HOST_NODES).toBeUndefined();
    expect(config.SMTP_PORT_NODES).toBe(465);
    const nodes = {
      ...cpWorkerEnv,
      SMTP_HOST_NODES: 'smtp.caixa-exemplo.example',
      SMTP_PORT_NODES: '587',
      SMTP_USER_NODES: 'avisos@verax.example',
    };
    expect(loadConfig(nodes, () => undefined)).toMatchObject({
      SMTP_HOST_NODES: 'smtp.caixa-exemplo.example',
      SMTP_PORT_NODES: 587,
      SMTP_USER_NODES: 'avisos@verax.example',
    });
    expect(problemsOf({ ...cpWorkerEnv, SMTP_HOST_NODES: 'smtp.caixa-exemplo.example' })).toEqual([
      'SMTP_USER_NODES: obrigatória e não definida',
    ]);
    expect(problemsOf({ ...cpWorkerEnv, SMTP_USER_NODES: 'avisos@verax.example' })).toEqual([
      'SMTP_HOST_NODES: obrigatória e não definida',
    ]);
    expect(
      problemsOf({
        ...nodes,
        SMTP_HOST_NODES: 'SMTP.Caixa.example',
        SMTP_PORT_NODES: '70000',
        SMTP_USER_NODES: "o'neil@verax.example",
      }),
    ).toEqual([
      'SMTP_HOST_NODES: deve ser o nome do servidor, em minúsculas (smtp.exemplo.com)',
      'SMTP_PORT_NODES: deve ser uma porta de 1 a 65535',
      'SMTP_USER_NODES: deve ter só letras, números e @ . _ + - (até 254)',
    ]);
    // No cp-public, ignoradas com aviso (como o SMTP do plano de controle).
    expect(
      warningsOf({ ...validEnv, SMTP_HOST_NODES: 'smtp.caixa-exemplo.example', SMTP_USER_NODES: 'avisos' }),
    ).toEqual([
      'SMTP_HOST_NODES: só o papel worker usa; ignorada no papel public',
      'SMTP_USER_NODES: só o papel worker usa; ignorada no papel public',
    ]);
  });

  it('no worker, o segredo do webhook e a chave do cookie são recusados', () => {
    expect(
      problemsOf({ ...validProductionEnv, STRIPE_WEBHOOK_SECRET: webhookSecret, COOKIE_KEY: cookieKey }),
    ).toEqual([
      'STRIPE_WEBHOOK_SECRET: segredo só do papel public; não pode estar no papel worker',
      'COOKIE_KEY: segredo só do papel public; não pode estar no papel worker',
    ]);
    expect(warningsOf(validProductionEnv)).toEqual([]);
  });

  it('ROLE_ONLY cobre os seis segredos de um papel só', () => {
    const secrets = [...ROLE_ONLY.public.secrets, ...ROLE_ONLY.worker.secrets].sort();
    // A chave da inteligência compartilhada e a privada do cofre da IA vêm do SSM da AWS
    // (`/verax-cp/worker/SHARED_INTEL_SIGNING_KEY` e `/verax-cp/worker/AI_KEY_VAULT_PRIVATE_KEY`); o Terraform da GCP
    // (descontinuada) não tem o cofre delas.
    expect(secrets).toEqual([
      'AI_KEY_VAULT_PRIVATE_KEY',
      'CLOUDFLARE_API_TOKEN',
      'COOKIE_KEY',
      'SHARED_INTEL_SIGNING_KEY',
      'SMTP_PASSWORD',
      'STRIPE_WEBHOOK_SECRET',
    ]);
    // A chave da Stripe é lida pelos dois papéis: nunca pode entrar na lista de um só.
    expect(secrets).not.toContain('STRIPE_SECRET_KEY');
    // O console (admin) só recebe como variável os cofres do login fora da GCP (CP_PLATFORM=aws); na GCP, ele os lê
    // pela API do Secret Manager, e as três são recusadas (só com CP_PLATFORM=aws).
    expect(ROLE_ONLY.admin.secrets).toEqual([
      'ADMIN_TOTP_KEY',
      'ADMIN_SSO_SIGNING_KEY',
      'ADMIN_TURNSTILE_SECRET_KEY',
    ]);
  });

  describe('papel admin (console do responsável, com login próprio)', () => {
    const adminEnv = {
      ROLE: 'admin',
      NODE_ENV: 'production',
      ADMIN_SECRETS_PROJECT_ID: 'projeto-exemplo',
      OWNER_PRINCIPALS: 'responsavel@verax.example',
    };

    it('sobe com o projeto dos cofres do login e a lista de responsáveis; sem eles, não sobe', () => {
      expect(loadConfig(adminEnv)).toMatchObject({
        ROLE: 'admin',
        ADMIN_SECRETS_PROJECT_ID: 'projeto-exemplo',
        OWNER_PRINCIPALS: ['responsavel@verax.example'],
      });
      expect(problemsOf({ ROLE: 'admin', NODE_ENV: 'production' })).toEqual([
        'ADMIN_SECRETS_PROJECT_ID: obrigatória e não definida',
        'OWNER_PRINCIPALS: obrigatória e não definida',
      ]);
      expect(problemsOf({ ...adminEnv, ADMIN_SECRETS_PROJECT_ID: 'Projeto_Invalido' })).toEqual([
        'ADMIN_SECRETS_PROJECT_ID: ID de projeto GCP inválido',
      ]);
      // A variável do IAP de antes (revisão antiga no meio da troca) é ignorada, não derruba a partida.
      expect(
        loadConfig({
          ...adminEnv,
          IAP_AUDIENCE: '/projects/111111111111/locations/southamerica-east1/services/cp-admin',
        }),
      ).not.toHaveProperty('IAP_AUDIENCE');
    });

    it('recusa os segredos dos outros papéis e a chave da Stripe; ignora as variáveis só do worker', () => {
      expect(
        problemsOf({
          ...adminEnv,
          STRIPE_WEBHOOK_SECRET: webhookSecret,
          COOKIE_KEY: cookieKey,
          SMTP_PASSWORD: 'senha-de-teste',
          STRIPE_SECRET_KEY: testKey,
        }),
      ).toEqual([
        'STRIPE_WEBHOOK_SECRET: segredo só do papel public; não pode estar no papel admin',
        'COOKIE_KEY: segredo só do papel public; não pode estar no papel admin',
        'SMTP_PASSWORD: segredo só do papel worker; não pode estar no papel admin',
        'STRIPE_SECRET_KEY: o papel admin não recebe este segredo',
      ]);
      expect(warningsOf({ ...adminEnv, SMTP_HOST: 'smtp.zoho.com' })).toEqual([
        'SMTP_HOST: só o papel worker usa; ignorada no papel admin',
      ]);
    });

    it('ADMIN_SECRETS_PROJECT_ID é só do admin: nos outros papéis é ignorada com aviso', () => {
      expect(warningsOf({ ...validEnv, ADMIN_SECRETS_PROJECT_ID: 'projeto-exemplo' })).toEqual([
        'ADMIN_SECRETS_PROJECT_ID: só o papel admin usa; ignorada no papel public',
      ]);
    });

    describe('conexão do Cloudflare por OAuth (CLOUDFLARE_OAUTH_*)', () => {
      const oauthEnv = {
        CLOUDFLARE_OAUTH_CLIENT_ID: 'appdetestedemo01',
        CLOUDFLARE_OAUTH_SCOPES: 'account-settings.read, zone.read,analytics.read,offline_access',
      };
      const roles = [validEnv, { ROLE: 'worker', NODE_ENV: 'development', ...owners }, adminEnv];

      it('desligada por padrão nos três papéis; ligada, os três recebem o mesmo', () => {
        for (const env of roles) {
          const off = loadConfig(env, () => undefined);
          expect(off.CLOUDFLARE_OAUTH_CLIENT_ID).toBeUndefined();
          expect(off.CLOUDFLARE_OAUTH_SCOPES).toBeUndefined();
          expect(off.CLOUDFLARE_OAUTH_TENANT_SLUGS).toBeUndefined();
          expect(
            warningsOf({ ...env, ...oauthEnv, CLOUDFLARE_OAUTH_TENANT_SLUGS: 'cliente-demo-a' }),
          ).toEqual([]);
          const on = loadConfig(
            { ...env, ...oauthEnv, CLOUDFLARE_OAUTH_TENANT_SLUGS: 'cliente-demo-a, cliente-demo-b' },
            () => undefined,
          );
          expect(on.CLOUDFLARE_OAUTH_SCOPES).toEqual([
            'account-settings.read',
            'zone.read',
            'analytics.read',
            'offline_access',
          ]);
          expect(on.CLOUDFLARE_OAUTH_TENANT_SLUGS).toEqual(['cliente-demo-a', 'cliente-demo-b']);
        }
      });

      it('o app e os escopos andam juntos', () => {
        expect(
          problemsOf({ ...validEnv, CLOUDFLARE_OAUTH_CLIENT_ID: oauthEnv.CLOUDFLARE_OAUTH_CLIENT_ID }),
        ).toEqual(['CLOUDFLARE_OAUTH_SCOPES: obrigatória e não definida']);
        expect(
          problemsOf({ ...validEnv, CLOUDFLARE_OAUTH_SCOPES: oauthEnv.CLOUDFLARE_OAUTH_SCOPES }),
        ).toEqual(['CLOUDFLARE_OAUTH_CLIENT_ID: obrigatória e não definida']);
      });

      it('escopo de escrita, desconhecido, sem o da renovação ou sem leitura: não sobe', () => {
        for (const scopes of [
          'zone.write,offline_access',
          'zone.read,zone.edit,offline_access',
          'zone.admin,offline_access',
          'account.zone.read,offline_access',
          'zone:read,offline_access',
          'zone.read',
          'offline_access',
          'openid,zone.read,offline_access',
          '',
        ]) {
          expect(
            problemsOf({ ...validEnv, ...oauthEnv, CLOUDFLARE_OAUTH_SCOPES: scopes }).join(),
            scopes,
          ).toContain('CLOUDFLARE_OAUTH_SCOPES');
        }
      });

      it('os clientes liberados: subdomínios válidos, vazio (ninguém) ou só o *', () => {
        const slugs = (value: string) =>
          loadConfig({ ...validEnv, ...oauthEnv, CLOUDFLARE_OAUTH_TENANT_SLUGS: value }, () => undefined)
            .CLOUDFLARE_OAUTH_TENANT_SLUGS;
        expect(slugs('')).toEqual([]);
        expect(slugs('*')).toEqual(['*']);
        for (const bad of ['*,cliente-demo-a', 'Cliente', 'a.b', 'xn--demo', 'cliente-demo-a/..', '**']) {
          expect(
            problemsOf({ ...validEnv, ...oauthEnv, CLOUDFLARE_OAUTH_TENANT_SLUGS: bad }),
            bad,
          ).toHaveLength(1);
        }
      });

      it('client_id fora do formato e origem que não serve de retorno: não sobe', () => {
        for (const bad of ['', 'curto', 'com espaço aqui', 'a'.repeat(129), 'https://exemplo']) {
          expect(
            problemsOf({ ...validEnv, ...oauthEnv, CLOUDFLARE_OAUTH_CLIENT_ID: bad }).join(),
            bad,
          ).toContain('CLOUDFLARE_OAUTH_CLIENT_ID');
        }
        const bare = { NODE_SYNC_AUDIENCE: 'https://conta/v1/node-sync' };
        expect(problemsOf({ ...validEnv, ...oauthEnv, ...bare })).toEqual([
          'NODE_SYNC_AUDIENCE: com CLOUDFLARE_OAUTH_CLIENT_ID, a origem deve ser um domínio público em minúsculas',
        ]);
        // Desligada, a mesma origem continua valendo, como antes.
        expect(loadConfig({ ...validEnv, ...bare }, () => undefined).NODE_SYNC_AUDIENCE).toBe(
          bare.NODE_SYNC_AUDIENCE,
        );
        // Um endereço inválido é um problema de configuração, nunca um erro solto.
        expect(problemsOf({ ...validEnv, ...oauthEnv, NODE_SYNC_AUDIENCE: 'nada' })).toHaveLength(1);
      });
    });

    describe('entrada única no SIEM (SSO_ISSUER e SSO_REDIRECT_URIS)', () => {
      const issuer = 'https://admin.example.com';
      const callback = 'https://api-equipe.example.com/v1/auth/sso/callback';

      it('opcional; as duas andam juntas', () => {
        expect(loadConfig(adminEnv, () => undefined).SSO_ISSUER).toBeUndefined();
        const config = loadConfig(
          { ...adminEnv, SSO_ISSUER: issuer, SSO_REDIRECT_URIS: callback },
          () => undefined,
        );
        expect(config.SSO_ISSUER).toBe(issuer);
        expect(config.SSO_REDIRECT_URIS).toEqual([callback]);
        expect(problemsOf({ ...adminEnv, SSO_ISSUER: issuer })).toEqual([
          'SSO_REDIRECT_URIS: obrigatória e não definida',
        ]);
        expect(problemsOf({ ...adminEnv, SSO_REDIRECT_URIS: callback })).toEqual([
          'SSO_ISSUER: obrigatória e não definida',
        ]);
      });

      it('a origem do console: só https, sem caminho, porta nem barra no fim', () => {
        for (const bad of [
          'http://admin.example.com',
          'https://admin.example.com/',
          'https://admin.example.com/sso',
          'https://admin.example.com:8443',
          'https://usuario@admin.example.com',
          'admin.example.com',
        ]) {
          expect(problemsOf({ ...adminEnv, SSO_ISSUER: bad, SSO_REDIRECT_URIS: callback }), bad).toHaveLength(
            1,
          );
        }
      });

      it('os endereços de retorno: https, completos e canônicos, sem consulta, fragmento, porta ou usuário', () => {
        for (const bad of [
          'http://api-equipe.example.com/v1/auth/sso/callback',
          'https://api-equipe.example.com',
          'https://api-equipe.example.com/v1/auth/sso/callback?x=1',
          'https://api-equipe.example.com/v1/auth/sso/callback#x',
          'https://api-equipe.example.com:8443/v1/auth/sso/callback',
          'https://API-EQUIPE.example.com/v1/auth/sso/callback',
          'https://u@api-equipe.example.com/v1/auth/sso/callback',
          'https://api-equipe.example.com/v1/../v1/auth/sso/callback',
          '/v1/auth/sso/callback',
        ]) {
          expect(problemsOf({ ...adminEnv, SSO_ISSUER: issuer, SSO_REDIRECT_URIS: bad }), bad).toHaveLength(
            1,
          );
        }
      });

      it('só do admin: nos outros papéis é ignorada com aviso', () => {
        expect(warningsOf({ ...validEnv, SSO_ISSUER: issuer, SSO_REDIRECT_URIS: callback })).toEqual([
          'SSO_ISSUER: só o papel admin usa; ignorada no papel public',
          'SSO_REDIRECT_URIS: só o papel admin usa; ignorada no papel public',
        ]);
      });
    });

    describe('Turnstile do login (ADMIN_TURNSTILE_SITE_KEY e ADMIN_CONSOLE_HOSTNAME)', () => {
      const testKey = '1x00000000000000000000AA';
      const realShapedKey = '0x0000000000000000000000AA';

      it('desligado por padrão; a chave do site no formato da Cloudflare', () => {
        const off = loadConfig(adminEnv, () => undefined);
        expect(off.ADMIN_TURNSTILE_SITE_KEY).toBeUndefined();
        expect(off.ADMIN_CONSOLE_HOSTNAME).toBeUndefined();
        expect(loadConfig({ ...adminEnv, ADMIN_TURNSTILE_SITE_KEY: testKey }).ADMIN_TURNSTILE_SITE_KEY).toBe(
          testKey,
        );
        for (const bad of ['x00000000000000000000AA', '0x123', '0x0000000000000000000000AA!', 'segredo']) {
          expect(problemsOf({ ...adminEnv, ADMIN_TURNSTILE_SITE_KEY: bad }), bad).toEqual([
            'ADMIN_TURNSTILE_SITE_KEY: chave do site do Turnstile em formato inválido',
          ]);
        }
      });

      it('com uma chave real, o domínio do console é obrigatório (com a de teste, não)', () => {
        expect(problemsOf({ ...adminEnv, ADMIN_TURNSTILE_SITE_KEY: realShapedKey })).toEqual([
          'ADMIN_CONSOLE_HOSTNAME: obrigatória e não definida',
        ]);
        const config = loadConfig({
          ...adminEnv,
          ADMIN_TURNSTILE_SITE_KEY: realShapedKey,
          ADMIN_CONSOLE_HOSTNAME: 'admin.example.com',
        });
        expect(config.ADMIN_CONSOLE_HOSTNAME).toBe('admin.example.com');
        expect(
          loadConfig({ ...adminEnv, ADMIN_TURNSTILE_SITE_KEY: testKey }).ADMIN_CONSOLE_HOSTNAME,
        ).toBeUndefined();
        expect(
          problemsOf({
            ...adminEnv,
            ADMIN_TURNSTILE_SITE_KEY: realShapedKey,
            ADMIN_CONSOLE_HOSTNAME: 'https://admin.example.com',
          }),
        ).toEqual(['ADMIN_CONSOLE_HOSTNAME: nome de domínio inválido']);
      });

      it('só do admin: nos outros papéis é ignorada com aviso', () => {
        expect(
          warningsOf({
            ...validEnv,
            ADMIN_TURNSTILE_SITE_KEY: testKey,
            ADMIN_CONSOLE_HOSTNAME: 'admin.example.com',
          }),
        ).toEqual([
          'ADMIN_TURNSTILE_SITE_KEY: só o papel admin usa; ignorada no papel public',
          'ADMIN_CONSOLE_HOSTNAME: só o papel admin usa; ignorada no papel public',
        ]);
      });
    });
  });

  it('MAIL_FROM e MAIL_FROM_NODES aceitam o e-mail puro ou "Nome <e-mail>"', () => {
    for (const value of [
      'nao-responda@verax.example',
      'Verax Control <nao-responda@verax.example>',
      '"Verax, Control" <nao-responda@verax.example>',
      '<nao-responda@verax.example>',
    ]) {
      expect(loadConfig({ ...validProductionEnv, MAIL_FROM_NODES: value }).MAIL_FROM_NODES).toBe(value);
      expect(
        loadConfig(
          {
            ...validProductionEnv,
            SMTP_HOST: 'smtp.zoho.com',
            SMTP_USER: 'u',
            SMTP_PASSWORD: 'p',
            MAIL_FROM: value,
          },
          () => undefined,
        ).MAIL_FROM,
      ).toBe(value);
    }
    for (const bad of [
      'Verax Control nao-responda@verax.example',
      'Verax <nao-e-email>',
      'Verax <nao-responda@verax.example> extra',
      'Ve<rax <nao-responda@verax.example>',
      'Verax\n <nao-responda@verax.example>',
      '"Verax <nao-responda@verax.example>',
    ]) {
      expect(problemsOf({ ...validProductionEnv, MAIL_FROM_NODES: bad })).toEqual([
        'MAIL_FROM_NODES: deve ser um e-mail válido ou "Nome <e-mail>"',
      ]);
    }
  });

  it('converte PORT e rejeita fora do intervalo', () => {
    expect(loadConfig({ ...validEnv, PORT: '3000' }).PORT).toBe(3000);
    expect(problemsOf({ ...validEnv, PORT: '70000' }).some((p) => p.startsWith('PORT:'))).toBe(true);
  });

  it('nunca inclui o valor recebido na mensagem de erro', () => {
    const secret = 'S3nh4-Sup3r-S3cr3t4';
    let message = '';
    try {
      loadConfig(
        {
          ...validEnv,
          STRIPE_SECRET_KEY: secret,
          CLOUDFLARE_ZONE_ID: secret,
          COOKIE_KEY: secret,
          FIRESTORE_EMULATOR_HOST: secret,
          SITE_SUCCESS_URL: `https://${secret}@exemplo.com/`,
          TRUSTED_PROXIES: secret,
        },
        () => undefined,
      );
    } catch (error) {
      message = (error as Error).message;
    }
    for (const name of [
      'STRIPE_SECRET_KEY',
      'CLOUDFLARE_ZONE_ID',
      'COOKIE_KEY',
      'FIRESTORE_EMULATOR_HOST',
      'TRUSTED_PROXIES',
    ]) {
      expect(message).toContain(name);
    }
    expect(message).not.toContain(secret);
  });
});

describe('CP_PLATFORM=aws (o plano de controle fora da GCP)', () => {
  const keyPair = generateKeyPairSync('ed25519');
  const privateKey = keyPair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const publicKey = keyPair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const base = {
    NODE_ENV: 'production',
    CP_PLATFORM: 'aws',
    DATABASE_URL: 'postgresql://cp:senha-de-teste@postgres:5432/cp',
    WORKER_URL: 'http://cp-worker:8080',
    INTERNAL_TOKEN_PRIVATE_KEY: privateKey,
  };
  const workerKeys = {
    INTERNAL_PUBLIC_KEY_PUBLIC: publicKey,
    INTERNAL_PUBLIC_KEY_ADMIN: publicKey,
    INTERNAL_PUBLIC_KEY_WORKER: publicKey,
  };

  it('os três papéis sobem sem nada da GCP nem da Stripe', () => {
    expect(loadConfig({ ...base, ROLE: 'public' }, () => undefined).CP_PLATFORM).toBe('aws');
    expect(
      loadConfig({ ...base, ...workerKeys, ...owners, ROLE: 'worker' }, () => undefined).WORKER_URL,
    ).toBe('http://cp-worker:8080');
    const admin = loadConfig(
      {
        ...base,
        ROLE: 'admin',
        OWNER_PRINCIPALS: 'responsavel@verax.example',
        ADMIN_TOTP_KEY: 'a'.repeat(44),
      },
      () => undefined,
    );
    expect(admin.ADMIN_SECRETS_PROJECT_ID).toBeUndefined();
  });

  it('exige o banco, a URL do worker, a chave interna e, no worker, as três chaves públicas e os responsáveis', () => {
    // A carga troca a mensagem de uma variável ausente por "obrigatória e não definida" (só o nome, nunca valor).
    expect(problemsOf({ NODE_ENV: 'production', CP_PLATFORM: 'aws', ROLE: 'worker' })).toEqual([
      'DATABASE_URL: obrigatória e não definida',
      'WORKER_URL: obrigatória e não definida',
      'INTERNAL_TOKEN_PRIVATE_KEY: obrigatória e não definida',
      'INTERNAL_PUBLIC_KEY_PUBLIC: obrigatória e não definida',
      'INTERNAL_PUBLIC_KEY_ADMIN: obrigatória e não definida',
      'INTERNAL_PUBLIC_KEY_WORKER: obrigatória e não definida',
      'OWNER_PRINCIPALS: obrigatória e não definida',
    ]);
    // O incidente de 04/12/2026: o cp-worker com tudo, menos /verax-cp/worker/OWNER_PRINCIPALS. Agora não sobe.
    expect(problemsOf({ ...base, ...workerKeys, ROLE: 'worker' })).toEqual([
      'OWNER_PRINCIPALS: obrigatória e não definida',
    ]);
    expect(
      problemsOf({
        ...base,
        ...workerKeys,
        ...owners,
        ROLE: 'worker',
        INTERNAL_PUBLIC_KEY_ADMIN: privateKey,
      }),
    ).toEqual(['INTERNAL_PUBLIC_KEY_ADMIN: deve ser uma chave pública Ed25519 (SPKI em DER base64 ou PEM)']);
  });

  it('recusa a Stripe (descontinuada), o provisionamento e o que só existe na GCP', () => {
    expect(
      problemsOf({
        ...base,
        ROLE: 'public',
        STRIPE_WEBHOOK_SECRET: webhookSecret,
        STRIPE_SECRET_KEY: testKey,
        PROVISIONING_ENABLED: 'true',
        TASKS_PROJECT_ID: 'projeto-demo',
      }),
    ).toEqual(
      expect.arrayContaining([
        'STRIPE_SECRET_KEY: a Stripe foi descontinuada; não se aplica com CP_PLATFORM=aws',
        'STRIPE_WEBHOOK_SECRET: a Stripe foi descontinuada; não se aplica com CP_PLATFORM=aws',
        'PROVISIONING_ENABLED: o provisionamento da GCP não existe com CP_PLATFORM=aws',
        'TASKS_PROJECT_ID: não se aplica com CP_PLATFORM=aws',
      ]),
    );
  });

  it('os segredos do console só no papel admin, e só na AWS', () => {
    expect(problemsOf({ ...base, ROLE: 'public', ADMIN_TOTP_KEY: 'a'.repeat(44) })).toEqual([
      'ADMIN_TOTP_KEY: segredo só do papel admin; não pode estar no papel public',
    ]);
    expect(problemsOf({ ROLE: 'public', NODE_ENV: 'production', DATABASE_URL: base.DATABASE_URL })).toEqual([
      'DATABASE_URL: só com CP_PLATFORM=aws',
    ]);
  });

  it('na GCP, o WORKER_URL continua https', () => {
    expect(
      problemsOf({ ROLE: 'public', NODE_ENV: 'production', WORKER_URL: 'http://cp-worker:8080' }),
    ).toEqual(['WORKER_URL: deve ser https com CP_PLATFORM=gcp']);
  });

  it('a mensagem nunca cita a chave', () => {
    const message = problemsOf({ ...base, ROLE: 'public', INTERNAL_TOKEN_PRIVATE_KEY: publicKey }).join(
      ' | ',
    );
    expect(message).toContain('INTERNAL_TOKEN_PRIVATE_KEY');
    expect(message).not.toContain(publicKey);
  });
});
