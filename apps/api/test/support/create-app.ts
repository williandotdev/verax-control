import 'reflect-metadata';
import { randomBytes } from 'node:crypto';
import type { ModuleMetadata } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import { inject } from 'vitest';
import { AppModule } from '../../src/app.module.js';
import { APP_CREATE_OPTIONS, configureApp } from '../../src/app.setup.js';
import type { AppConfig } from '../../src/common/config/config.module.js';
import { loadConfig } from '../../src/common/config/load-config.js';
import { MAIL_TRANSPORT, type MailTransport } from '../../src/mail/mail.types.js';
import { LogCapture } from './log-capture.js';
import { MemoryMailTransport } from './memory-mail.js';

/** Origem do painel nos testes: requisições de autenticação mandam este Origin. */
export const TEST_WEB_ORIGIN = 'http://localhost:5173';
// Só para testes; gerado na hora, nunca é um segredo real.
const TEST_AUTH_SECRET = randomBytes(32).toString('base64url');
const TEST_CSRF_SECRET = randomBytes(32).toString('base64url');

export interface CreateAppOptions {
  databaseUrl?: string;
  nodeEnv?: AppConfig['NODE_ENV'];
  trustProxyHops?: number;
  /** Limite de tentativas por IP: desligado por padrão nos testes, que fazem muitos logins do mesmo IP. */
  authRateLimit?: boolean;
  /** Checagem no Have I Been Pwned: desligada por padrão (os testes não acessam a internet). */
  passwordBreachCheck?: boolean;
  /** Turnstile ligado, apontando para um siteverify falso em 127.0.0.1. Sem informar, desligado (como no `.env`). */
  turnstile?: { secretKey: string; siteKey: string; siteverifyUrl: string };
  capture?: LogCapture;
  /** Caixa de e-mail em memória no lugar do transporte configurado. */
  mailbox?: MailTransport;
  /** Módulos extras só de teste (ex.: controllers-sonda). */
  imports?: ModuleMetadata['imports'];
  /** Providers trocados por dublês (ex.: o leitor de evento bruto do indexer). */
  overrideProviders?: { provide: unknown; useValue: unknown }[];
  /** Tópico do nó para o sink de projeto GCP de cliente (`GCP_SINK_TOPIC_PREFIX`); sem ele, como no ambiente local. */
  gcpSinkTopicPrefix?: string;
  /** Cofre de credenciais ligado: a chave pública (PEM em base64) e a versão. Sem ele, a API sobe sem o cofre. */
  vault?: { publicKey: string; version: number };
  /** IPs de saída do nó (`NODE_EGRESS_IPS`), separados por vírgula. */
  nodeEgressIps?: string;
  /**
   * Papel de leitura sem chave da AWS: o ID único da conta de serviço do nó (`NODE_SA_UNIQUE_ID`) e o audience
   * (`AWS_WEB_IDENTITY_AUDIENCE`). Sem informar, como no nó que não os tem no `node.conf`.
   */
  awsReader?: { serviceAccountId?: string; audience?: string };
  /** Agentes do Wazuh ligados no nó (as variáveis WAZUH_AGENTS_* que o start.sh escreve); sem informar, desligados. */
  wazuhAgents?: Record<`WAZUH_AGENTS_${string}`, string>;
  /** Plano do nó (`PLAN` e os ajustes `PLAN_*`, como o start.sh escreve); sem informar, o padrão fora de produção (`interno`). */
  plan?: Record<'PLAN' | `PLAN_${string}`, string>;
  /**
   * Célula compartilhada (`NODE_MODE=cell`): o domínio e o subdomínio da equipe (CE-01). O `WEB_ORIGIN` e o `API_ORIGIN`
   * passam a ser os da equipe, derivados do domínio, e o plano é o `TenantPlan` de cada cliente (CE-02). Sem informar,
   * o nó dedicado.
   */
  cell?: { domain: string; staffSlug: string };
  /**
   * Entrada única pelo console (com `cell`, ou no nó dedicado da Verax com `plan: { PLAN: 'interno' }`): a origem do
   * console, a chave PÚBLICA fixada (o `x`) e, opcionais, o login com senha da equipe desligado e a visão de cliente da
   * equipe (`STAFF_CUSTOMER_VIEW`, só no nó dedicado da Verax). Os testes trocam a troca do código (`SSO_FETCH`) em
   * `overrideProviders`.
   */
  sso?: {
    issuer: string;
    publicKey: string;
    staffPasswordLoginDisabled?: boolean;
    staffCustomerView?: boolean;
  };
  /** O `API_ORIGIN` do nó dedicado (o endereço do retorno da entrada única); sem informar, `http://localhost:3000`. */
  apiOrigin?: string;
  /** Casos (`CASES_MODE`); sem informar, `off` (o padrão da versão é `on`). */
  casesMode?: AppConfig['CASES_MODE'];
  /** Onde o nó roda (`NODE_PLATFORM`): `vm`, a VM própria do cliente; sem informar, `gcp` (como sem a linha). */
  nodePlatform?: 'gcp' | 'vm';
  /**
   * O nó na AWS (`NODE_PLATFORM=aws`): o papel da instância (`AWS_NODE_ROLE_ARN`) e o ExternalId do nó
   * (`AWS_READER_EXTERNAL_ID`), as duas linhas que o `start.sh` passa à API. Sem informar, o nó fora da AWS.
   */
  awsNode?: { roleArn: string; externalId: string };
  /** Ataques web pelos logs do ALB (`AWS_WEB_LOGS_ENABLED`); sem informar, desligados (o padrão da versão é ligado). */
  awsWebLogs?: boolean;
  /** Bloqueio no WAF com aprovação (`WAF_BLOCKING` e os ajustes); sem informar, desligado (como o padrão da versão). */
  wafBlocking?: { enabled: boolean; never?: string; maxEntries?: number };
}

/**
 * Sobe a aplicação inteira para teste, com a mesma configuração HTTP de produção e os logs capturados
 * em memória. O nestjs-pino guarda o logger raiz em estado estático: use um app por arquivo de teste.
 */
export async function createApp(options: CreateAppOptions = {}): Promise<NestExpressApplication> {
  const config = loadConfig({
    NODE_ENV: options.nodeEnv ?? 'test',
    WEB_ORIGIN: TEST_WEB_ORIGIN,
    API_ORIGIN: options.apiOrigin ?? 'http://localhost:3000',
    BETTER_AUTH_SECRET: TEST_AUTH_SECRET,
    CSRF_SECRET: TEST_CSRF_SECRET,
    MAIL_FROM: 'nao-responda@verax.example',
    AUTH_RATE_LIMIT_ENABLED: String(options.authRateLimit ?? false),
    PASSWORD_BREACH_CHECK_ENABLED: String(options.passwordBreachCheck ?? false),
    // Por padrão, o banco de teste: toda escrita abre transação e grava auditoria de verdade.
    DATABASE_URL: options.databaseUrl ?? inject('testDatabaseUrl'),
    TRUST_PROXY_HOPS: String(options.trustProxyHops ?? 0),
    ...(options.turnstile && {
      TURNSTILE_SECRET_KEY: options.turnstile.secretKey,
      TURNSTILE_SITE_KEY: options.turnstile.siteKey,
      TURNSTILE_SITEVERIFY_URL: options.turnstile.siteverifyUrl,
    }),
    ...(options.gcpSinkTopicPrefix !== undefined && { GCP_SINK_TOPIC_PREFIX: options.gcpSinkTopicPrefix }),
    ...(options.vault !== undefined && {
      CREDENTIALS_PUBLIC_KEY: options.vault.publicKey,
      CREDENTIALS_KEY_VERSION: String(options.vault.version),
    }),
    ...(options.nodeEgressIps !== undefined && { NODE_EGRESS_IPS: options.nodeEgressIps }),
    ...(options.nodePlatform !== undefined && { NODE_PLATFORM: options.nodePlatform }),
    ...(options.awsNode !== undefined && {
      NODE_PLATFORM: 'aws',
      AWS_NODE_ROLE_ARN: options.awsNode.roleArn,
      AWS_READER_EXTERNAL_ID: options.awsNode.externalId,
    }),
    CASES_MODE: options.casesMode ?? 'off',
    AWS_WEB_LOGS_ENABLED: String(options.awsWebLogs ?? false),
    ...(options.wafBlocking !== undefined && {
      WAF_BLOCKING: String(options.wafBlocking.enabled),
      ...(options.wafBlocking.never !== undefined && { WAF_BLOCK_NEVER: options.wafBlocking.never }),
      ...(options.wafBlocking.maxEntries !== undefined && {
        WAF_BLOCK_MAX_ENTRIES: String(options.wafBlocking.maxEntries),
      }),
    }),
    ...(options.awsReader?.serviceAccountId !== undefined && {
      NODE_SA_UNIQUE_ID: options.awsReader.serviceAccountId,
    }),
    ...(options.awsReader?.audience !== undefined && {
      AWS_WEB_IDENTITY_AUDIENCE: options.awsReader.audience,
    }),
    ...(options.wazuhAgents && { WAZUH_AGENTS: 'true', ...options.wazuhAgents }),
    ...options.plan,
    ...(options.cell && {
      NODE_MODE: 'cell',
      CELL_DOMAIN: options.cell.domain,
      CELL_STAFF_SLUG: options.cell.staffSlug,
      WEB_ORIGIN: `https://${options.cell.staffSlug}.control.${options.cell.domain}`,
      API_ORIGIN: `https://api-${options.cell.staffSlug}.${options.cell.domain}`,
    }),
    ...(options.sso && {
      SSO_ISSUER: options.sso.issuer,
      SSO_CLIENT_ID: 'verax-siem',
      SSO_PUBLIC_KEY: options.sso.publicKey,
      STAFF_PASSWORD_LOGIN_DISABLED: String(options.sso.staffPasswordLoginDisabled ?? false),
      STAFF_CUSTOMER_VIEW: String(options.sso.staffCustomerView ?? false),
    }),
  });
  const builder = Test.createTestingModule({
    imports: [
      AppModule.register(config, { logger: { destination: options.capture ?? new LogCapture() } }),
      ...(options.imports ?? []),
    ],
  })
    .overrideProvider(MAIL_TRANSPORT)
    .useValue(options.mailbox ?? new MemoryMailTransport());
  for (const { provide, useValue } of options.overrideProviders ?? []) {
    builder.overrideProvider(provide).useValue(useValue);
  }
  const moduleRef = await builder.compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>(APP_CREATE_OPTIONS);
  configureApp(app, config);
  await app.init();
  return app;
}
