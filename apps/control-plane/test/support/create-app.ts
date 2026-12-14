import 'reflect-metadata';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import type { AdminSecretSource } from '../../src/admin/auth/admin-secrets.js';
import { AppModule } from '../../src/app.module.js';
import { APP_CREATE_OPTIONS, configureApp } from '../../src/app.setup.js';
import type { Clock } from '../../src/common/clock.js';
import type { AppConfig } from '../../src/common/config/config.module.js';
import type { Role } from '../../src/common/config/env.schema.js';
import { loadConfig } from '../../src/common/config/load-config.js';
import type { DocumentStore } from '../../src/firestore/document-store.js';
import { MemoryDocumentStore } from '../../src/firestore/memory-document-store.js';
import type { StepQueue } from '../../src/queue/step-queue.js';
import type { StripeApiOptions } from '../../src/stripe/stripe-client.js';
import { LogCapture } from './log-capture.js';

export interface CreateAppOptions {
  role?: Role;
  nodeEnv?: AppConfig['NODE_ENV'];
  trustProxyHops?: number;
  /** Valor de TRUSTED_PROXIES (lista separada por vírgula). */
  trustedProxies?: string;
  /** Outras variáveis de ambiente, por cima das acima. */
  env?: Record<string, string>;
  capture?: LogCapture;
  documentStore?: DocumentStore;
  clock?: Clock;
  /** Página de status (CP-05): o caminho até a revelação, o cofre da senha inicial e o e-mail, em memória. */
  revealGateway?: Parameters<typeof AppModule.register>[1]['revealGateway'];
  /** O registro da VM do cliente: o caminho do cp-public até o cp-worker, num dublê. */
  enrollmentGateway?: Parameters<typeof AppModule.register>[1]['enrollmentGateway'];
  /** A sincronização do nó: o caminho do cp-public até o cp-worker, num dublê. */
  nodeSyncGateway?: Parameters<typeof AppModule.register>[1]['nodeSyncGateway'];
  detectionAiGateway?: Parameters<typeof AppModule.register>[1]['detectionAiGateway'];
  aiClientFactory?: Parameters<typeof AppModule.register>[1]['aiClientFactory'];
  /** O STS da identidade do nó na AWS num dublê. */
  awsStsFetch?: Parameters<typeof AppModule.register>[1]['awsStsFetch'];
  bootstrapSecrets?: Parameters<typeof AppModule.register>[1]['bootstrapSecrets'];
  mailSender?: Parameters<typeof AppModule.register>[1]['mailSender'];
  /** As chaves de um "Google" gerado no teste (`TestGoogleIdentity`), para os tokens das rotas internas. */
  idTokenKeys?: Parameters<typeof AppModule.register>[1]['idTokenKeys'];
  /** As APIs do provisionamento (CP-07) num servidor falso em 127.0.0.1 e a sonda em memória. */
  provisioning?: Parameters<typeof AppModule.register>[1]['provisioning'];
  /** A API da Stripe no servidor falso (`fake-stripe.ts`). */
  stripeApi?: StripeApiOptions;
  /** A publicação dos comandos da célula em memória (CE-06). */
  cellCommandSink?: Parameters<typeof AppModule.register>[1]['cellCommandSink'];
  /** A nuvem da frota (as VMs, a API pública e o Firebase) num dublê. */
  fleetCloud?: Parameters<typeof AppModule.register>[1]['fleetCloud'];
  /** A fila de passos (o dublê em memória); sem ela, a do ambiente (sem `TASKS_*`, a que recusa tudo). */
  stepQueue?: StepQueue;
  /** Os cofres do login do console em memória (`admin-auth.ts`): chave e token gerados no teste. */
  adminSecrets?: AdminSecretSource;
  /** O cliente do console para o cp-worker (o HTTP com um "Google" de teste até o worker local, ou um dublê). */
  workerOwnerClient?: Parameters<typeof AppModule.register>[1]['workerOwnerClient'];
  /** O cliente da frota do console para o cp-worker. */
  workerFleetClient?: Parameters<typeof AppModule.register>[1]['workerFleetClient'];
  /** O siteverify do Turnstile do login do console num dublê (nada sai para a rede). */
  turnstileFetch?: Parameters<typeof AppModule.register>[1]['turnstileFetch'];
  /**
   * Só com `role: 'admin'`: a pasta com os arquivos do console. Sem ela, nenhuma (`null`): o teste não depende de um
   * build do `apps/console` que pode ou não existir na máquina.
   */
  consoleRoot?: string | null;
}

/**
 * Sobe a aplicação inteira para teste, com a mesma configuração HTTP de produção, o dublê em memória do Firestore
 * e os logs capturados. O nestjs-pino guarda o primeiro pino-http do processo em estado de módulo: um segundo app
 * no mesmo arquivo reaproveitaria o logger (e o destino) do primeiro. Um app por arquivo de teste.
 */
export async function createApp(options: CreateAppOptions = {}): Promise<NestExpressApplication> {
  const config = loadConfig({
    ROLE: options.role ?? 'public',
    NODE_ENV: options.nodeEnv ?? 'test',
    TRUST_PROXY_HOPS: String(options.trustProxyHops ?? 0),
    ...(options.trustedProxies === undefined ? {} : { TRUSTED_PROXIES: options.trustedProxies }),
    ...options.env,
  });
  const moduleRef = await Test.createTestingModule({
    imports: [
      AppModule.register(config, {
        documentStore: options.documentStore ?? new MemoryDocumentStore(),
        clock: options.clock,
        logger: { destination: options.capture ?? new LogCapture() },
        revealGateway: options.revealGateway,
        enrollmentGateway: options.enrollmentGateway,
        nodeSyncGateway: options.nodeSyncGateway,
        detectionAiGateway: options.detectionAiGateway,
        aiClientFactory: options.aiClientFactory,
        awsStsFetch: options.awsStsFetch,
        bootstrapSecrets: options.bootstrapSecrets,
        mailSender: options.mailSender,
        idTokenKeys: options.idTokenKeys,
        provisioning: options.provisioning,
        cellCommandSink: options.cellCommandSink,
        fleetCloud: options.fleetCloud,
        stripeApi: options.stripeApi,
        stepQueue: options.stepQueue,
        adminSecrets: options.adminSecrets,
        workerOwnerClient: options.workerOwnerClient,
        workerFleetClient: options.workerFleetClient,
        turnstileFetch: options.turnstileFetch,
      }),
    ],
  }).compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>(APP_CREATE_OPTIONS);
  configureApp(app, config, { consoleRoot: options.consoleRoot ?? null });
  await app.init();
  return app;
}
