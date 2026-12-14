import { type DynamicModule, Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import type { CellCommandSink } from '../cells/cell-pubsub.js';
import { CellCommandPublisher } from '../cells/cell-command-publisher.js';
import { CELL_CONTROLLERS, cellProviders } from '../cells/cells.module.js';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { EnrollmentService } from '../enrollment/enrollment.service.js';
import {
  EnrollmentCodeController,
  InternalEnrollmentController,
} from '../enrollment/internal-enrollment.controller.js';
import {
  GoogleIdTokenKeySource,
  ID_TOKEN_KEY_SOURCE,
  type IdTokenKeySource,
  IdentityTokenVerifier,
} from '../internal/identity-token.js';
import { InternalAccessController, OwnerRevealController } from '../internal/internal-access.controller.js';
import {
  internalVerifierFor,
  WORKER_TOKEN_VERIFIER,
  type WorkerTokenVerifier,
} from '../internal/internal-token.js';
import { InternalStepsController } from '../internal/internal-steps.controller.js';
import { STEP_HANDLERS, type StepHandler } from '../internal/step-handler.js';
import { WorkerCallerGuard } from '../internal/worker-caller.js';
import {
  LIFECYCLE_CONTROLLERS,
  LIFECYCLE_PROVIDERS,
  LIFECYCLE_STEP_CLASSES,
} from '../lifecycle/lifecycle.module.js';
import type { FleetCloud } from '../fleet/fleet-cloud.js';
import { FLEET_CONTROLLERS, fleetProviders } from '../fleet/fleet.module.js';
import { FleetTickStep } from '../fleet/rollout-engine.js';
import { MAIL_SENDER, type MailSender, mailSenderFor } from '../mail/mail-sender.js';
import { NODE_SYNC_WORKER_CONTROLLERS, nodeSyncWorkerProviders } from '../node-sync/node-sync.module.js';
import type { AiClientFactory } from '../detection-ai/ai-client.js';
import {
  DETECTION_AI_WORKER_CONTROLLERS,
  detectionAiWorkerProviders,
} from '../detection-ai/detection-ai.module.js';
import { InstallationController } from '../provisioning/installation.js';
import { NodeMailSyncController } from '../provisioning/node-mail.js';
import { ProvisioningResumeController } from '../provisioning/provisioning-resume.js';
import { ProvisioningStartController } from '../provisioning/provisioning-start.js';
import {
  PROVISIONING_STEP_HANDLERS,
  ProvisioningModule,
  type ProvisioningModuleOptions,
} from '../provisioning/provisioning.module.js';
import { TenantsModule } from '../tenants/tenants.module.js';
import { DestroyBootstrapStep, RevealEmailStep } from './access-steps.js';
import { AccessModule } from './access.module.js';
import {
  BOOTSTRAP_SECRETS,
  type BootstrapSecrets,
  SecretManagerBootstrapSecrets,
  UnconfiguredBootstrapSecrets,
} from './bootstrap-secrets.js';
import { RevealEmailService } from './reveal-email.service.js';
import { RevealService } from './reveal.service.js';

export interface AccessWorkerModuleOptions {
  /** Só nos testes: o cofre em memória (em produção, o Secret Manager do projeto dos nós). */
  bootstrapSecrets?: BootstrapSecrets;
  /** Só nos testes: o envio em memória (em produção, o SMTP da configuração). */
  mailSender?: MailSender;
  /** Só nos testes: as chaves de um "Google" gerado no teste (em produção, os certificados públicos do Google). */
  idTokenKeys?: IdTokenKeySource;
  /** Só nos testes: as APIs do provisionamento (CP-07) num servidor falso e a sonda em memória. */
  provisioning?: ProvisioningModuleOptions;
  /** Só nos testes: a publicação dos comandos da célula em memória (em produção, o Pub/Sub). */
  cellCommandSink?: CellCommandSink;
  /** Só nos testes: a nuvem da frota (as VMs, a sonda e o Firebase) num dublê. */
  fleetCloud?: FleetCloud;
  /** Só nos testes: o cliente da IA num dublê (em produção, o SDK da Anthropic; nenhum teste chama a IA de verdade). */
  aiClientFactory?: AiClientFactory;
  /** Só nos testes: o STS da identidade do nó na AWS num dublê (nenhum teste chama a AWS de verdade). */
  awsStsFetch?: typeof fetch;
}

/**
 * O lado do cp-worker do acesso do cliente (CP-05): a revelação única (`POST /internal/access/reveal`, só para o
 * cp-public), os passos `secrets.destroy_bootstrap` e `access.reveal_email` (`POST /internal/steps/:name`, só para as
 * tasks e o responsável) e o gatilho do plano B para o `tick` do CP-11 (`RevealEmailService.dispatchDue`). Só o
 * `cp-worker` registra este módulo: a conta dele é a que lê e destrói o `admin-bootstrap` e manda e-mail. Desde o
 * CP-07, também os passos do provisionamento (`ProvisioningModule`) na mesma lista de passos, e o `resume` do
 * responsável (`POST /internal/tenants/:id/resume`), atrás da mesma guarda, como a recópia da senha do e-mail dos nós
 * (`POST /internal/nodes/smtp-password/sync`). Desde o CE-06, o canal da célula: a rota dos relatórios
 * (`POST /internal/cells/:cellId/reports`, só para a conta de push) e o publicador dos comandos. Desde 16/11/2026, a
 * atualização da frota: as rotas do responsável (`/internal/fleet/...`) e a volta do motor (`fleet.tick`). Desde
 * 18/11/2026, o registro da VM do cliente: o código de instalação do responsável
 * (`POST /internal/tenants/:id/enrollment-code`) e o `claim`/`report` da VM, repassados pelo cp-public
 * (`/internal/node-enrollment/*`). Desde 22/11/2026, a revelação única também pelo responsável
 * (`POST /internal/tenants/:id/reveal-access`), que copia o acesso no console e manda ao cliente, e a sincronização do
 * nó dedicado (`POST /internal/node-sync/managed` e `/customer`, só para o cp-public, `node-sync/`), que usa as mesmas chaves do Google para
 * conferir o token do nó gerenciado. Desde 09/12/2026, a conversa com a IA nos casos de uso
 * (`POST /internal/node-ai/chat`, só para o cp-public, `detection-ai/`).
 */
@Module({})
export class AccessWorkerModule {
  static forRoot(options: AccessWorkerModuleOptions = {}): DynamicModule {
    return {
      module: AccessWorkerModule,
      imports: [AuditModule, TenantsModule, AccessModule, ProvisioningModule.forRoot(options.provisioning)],
      controllers: [
        InternalAccessController,
        OwnerRevealController,
        InternalStepsController,
        ProvisioningResumeController,
        ProvisioningStartController,
        InstallationController,
        NodeMailSyncController,
        EnrollmentCodeController,
        InternalEnrollmentController,
        ...NODE_SYNC_WORKER_CONTROLLERS,
        ...DETECTION_AI_WORKER_CONTROLLERS,
        ...LIFECYCLE_CONTROLLERS,
        ...CELL_CONTROLLERS,
        ...FLEET_CONTROLLERS,
      ],
      providers: [
        {
          provide: BOOTSTRAP_SECRETS,
          useFactory: (config: AppConfig): BootstrapSecrets =>
            options.bootstrapSecrets ??
            // Na AWS não há o projeto dos nós da GCP: a senha inicial não sai de cofre nenhum (provisionamento desligado).
            (config.NODES_PROJECT_ID === undefined || config.CP_PLATFORM === 'aws'
              ? new UnconfiguredBootstrapSecrets()
              : new SecretManagerBootstrapSecrets(config.NODES_PROJECT_ID)),
          inject: [APP_CONFIG],
        },
        {
          provide: MAIL_SENDER,
          useFactory: (config: AppConfig): MailSender => options.mailSender ?? mailSenderFor(config),
          inject: [APP_CONFIG],
        },
        RevealService,
        RevealEmailService,
        EnrollmentService,
        DestroyBootstrapStep,
        RevealEmailStep,
        ...LIFECYCLE_PROVIDERS,
        ...cellProviders(options.cellCommandSink),
        ...fleetProviders(options.fleetCloud),
        {
          provide: STEP_HANDLERS,
          useFactory: (
            destroy: StepHandler,
            revealEmail: StepHandler,
            provisioning: readonly StepHandler[],
            fleetTick: StepHandler,
            ...lifecycle: StepHandler[]
          ): StepHandler[] => [destroy, revealEmail, ...provisioning, fleetTick, ...lifecycle],
          inject: [
            DestroyBootstrapStep,
            RevealEmailStep,
            PROVISIONING_STEP_HANDLERS,
            FleetTickStep,
            ...LIFECYCLE_STEP_CLASSES,
          ],
        },
        {
          provide: ID_TOKEN_KEY_SOURCE,
          useFactory: (clock: Clock): IdTokenKeySource =>
            options.idTokenKeys ?? new GoogleIdTokenKeySource(clock),
          inject: [CLOCK],
        },
        {
          provide: IdentityTokenVerifier,
          useFactory: (keys: IdTokenKeySource, clock: Clock) => new IdentityTokenVerifier(keys, clock),
          inject: [ID_TOKEN_KEY_SOURCE, CLOCK],
        },
        {
          // A credencial das rotas internas: o token do Google na GCP, o token interno (Ed25519) na AWS.
          provide: WORKER_TOKEN_VERIFIER,
          useFactory: (
            config: AppConfig,
            clock: Clock,
            google: IdentityTokenVerifier,
          ): WorkerTokenVerifier =>
            config.CP_PLATFORM === 'aws' ? internalVerifierFor(config, clock) : google,
          inject: [APP_CONFIG, CLOCK, IdentityTokenVerifier],
        },
        WorkerCallerGuard,
        ...nodeSyncWorkerProviders(options.awsStsFetch),
        ...detectionAiWorkerProviders(options.aiClientFactory),
      ],
      exports: [RevealEmailService, CellCommandPublisher, EnrollmentService],
    };
  }
}
