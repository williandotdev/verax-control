import { type DynamicModule, Module, type Provider } from '@nestjs/common';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { workerTokenSource } from '../internal/internal-token.js';
import { MetadataIdTokenSource } from '../status/id-token.js';
import { AdminDetectionAiController } from './admin-detection-ai.controller.js';
import { AdminDetectionAiService } from './admin-detection-ai.service.js';
import { DetectionAiChatService } from './ai-chat.service.js';
import { AI_CLIENT_FACTORY, type AiClientFactory, anthropicClientFactory } from './ai-client.js';
import {
  DETECTION_AI_GATEWAY,
  type DetectionAiGateway,
  UnconfiguredDetectionAiGateway,
  WorkerDetectionAiGateway,
} from './detection-ai-gateway.js';
import { DETECTION_AI_RATE_LIMITS_PROVIDER, DetectionAiController } from './detection-ai.controller.js';
import { InternalDetectionAiController } from './internal-detection-ai.controller.js';

export interface DetectionAiModuleOptions {
  /** Só nos testes: o caminho do cp-public até o cp-worker sem HTTP. */
  detectionAiGateway?: DetectionAiGateway;
}

/** O cp-public: `POST /v1/node-ai/chat` e `POST /v1/node-ai/triage`, repassados ao cp-worker. */
@Module({})
export class DetectionAiModule {
  static forRoot(options: DetectionAiModuleOptions = {}): DynamicModule {
    return {
      module: DetectionAiModule,
      controllers: [DetectionAiController],
      providers: [
        DETECTION_AI_RATE_LIMITS_PROVIDER,
        {
          provide: DETECTION_AI_GATEWAY,
          useFactory: (config: AppConfig, clock: Clock): DetectionAiGateway => {
            if (options.detectionAiGateway !== undefined) return options.detectionAiGateway;
            return config.WORKER_URL === undefined
              ? new UnconfiguredDetectionAiGateway()
              : new WorkerDetectionAiGateway(
                  config.WORKER_URL,
                  workerTokenSource(config, clock, () => new MetadataIdTokenSource(clock)),
                );
          },
          inject: [APP_CONFIG, CLOCK],
        },
      ],
    };
  }
}

/** O cp-worker: a conversa e a triagem em si (registrado no `AccessWorkerModule`). */
export const DETECTION_AI_WORKER_CONTROLLERS = [InternalDetectionAiController] as const;

export function detectionAiWorkerProviders(clientFactory?: AiClientFactory): Provider[] {
  return [
    { provide: AI_CLIENT_FACTORY, useValue: clientFactory ?? anthropicClientFactory },
    DetectionAiChatService,
  ];
}

/** O cp-admin: a chave e a ligação por cliente (registrado no `AdminModule`). */
export const DETECTION_AI_ADMIN_CONTROLLERS = [AdminDetectionAiController] as const;
export const DETECTION_AI_ADMIN_PROVIDERS: readonly Provider[] = [AdminDetectionAiService];
