import type { Provider } from '@nestjs/common';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { PROVISIONING_APIS, type ProvisioningApis } from '../provisioning/provisioning-settings.js';
import { FileAwsCredentialSource, HttpAwsApi } from '../aws/aws-api.js';
import { AwsFleetCloud } from './aws-fleet-cloud.js';
import { type FleetCloud, GoogleFleetCloud } from './fleet-cloud.js';
import { GithubReleases } from './github-releases.js';
import { FLEET_CLOUD, FLEET_SETTINGS, type FleetSettings, resolveFleetSettings } from './fleet-settings.js';
import { FleetStore } from './fleet-store.js';
import { FleetService } from './fleet.service.js';
import { InternalFleetController } from './internal-fleet.controller.js';
import { FleetTickStep, RolloutEngine } from './rollout-engine.js';

/**
 * A atualização da frota no cp-worker (`AccessWorkerModule`, que já tem a guarda das rotas internas, a auditoria, os
 * clientes, as células e as APIs do provisionamento): as rotas do responsável, o motor e a volta dele (`fleet.tick`, na
 * lista de passos). `cloud` troca as APIs do Google por um dublê (só nos testes).
 */
export const FLEET_CONTROLLERS = [InternalFleetController];

export function fleetProviders(cloud?: FleetCloud): Provider[] {
  return [
    FleetStore,
    RolloutEngine,
    FleetService,
    FleetTickStep,
    {
      provide: FLEET_SETTINGS,
      useFactory: (config: AppConfig): FleetSettings | null => resolveFleetSettings(config) ?? null,
      inject: [APP_CONFIG],
    },
    {
      provide: FLEET_CLOUD,
      useFactory: (
        config: AppConfig,
        settings: FleetSettings | null,
        apis: ProvisioningApis,
      ): FleetCloud | null => cloud ?? (settings === null ? null : createFleetCloud(config, settings, apis)),
      inject: [APP_CONFIG, FLEET_SETTINGS, PROVISIONING_APIS],
    },
  ];
}

/** A nuvem da frota da plataforma: as APIs do Google, ou as da AWS com os releases do GitHub. */
function createFleetCloud(
  config: AppConfig,
  settings: FleetSettings,
  apis: ProvisioningApis,
): FleetCloud | null {
  if (config.CP_PLATFORM !== 'aws') return new GoogleFleetCloud(apis, settings.releaseBucket);
  const file = config.FLEET_AWS_CREDENTIALS_FILE;
  const panelBucket = config.FLEET_PANEL_BUCKET;
  const panelDistribution = config.FLEET_PANEL_DISTRIBUTION;
  if (file === undefined || panelBucket === undefined || panelDistribution === undefined) return null;
  return new AwsFleetCloud(
    new HttpAwsApi(new FileAwsCredentialSource(file)),
    new GithubReleases(config.FLEET_GITHUB_REPOSITORY),
    {
      panelBucket,
      panelDistribution,
      panelFunction: config.FLEET_PANEL_FUNCTION,
      ...(config.FLEET_DEMO_BUCKET === undefined ? {} : { demoBucket: config.FLEET_DEMO_BUCKET }),
      ...(config.FLEET_DEMO_DISTRIBUTION === undefined
        ? {}
        : { demoDistribution: config.FLEET_DEMO_DISTRIBUTION }),
      demoOrigin: config.FLEET_DEMO_ORIGIN,
      updateDocument: config.FLEET_UPDATE_DOCUMENT,
      veraxSlug: config.FLEET_VERAX_SLUG,
    },
  );
}
