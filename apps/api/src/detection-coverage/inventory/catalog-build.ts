import { readdirSync } from 'node:fs';
import { type DetectionScenario, detectionScenarioSchema } from '@verax/shared';
import { type CatalogArtifact, catalogArtifactOf } from '../catalog-artifact.js';
import { readRepoFile, REPO_ROOT, repositoryRules } from './repository-rules.js';

/**
 * Monta o artefato do catálogo a partir do repositório (UC-6): no build da API (`write-catalog.ts`) e, fora de produção,
 * quando a versão em desenvolvimento ainda não tem o arquivo (`catalog.ts`). Lança com o nome do arquivo quando um
 * cenário não passa no schema: o build falha em vez de levar um catálogo quebrado.
 */
export const CATALOG_DIR = 'detections/catalog/';

export function readCatalogScenarios(): DetectionScenario[] {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta fixa do repositório, no build
  const names = readdirSync(new URL(CATALOG_DIR, REPO_ROOT))
    .filter((name) => name.endsWith('.json'))
    .sort();
  return names.map((name) => {
    const parsed = detectionScenarioSchema.safeParse(JSON.parse(readRepoFile(`${CATALOG_DIR}${name}`) ?? ''));
    if (!parsed.success) throw new Error(`catálogo: ${name} fora do schema`);
    if (`${parsed.data.id}.json` !== name)
      throw new Error(`catálogo: ${name} não se chama pelo ID do cenário`);
    return parsed.data;
  });
}

export function buildCatalogArtifact(): CatalogArtifact {
  const inventory = repositoryRules();
  const fingerprints = new Map([...inventory.values()].map((rule) => [rule.id, rule.fingerprint]));
  return catalogArtifactOf(readCatalogScenarios(), fingerprints);
}
