import {
  DETECTION_RULE_ID_PATTERN,
  type DetectionScenario,
  detectionScenarioSchema,
  RULE_FINGERPRINT_PATTERN,
} from '@verax/shared';
import { z } from 'zod';

/**
 * O catálogo da Cobertura de detecção como ele vai na versão (UC-6): os cenários de `detections/catalog/` e a fingerprint
 * atual de cada regra citada, calculadas no build (`inventory/write-catalog.ts`). A API em execução lê só este arquivo,
 * ao lado do módulo dela (`dist/detection-coverage/catalog.json`): nada de pasta do repositório no disco do nó.
 */
export const CATALOG_ARTIFACT_VERSION = 1;
export const CATALOG_ARTIFACT_FILE = 'catalog.json';

export const catalogArtifactSchema = z
  .strictObject({
    version: z.literal(CATALOG_ARTIFACT_VERSION),
    scenarios: z.array(detectionScenarioSchema).max(1000),
    /** `ruleId` → `sha256:...`, só das regras citadas pelos cenários. */
    fingerprints: z.record(
      z.string().regex(DETECTION_RULE_ID_PATTERN),
      z.string().regex(RULE_FINGERPRINT_PATTERN),
    ),
  })
  .refine(
    (artifact) => new Set(artifact.scenarios.map((item) => item.id)).size === artifact.scenarios.length,
    {
      error: 'cenário repetido',
    },
  );
export type CatalogArtifact = z.infer<typeof catalogArtifactSchema>;

/** O artefato pronto: os cenários do catálogo e as fingerprints atuais das regras deles (só as que existem). */
export function catalogArtifactOf(
  scenarios: readonly DetectionScenario[],
  fingerprints: ReadonlyMap<string, string>,
): CatalogArtifact {
  const cited: Record<string, string> = {};
  for (const scenario of scenarios) {
    for (const rule of scenario.rules) {
      const fingerprint = fingerprints.get(rule);
      if (fingerprint !== undefined) cited[rule] = fingerprint;
    }
  }
  return catalogArtifactSchema.parse({ version: CATALOG_ARTIFACT_VERSION, scenarios, fingerprints: cited });
}
