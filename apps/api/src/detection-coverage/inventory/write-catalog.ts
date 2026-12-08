import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { CATALOG_ARTIFACT_FILE } from '../catalog-artifact.js';
import { buildCatalogArtifact } from './catalog-build.js';

/**
 * Grava o catálogo da Cobertura de detecção na versão (UC-6), ao lado do módulo que o lê:
 * `dist/detection-coverage/catalog.json`. Roda no `build` da API, depois do `nest build` (no CI e na imagem). Precisa do
 * repositório (`detections/catalog/`, as regras do Wazuh e o compose dele): a imagem copia só isso para o estágio de build.
 */
function main(): void {
  const artifact = buildCatalogArtifact();
  const target = new URL(`../${CATALOG_ARTIFACT_FILE}`, import.meta.url);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, ao lado do módulo compilado
  writeFileSync(target, `${JSON.stringify(artifact)}\n`);
  process.stdout.write(
    `catálogo: ${artifact.scenarios.length} cenários, ${Object.keys(artifact.fingerprints).length} regras\n`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
