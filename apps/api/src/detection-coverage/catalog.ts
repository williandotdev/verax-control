import { existsSync, readFileSync } from 'node:fs';
import { Injectable, Logger } from '@nestjs/common';
import { effectiveScenarioState } from '@verax/shared';
import { errorKind } from '../common/logger/error-kind.js';
import { CATALOG_ARTIFACT_FILE, type CatalogArtifact, catalogArtifactSchema } from './catalog-artifact.js';
import type { CatalogScenario } from './coverage.js';

/** O catálogo carregado: os cenários com o estado efetivo, ou indisponível (a versão veio sem ele). */
export interface LoadedCatalog {
  available: boolean;
  scenarios: readonly CatalogScenario[];
}

const UNAVAILABLE: LoadedCatalog = { available: false, scenarios: [] };

/** Os cenários do artefato com o estado efetivo, pela fingerprint de cada regra na versão. */
export function catalogFromArtifact(artifact: CatalogArtifact): LoadedCatalog {
  const fingerprints = new Map(Object.entries(artifact.fingerprints));
  return {
    available: true,
    scenarios: artifact.scenarios.map((scenario) => ({
      scenario,
      effective: effectiveScenarioState(scenario, fingerprints),
    })),
  };
}

/**
 * O catálogo da Cobertura de detecção embutido na versão (UC-6): o `catalog.json` ao lado deste módulo, gravado no build
 * (`inventory/write-catalog.ts`). Lido uma vez por processo. Sem o arquivo:
 * - em produção, o catálogo fica indisponível (a tela diz isso) e nada vem do disco do nó;
 * - fora de produção (o `nest start` e os testes, que não passam pelo build), é montado do repositório, pelo mesmo código
 *   do build, carregado só nesse caso (o `typescript` dele é dependência de desenvolvimento).
 */
@Injectable()
export class DetectionCatalog {
  private readonly logger = new Logger(DetectionCatalog.name);
  private loaded: Promise<LoadedCatalog> | undefined;

  load(): Promise<LoadedCatalog> {
    this.loaded ??= this.read().catch((error: unknown) => {
      // Só o tipo do erro: o catálogo é público, mas a mensagem pode trazer caminho do disco.
      this.logger.error(`catálogo da cobertura indisponível (${errorKind(error)})`);
      return UNAVAILABLE;
    });
    return this.loaded;
  }

  /** O arquivo do catálogo na versão, ao lado deste módulo (o teste aponta outro). */
  protected artifactUrl(): URL {
    return new URL(`./${CATALOG_ARTIFACT_FILE}`, import.meta.url);
  }

  private async read(): Promise<LoadedCatalog> {
    const path = this.artifactUrl();
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, ao lado deste módulo
    if (existsSync(path)) {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- idem
      const artifact = catalogArtifactSchema.parse(JSON.parse(readFileSync(path, 'utf8')));
      return catalogFromArtifact(artifact);
    }
    if (process.env['NODE_ENV'] === 'production') {
      this.logger.warn('catálogo da cobertura ausente na versão');
      return UNAVAILABLE;
    }
    const { buildCatalogArtifact } = await import('./inventory/catalog-build.js');
    return catalogFromArtifact(buildCatalogArtifact());
  }
}
