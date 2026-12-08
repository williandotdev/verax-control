import { isAwsRegion } from '@verax/shared';
import type { Prisma } from '../../generated/prisma/client.js';

/**
 * A regra das regiões fora da leitura de uma conta AWS (a aba "Regiões"; `packages/shared/src/aws-regions.ts`), num
 * ponto só: quem chama a AWS por região pergunta aqui que regiões pode ler, em vez de repetir a regra.
 *
 * - **O que é por região** (a descoberta, a sondagem de uma fonte, o inventário e a postura, as conferências diárias da
 *   conexão e as regiões da trilha de todas as regiões que o Wazuh lê): a lista sai de `readRegionsOf`, e a região fora
 *   da leitura nem é chamada.
 * - **O que é por fonte** (os coletores do CloudTrail, do GuardDuty, do Security Hub, do Inspector, do Access Analyzer,
 *   do WAF, do ALB e dos grupos de logs): segue a autorização da fonte, como sempre. Tirar a região revoga as fontes dela
 *   que estavam na leitura (`cloud-accounts/aws-regions.service.ts`), e nenhuma outra entra enquanto ela está fora (o
 *   "Ler" e o "Tentar de novo" recusam, e a descoberta não a lê). Assim nenhum coletor precisa saber das regiões.
 * - **O que é da conta inteira** (`global`: as Web ACLs do CloudFront, o IAM, os buckets do cadastro) não tem região, e
 *   não sai por aqui. A entrada no papel (o STS) usa a primeira região lida do cadastro.
 */

/** O que a conta seleciona junto para a regra: as regiões fora da leitura dela. */
export const REGION_EXCLUSIONS_SELECT = {
  awsRegionExclusions: { select: { region: true }, orderBy: { region: 'asc' } },
} as const satisfies Prisma.CloudAccountSelect;

/** A conta com as regiões fora da leitura (`REGION_EXCLUSIONS_SELECT`). */
export interface WithRegionExclusions {
  awsRegionExclusions: readonly { region: string }[];
}

/** As regiões fora da leitura da conta. */
export function excludedRegionsOf(account: WithRegionExclusions): ReadonlySet<string> {
  return new Set(account.awsRegionExclusions.map((row) => row.region));
}

/** As regiões da lista que o nó lê, na mesma ordem: sem as fora da leitura. */
export function readRegions(regions: readonly string[], excluded: ReadonlySet<string>): string[] {
  return excluded.size === 0 ? [...regions] : regions.filter((region) => !excluded.has(region));
}

/**
 * As regiões monitoradas da conta (as do cadastro) que o nó lê, na ordem do cadastro. A primeira válida é a de partida:
 * a da entrada no papel e das chamadas sem região.
 */
export function readRegionsOf(account: { regions: readonly string[] } & WithRegionExclusions): string[] {
  return readRegions(account.regions, excludedRegionsOf(account));
}

/** A região de partida da conta: a primeira região lida do cadastro; sem nenhuma, `fallback`. */
export function homeRegionOf(
  account: { regions: readonly string[] } & WithRegionExclusions,
  fallback: string,
): string {
  return readRegionsOf(account).find(isAwsRegion) ?? fallback;
}

/** As regiões fora da leitura de uma conta, lidas agora (pelo cliente dado: o escopo da sessão ou o do worker). */
export async function loadExcludedRegions(
  db: Prisma.TransactionClient,
  cloudAccountId: string,
): Promise<ReadonlySet<string>> {
  const rows = await db.awsRegionExclusion.findMany({
    where: { cloudAccountId },
    select: { region: true },
  });
  return new Set(rows.map((row) => row.region));
}
