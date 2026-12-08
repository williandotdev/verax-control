import { z } from 'zod';
import { AWS_SOURCE_GLOBAL_REGION } from './aws-onboarding.js';
import { isAwsRegion } from './cloud-accounts.js';

/**
 * As regiões da leitura de uma conta AWS (a aba "Regiões" do painel, pedido do responsável de 08/12/2026): o cliente
 * tira da leitura uma região inteira e a devolve depois, como faz com uma fonte em "Fora da leitura". Com a região fora:
 * - nenhuma fonte dela é lida: as que estavam na leitura saem dela (revogadas, com o motivo `region_excluded`), e as
 *   outras não entram (nem pelo "Ler", nem pela leitura por padrão);
 * - a descoberta não a lê, e o nó não chama a AWS nela (a sondagem, o inventário, a postura, as conferências diárias e
 *   as regiões da trilha de todas as regiões lidas pelo Wazuh);
 * - a região volta inteira: as fontes que saíram com ela voltam à leitura a partir do dia da volta, sem histórico, e a
 *   descoberta lê a região de novo.
 *
 * O que vale para a conta inteira (`global`: as Web ACLs do CloudFront, o IAM, os buckets do cadastro) não tem região e
 * não sai por aqui. A escolha fica no banco do nó (`AwsRegionExclusion`), e não no `node.conf`. As rotas são próprias
 * (`…/aws/regions`): a resposta do onboarding (`awsOnboardingSchema`) não ganhou campo, e o painel de antes continua
 * lendo o nó novo.
 */

/** Regiões listadas por conta (a AWS tem menos de 40) e o teto de regiões fora da leitura de uma conta. */
export const AWS_MAX_ACCOUNT_REGIONS_LISTED = 64;
export const AWS_MAX_EXCLUDED_REGIONS = 64;

/** O motivo gravado na fonte que saiu da leitura junto com a região (`AWS_SOURCE_STATE_CODES`). */
export const AWS_REGION_EXCLUDED_STATE_CODE = 'region_excluded';

/** A região no caminho (`…/aws/regions/:region/exclude` e `/include`): uma região da AWS, nunca `global`. */
export const awsRegionParamSchema = z
  .string()
  .max(32)
  .refine((value) => value !== AWS_SOURCE_GLOBAL_REGION && isAwsRegion(value), {
    error: 'região AWS inválida',
  });

/**
 * Uma região da conta, como a aba a mostra:
 * - `read`: na leitura (false: fora dela, desde `excludedAt`);
 * - `sources`: as fontes que o nó conhece na região (em qualquer estado, fora as do cadastro, que não têm região);
 * - `readSources`: dessas, as que estão na leitura agora.
 */
export const awsAccountRegionSchema = z.strictObject({
  region: z.string().max(32),
  read: z.boolean(),
  excludedAt: z.iso.datetime().nullable(),
  sources: z.number().int().min(0),
  readSources: z.number().int().min(0),
});
export type AwsAccountRegion = z.infer<typeof awsAccountRegionSchema>;

/**
 * `GET /v1/cloud-accounts/:id/aws/regions` (e a resposta de `POST …/aws/regions/:region/exclude` e `/include`): as
 * regiões que o nó conhece da conta (as habilitadas que a última descoberta leu, as com recurso ou fonte, as do cadastro e
 * as fora da leitura), primeiro as com mais fontes.
 */
export const awsAccountRegionsSchema = z.strictObject({
  cloudAccountId: z.uuid(),
  regions: z.array(awsAccountRegionSchema).max(AWS_MAX_ACCOUNT_REGIONS_LISTED),
});
export type AwsAccountRegions = z.infer<typeof awsAccountRegionsSchema>;

/**
 * A fonte saiu da leitura junto com a região dela? Só a revogada com o motivo da região: a que alguém tirou sozinha
 * antes continua sendo dele, e não volta com a região.
 */
export function isAwsSourceRegionExcluded(source: { state: string; stateCode: string | null }): boolean {
  return source.state === 'revoked' && source.stateCode === AWS_REGION_EXCLUDED_STATE_CODE;
}
