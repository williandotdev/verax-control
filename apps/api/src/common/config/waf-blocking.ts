import { WAF_BLOCK_DEFAULT_MAX_ENTRIES, WAF_BLOCK_MAX_ENTRIES_LIMIT } from '@verax/shared';
import { z } from 'zod';
import { parseCidr } from '../../weblogs/ip.js';

/**
 * Bloqueio de IP no WAF com aprovação, na API e no worker (o interruptor do nó; o do cliente fica no banco). O recurso
 * nasce desligado (`WAF_BLOCKING=false`): o nó gerenciado não recebe configuração depois de instalado, e quem liga é a
 * linha do `node.conf`. A API e o worker do mesmo nó têm de ter os mesmos valores.
 *
 * - `WAF_BLOCK_MAX_ENTRIES`: o teto de entradas nas listas da Verax por conta (bem abaixo dos 10.000 da AWS).
 * - `WAF_BLOCK_NEVER`: faixas que nunca são bloqueadas, separadas por vírgula. Nenhuma fixa no código: a Verax põe no
 *   `node.conf` os IPs públicos dos próprios nós e do plano de controle, e o que mais o cliente pedir (health checks) (somam às liberações do cliente, às listas "não bloquear", às faixas de CDN e às
 *   fontes confiáveis, que são lidas sempre).
 */
export const wafBlockingEnvShape = {
  WAF_BLOCKING: z
    .enum(['true', 'false'], { error: 'use true ou false' })
    .default('false')
    .transform((value) => value === 'true'),
  WAF_BLOCK_MAX_ENTRIES: z.coerce
    .number()
    .int()
    .min(1)
    .max(WAF_BLOCK_MAX_ENTRIES_LIMIT)
    .default(WAF_BLOCK_DEFAULT_MAX_ENTRIES),
  WAF_BLOCK_NEVER: z
    .string()
    .max(4000)
    .default('')
    .transform((value, context) => {
      const items = value
        .split(',')
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
      for (const item of items) {
        if (parseCidr(item) === null) {
          context.addIssue({
            code: 'custom',
            message: 'faixa CIDR fora do formato (192.0.2.10/32, 2001:db8::/32)',
          });
          return z.NEVER;
        }
      }
      return items;
    }),
};

export interface WafBlockingConfig {
  WAF_BLOCKING: boolean;
  WAF_BLOCK_MAX_ENTRIES: number;
  WAF_BLOCK_NEVER: readonly string[];
}
