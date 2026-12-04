import { z } from 'zod';

/**
 * Reputação do endereço IP de origem (03/12/2026, parte 2 da triagem mais certeira): listas públicas embutidas na versão do
 * nó, consultadas só em memória (nenhum endereço sai do nó). Calculada na leitura, a partir do IP do alerta.
 *
 * - `lists`: as listas em que o endereço aparece. `spamhaus_drop`: redes sequestradas ou de operadores criminosos (a DROP
 *   da Spamhaus, que desde abril de 2024 inclui a antiga EDROP). `tor_exit`: saída da rede Tor na data da tabela.
 * - `asn` e `org`: o sistema autônomo que anuncia o endereço e o nome da organização dona dele, como o registro publica.
 * - `network`: o tipo de rede, pelo ASN: nuvem ou hospedagem (`hosting`), provedor residencial (`residential`), operadora
 *   móvel (`mobile`) ou sem como dizer (`unknown`). É aproximado: um mesmo ASN pode ter os dois tipos.
 * - `sharedIpPossible`: residencial ou móvel; o endereço pode ser de muitas pessoas ao mesmo tempo (CGNAT), e bloqueá-lo
 *   pode atingir quem não tem nada com o ataque.
 * - `asOf`: a data da tabela (as listas mudam todo dia; a saída do Tor, de hora em hora).
 */

export const IP_REPUTATION_LISTS = ['spamhaus_drop', 'tor_exit'] as const;
export type IpReputationList = (typeof IP_REPUTATION_LISTS)[number];

export const IP_NETWORK_TYPES = ['hosting', 'residential', 'mobile', 'unknown'] as const;
export type IpNetworkType = (typeof IP_NETWORK_TYPES)[number];

/** O nome da operadora, até 128 bytes em UTF-8 (o gerador corta antes); até 128 caracteres basta para o contrato. */
export const MAX_IP_ORG_LENGTH = 128;

export const ipReputationSchema = z.strictObject({
  lists: z.array(z.enum(IP_REPUTATION_LISTS)).max(IP_REPUTATION_LISTS.length),
  asn: z.number().int().min(1).max(4_294_967_295).nullable(),
  org: z.string().min(1).max(MAX_IP_ORG_LENGTH).nullable(),
  network: z.enum(IP_NETWORK_TYPES),
  sharedIpPossible: z.boolean(),
  asOf: z.iso.datetime(),
});
export type IpReputation = z.infer<typeof ipReputationSchema>;
