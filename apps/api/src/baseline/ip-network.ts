/**
 * A rede (ASN) de um IP, da reputação de IP offline (parte 2 de 3 da triagem mais certeira,
 * `reputation/ip-reputation.ts#lookupIpNetwork`). Esta parte não depende dela: a função chega por injeção, e sem ela o tipo
 * `login_asn` da linha de base simplesmente não roda.
 */
export interface IpNetwork {
  asn: number;
  org: string | null;
  network: 'hosting' | 'residential' | 'mobile' | 'unknown';
}

/** A rede do IP, ou null quando a base não o conhece. Pode lançar: quem chama ignora a falha. */
export type IpNetworkLookup = (ip: string) => IpNetwork | null;

/**
 * A que o `FindingStore` usa quando não recebe outra (`FindingStoreOptions.ipNetwork`). **Para ligar** com a reputação de IP:
 * `export const defaultIpNetwork: IpNetworkLookup | undefined = lookupIpNetwork;` (com o import dela).
 */
export const defaultIpNetwork: IpNetworkLookup | undefined = undefined;
