import { isSharedIntelExcluded } from '@verax/shared';
import { isLikelySharedIp, lookupIpNetwork } from '../reputation/ip-reputation.js';

/**
 * As redes que a inteligência compartilhada nunca acusa, do lado do nó (que tem a tabela de ASN embutida,
 * `reputation/`), além das faixas reservadas do contrato (`isSharedIntelExcluded`), que o plano de controle também tira:
 *
 * - **os grandes provedores de nuvem e CDN** (`SHARED_INTEL_CLOUD_ASNS`): o endereço passa de um cliente deles para outro
 *   em minutos, e é de lá que vêm os serviços legítimos (webhooks, CDNs, retransmissão privada): acusar um endereço deles
 *   atinge quem não tem nada com o ataque. As hospedagens menores (VPS), onde quem ataca aluga máquina, continuam;
 * - **as redes de operadora móvel e residencial** (`isLikelySharedIp`): possível CGNAT, um endereço para muitas pessoas.
 *
 * Vale nas duas pontas: o nó não manda esses indicadores, e o nó que recebe a lista também não os usa (a tabela dele pode
 * ser de outra versão). Sem a tabela de ASN, só as faixas reservadas.
 */

/** Os sistemas autônomos dos grandes provedores de nuvem e CDN (os principais de cada um). */
export const SHARED_INTEL_CLOUD_ASNS: ReadonlyMap<number, string> = new Map([
  [16509, 'Amazon (AWS)'],
  [14618, 'Amazon (AWS)'],
  [15169, 'Google'],
  [396982, 'Google Cloud'],
  [8075, 'Microsoft'],
  [13335, 'Cloudflare'],
  [20940, 'Akamai'],
  [16625, 'Akamai'],
  [54113, 'Fastly'],
  [31898, 'Oracle Cloud'],
  [45102, 'Alibaba Cloud'],
]);

/** O endereço (texto, sem prefixo) de um indicador `ip` (`203.0.113.7/32` ou `2001:db8:1:2::/64`). */
export function indicatorAddress(value: string): string {
  return value.slice(0, value.indexOf('/'));
}

/** O indicador de endereço fica de fora: faixa reservada, grande nuvem ou CDN, ou rede possivelmente compartilhada. */
export function isExcludedOnNode(value: string): boolean {
  if (isSharedIntelExcluded(value)) return true;
  const ip = indicatorAddress(value);
  const asn = lookupIpNetwork(ip)?.asn;
  if (asn !== undefined && SHARED_INTEL_CLOUD_ASNS.has(asn)) return true;
  return isLikelySharedIp(ip);
}
