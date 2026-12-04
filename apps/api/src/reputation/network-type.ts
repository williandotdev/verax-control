import type { IpNetworkType } from '@verax/shared';

/**
 * O tipo de rede de um sistema autônomo (ASN): nuvem ou hospedagem, provedor residencial, operadora móvel ou sem como dizer.
 * Nenhuma base pública com licença que permita embutir classifica os ASNs, então a regra é nossa e aproximada:
 *
 * 1. a lista curta abaixo, dos ASNs mais comuns em ataque e em acesso legítimo (nuvens, hospedagens, operadoras do Brasil e
 *    de fora), conferida à mão;
 * 2. sem ela, palavras do nome da organização: hospedagem (`hosting`, `cloud`, `datacenter`, `vps`, `server`...) antes de
 *    móvel (`mobile`, `wireless`, `celular`...) antes de residencial (`telecom`, `fibra`, `broadband`, `provedor`...);
 * 3. sem nada disso, `unknown`.
 *
 * Um ASN de operadora costuma ter os dois tipos (fixo e móvel): fica como residencial, e os dois querem dizer o mesmo para a
 * triagem (o endereço pode ser compartilhado). Serve para contexto e para não bloquear CGNAT; não serve para acusar.
 */

const HOSTING_ASNS: readonly (readonly [owner: string, asns: readonly number[]])[] = [
  ['Amazon (AWS)', [16509, 14618, 8987]],
  ['Google e Google Cloud', [15169, 396982, 19527]],
  ['Microsoft (Azure)', [8075, 8068, 8069, 12076]],
  ['Oracle Cloud', [31898]],
  ['DigitalOcean', [14061]],
  ['OVH', [16276]],
  ['Hetzner', [24940, 213230]],
  ['Linode (Akamai)', [63949]],
  ['Vultr (Choopa)', [20473]],
  ['Contabo', [51167]],
  ['Scaleway', [12876]],
  ['Leaseweb', [60781, 28753, 16265]],
  ['M247', [9009]],
  ['Alibaba Cloud', [45102, 37963]],
  ['Tencent Cloud', [132203]],
  ['Cloudflare', [13335]],
  ['Akamai', [20940, 16625]],
  ['Fastly', [54113]],
  ['ColoCrossing', [36352]],
  ['FranTech (BuyVM)', [53667]],
  ['Unified Layer', [46606]],
  ['GoDaddy', [26496]],
  ['Namecheap', [22612]],
  ['Clouvider', [62240]],
  ['Datacamp (CDN77)', [212238, 60068]],
  ['IP Volume', [202425]],
  ['WorldStream', [49981]],
  ['QuadraNet', [8100]],
  ['xTom', [3214]],
  ['Latitude.sh (Maxihost)', [262287]],
  ['Locaweb', [27715]],
];

const MOBILE_ASNS: readonly (readonly [owner: string, asns: readonly number[]])[] = [
  ['TIM (Brasil)', [26615]],
  ['T-Mobile (EUA)', [21928]],
  ['Verizon Wireless (EUA)', [22394, 6167]],
  ['AT&T Mobility (EUA)', [20057]],
  ['Bharti Airtel (móvel, Índia)', [45609]],
  ['Reliance Jio (Índia)', [55836]],
];

const RESIDENTIAL_ASNS: readonly (readonly [owner: string, asns: readonly number[]])[] = [
  ['Claro (NET) (Brasil)', [28573]],
  ['Vivo (Telefônica Brasil e GVT)', [26599, 27699, 18881]],
  ['Oi (Brasil)', [7738, 8167]],
  ['Algar Telecom (Brasil)', [16735]],
  ['Comcast (EUA)', [7922]],
  ['Charter (Spectrum) (EUA)', [20115, 11427, 10796, 11351, 12271, 20001]],
  ['Cox (EUA)', [22773]],
  ['Deutsche Telekom (Alemanha)', [3320]],
  ['Orange (França)', [3215]],
  ['Free (França)', [12322]],
  ['Bouygues Telecom (França)', [5410]],
  ['BT (Reino Unido)', [2856]],
  ['Virgin Media (Reino Unido)', [5089]],
  ['Telefónica (Espanha)', [3352]],
];

const KNOWN: ReadonlyMap<number, IpNetworkType> = new Map<number, IpNetworkType>([
  ...HOSTING_ASNS.flatMap(([, asns]) => asns.map((asn) => [asn, 'hosting'] as const)),
  ...MOBILE_ASNS.flatMap(([, asns]) => asns.map((asn) => [asn, 'mobile'] as const)),
  ...RESIDENTIAL_ASNS.flatMap(([, asns]) => asns.map((asn) => [asn, 'residential'] as const)),
]);

// Palavras inteiras, sobre o nome em minúsculas e sem acento.
const HOSTING_WORDS =
  /\b(hosting|hoster|host|webhost|datacenter|datacentre|data center|data centre|colocation|colo|cloud|vps|vds|servers?|dedicated|hospedagem)\b/;
const MOBILE_WORDS = /\b(mobile|mobil|movil|movel|wireless|cellular|celular|mobility|gsm|lte)\b/;
const RESIDENTIAL_WORDS =
  /\b(telecom|telecomunicacoes|telecomunicaciones|telecommunications?|broadband|cable|cabo|fibra|fiber|fibre|dsl|provedor|internet|comunicacoes|residential)\b/;

/** O nome em minúsculas, sem acento. */
function fold(org: string): string {
  return org.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
}

/** O tipo de rede do ASN, pela lista curta e, sem ela, pelo nome da organização. */
export function networkTypeOf(asn: number, org: string | null): IpNetworkType {
  const known = KNOWN.get(asn);
  if (known !== undefined) return known;
  if (org === null) return 'unknown';
  const name = fold(org);
  if (HOSTING_WORDS.test(name)) return 'hosting';
  if (MOBILE_WORDS.test(name)) return 'mobile';
  if (RESIDENTIAL_WORDS.test(name)) return 'residential';
  return 'unknown';
}

/** Residencial e móvel: o endereço pode ser de muitas pessoas ao mesmo tempo (CGNAT). */
export function isSharedNetwork(network: IpNetworkType): boolean {
  return network === 'residential' || network === 'mobile';
}
