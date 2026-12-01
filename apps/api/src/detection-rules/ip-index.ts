import { type Cidr, type Ip, parseCidr, parseIp } from '../weblogs/ip.js';

/** Os bits de rede da palavra `index` (32 bits), com o prefixo dado. */
function maskOf(prefix: number, index: number): number {
  const bits = Math.min(32, Math.max(0, prefix - index * 32));
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

/** A rede do endereço no prefixo, como chave de conjunto. */
function networkKey(words: readonly number[], prefix: number): string {
  return words.map((word, i) => ((word & maskOf(prefix, i)) >>> 0).toString(16)).join(':');
}

/**
 * Endereços e faixas para procurar um IP depressa (as listas de IOCs e as de isenção das regras por cliente, até 5 mil
 * valores cada): um conjunto de redes por tamanho de prefixo, e a busca olha só os prefixos que existem (em geral um ou
 * dois). Sem expressão regular e sem varrer a lista a cada linha do log.
 */
export class IpIndex {
  private readonly byPrefix = { 4: new Map<number, Set<string>>(), 6: new Map<number, Set<string>>() };
  private prefixes: Record<4 | 6, number[]> = { 4: [], 6: [] };
  private count = 0;

  /** Inclui o valor (`203.0.113.0/24`, `2001:db8::/32`); false se não é uma faixa. */
  add(text: string): boolean {
    const cidr: Cidr | null = parseCidr(text);
    if (cidr === null) return false;
    const sets = this.byPrefix[cidr.version];
    let set = sets.get(cidr.prefix);
    if (set === undefined) {
      set = new Set();
      sets.set(cidr.prefix, set);
      this.prefixes[cidr.version] = [...sets.keys()].sort((a, b) => b - a);
    }
    const key = networkKey(cidr.words, cidr.prefix);
    if (!set.has(key)) {
      set.add(key);
      this.count += 1;
    }
    return true;
  }

  get size(): number {
    return this.count;
  }

  has(ip: Ip): boolean {
    const sets = this.byPrefix[ip.version];
    for (const prefix of this.prefixes[ip.version]) {
      if (sets.get(prefix)?.has(networkKey(ip.words, prefix)) === true) return true;
    }
    return false;
  }

  /** O mesmo, com o endereço em texto; false se não é um endereço. */
  hasText(text: string): boolean {
    const ip = parseIp(text);
    return ip !== null && this.has(ip);
  }
}
