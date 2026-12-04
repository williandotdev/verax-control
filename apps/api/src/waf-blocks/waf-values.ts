import type { WafEntryKind } from '@verax/shared';
import { type Cidr, cidrContains, formatIpv4, type Ip, parseCidr, parseIp } from '../weblogs/ip.js';

/**
 * Os valores das listas do WAF, normalizados para a comparação e a diferença entre leituras: o endereço ou a faixa na
 * forma canônica (IPv4 em decimal; IPv6 em minúsculas, com a maior sequência de zeros como `::`), e a impressão digital
 * de TLS como veio (JA4 e JA3 já são texto fixo).
 */

/** O IPv6 na forma do RFC 5952: minúsculas, sem zero à esquerda, a maior sequência (2 ou mais) de grupos zero vira `::`. */
export function formatIpv6(words: readonly number[]): string {
  const groups: number[] = [];
  for (const word of words) groups.push(word >>> 16, word & 0xffff);
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < groups.length;) {
    if (groups[i] !== 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < groups.length && groups[j] === 0) j += 1;
    if (j - i > bestLength && j - i >= 2) {
      bestStart = i;
      bestLength = j - i;
    }
    i = j;
  }
  const hex = (list: number[]) => list.map((group) => group.toString(16)).join(':');
  if (bestStart < 0) return hex(groups);
  return `${hex(groups.slice(0, bestStart))}::${hex(groups.slice(bestStart + bestLength))}`;
}

export function formatIp(ip: Ip): string {
  return ip.version === 4 ? formatIpv4(ip.words[0] ?? 0) : formatIpv6(ip.words);
}

/** Os bits de rede da palavra `index`, com o prefixo dado. */
function maskOf(prefix: number, index: number): number {
  const bits = Math.min(32, Math.max(0, prefix - index * 32));
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

/**
 * A faixa de um IP set na forma canônica (`203.0.113.7/32`, `2001:db8::/64`), ou null se não é uma faixa. Os bits de
 * máquina vão a zero (a AWS guarda a faixa como foi escrita, e `192.0.2.1/24` cobre a mesma rede que `192.0.2.0/24`).
 */
export function normalizeWafCidr(text: string): string | null {
  const trimmed = text.trim();
  const slash = trimmed.indexOf('/');
  if (slash < 0 || trimmed.length > 49) return null;
  const ip = parseIp(trimmed.slice(0, slash));
  const prefixText = trimmed.slice(slash + 1);
  if (ip === null || !/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (ip.version === 4 && trimmed.includes(':')) return null;
  if (prefix > (ip.version === 4 ? 32 : 128)) return null;
  const words = ip.words.map((word, i) => (word & maskOf(prefix, i)) >>> 0);
  return `${formatIp({ version: ip.version, words })}/${prefix}`;
}

/** O endereço único de uma faixa normalizada (`/32` ou `/128`), ou null. */
export function singleAddressOf(value: string): string | null {
  const cidr = parseCidr(value);
  if (cidr === null) return null;
  return cidr.prefix === (cidr.version === 4 ? 32 : 128) ? formatIp(cidr) : null;
}

/** O endereço do alerta como chave de lista (`203.0.113.7/32`), ou null se não é um endereço. */
export function hostCidrOf(text: string): string | null {
  const ip = parseIp(text.trim());
  if (ip === null) return null;
  return `${formatIp(ip)}/${ip.version === 4 ? 32 : 128}`;
}

/** JA4: `t13d1516h2_8daaf6152771_b186095e22b6` (36 caracteres). JA3: o MD5 em hexadecimal (32). */
const JA4 = /^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$/;
const JA3 = /^[0-9a-f]{32}$/;

/** A impressão digital normalizada (minúsculas), ou null se não tem o formato do tipo. */
export function normalizeFingerprint(kind: Exclude<WafEntryKind, 'ip'>, text: string): string | null {
  const value = text.trim().toLowerCase();
  return (kind === 'ja4' ? JA4 : JA3).test(value) ? value : null;
}

/** Se a faixa normalizada contém o endereço. */
export function valueContains(value: string, ip: Ip): boolean {
  const cidr: Cidr | null = parseCidr(value);
  return cidr !== null && cidrContains(cidr, ip);
}
