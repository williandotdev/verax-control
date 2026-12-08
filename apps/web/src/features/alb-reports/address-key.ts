import type { WebAddressWindow } from '@verax/shared';

/**
 * O endereço na forma das contagens do balanceador (a chave do motor, `weblogs/ip.ts`): o IPv4 como veio, e o IPv6 no /64,
 * com os grupos em hexadecimal minúsculo sem zeros à esquerda e os grupos nulos do fim cortados (`2001:db8:0:1::/64`).
 * Null para o que não é endereço.
 */
export function addressKeyOf(ip: string): string | null {
  const text = ip.trim().toLowerCase();
  if (!text.includes(':')) return ipv4Bytes(text) === null ? null : text;
  if (text.endsWith('/64')) return addressKeyOf(text.slice(0, -3).replace(/::$/, '::0'));
  const groups = ipv6Groups(text);
  if (groups === null) return null;
  const head = groups.slice(0, 4);
  while (head.length > 0 && head.at(-1) === 0) head.pop();
  return `${head.map((group) => group.toString(16)).join(':')}::/64`;
}

/** Os 4 bytes de um IPv4 em decimal, sem zero à esquerda; null fora do formato. */
function ipv4Bytes(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const bytes = parts.map((part) =>
    /^\d{1,3}$/.test(part) && String(Number(part)) === part ? Number(part) : NaN,
  );
  return bytes.every((byte) => byte <= 255) ? bytes : null;
}

/** Os 8 grupos de um IPv6 (com `::` e um IPv4 no fim), ou null. */
function ipv6Groups(text: string): number[] | null {
  if (!text.includes(':') || !/^[0-9a-f:.]+$/.test(text)) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === '') return [];
    const out: number[] = [];
    const pieces = part.split(':');
    for (const [index, piece] of pieces.entries()) {
      if (piece.includes('.')) {
        const bytes = index === pieces.length - 1 ? ipv4Bytes(piece) : null;
        if (bytes === null) return null;
        out.push(((bytes[0] ?? 0) << 8) | (bytes[1] ?? 0), ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0));
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
      out.push(parseInt(piece, 16));
    }
    return out;
  };
  const left = parse(halves[0] ?? '');
  const right = halves.length === 2 ? parse(halves[1] ?? '') : [];
  if (left === null || right === null) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export const ALB_WINDOW_LABELS: Readonly<Record<WebAddressWindow, { short: string; text: string }>> = {
  '24h': { short: '24 horas', text: 'nas últimas 24 horas' },
  '7d': { short: '7 dias', text: 'nos últimos 7 dias' },
  '30d': { short: '30 dias', text: 'nos últimos 30 dias' },
};
