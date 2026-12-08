import type { WebSuspectOrigin } from '@verax/shared';
import { formatCount } from '@/lib/format';

/** A parte em porcentagem, sem dizer 100% do que não é tudo. */
function share(part: number, total: number): string {
  if (total <= 0 || part <= 0) return '0%';
  const value = Math.round((100 * part) / total);
  return part < total && value === 100 ? '99%' : `${value}%`;
}

/**
 * O que o WAF fez, sem afirmar o que não se sabe: o registro ambíguo (`ambiguous`) nunca conta como barrado, e a frase diz
 * quantos ficaram sem como saber.
 */
export function wafText(origin: Pick<WebSuspectOrigin, 'requests' | 'blocked' | 'ambiguous'>): string {
  const { requests, blocked, ambiguous } = origin;
  if (ambiguous > 0 && ambiguous >= requests) return 'sem como saber se o WAF barrou';
  const known =
    blocked === 0
      ? 'nenhuma barrada pelo WAF'
      : blocked === requests
        ? 'todas barradas pelo WAF'
        : `${formatCount(blocked)} barradas pelo WAF (${share(blocked, requests)})`;
  return ambiguous === 0 ? known : `${known}, ${formatCount(ambiguous)} sem como saber`;
}
