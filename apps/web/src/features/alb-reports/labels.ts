import type { WebAddress, WebAddressClass, WebAddressCounts } from '@verax/shared';

/** As famílias de user agent (`weblogs/user-agent.ts`), com o nome que a tela mostra; as ferramentas ficam com o nome delas. */
const AGENT_LABELS: Readonly<Record<string, string>> = {
  chrome: 'Chrome',
  firefox: 'Firefox',
  safari: 'Safari',
  edge: 'Edge',
  googlebot: 'Googlebot',
  bingbot: 'Bingbot',
  curl: 'curl',
  wget: 'Wget',
  python: 'Python',
  go: 'Go',
  okhttp: 'OkHttp',
  java: 'Java',
  node: 'Node.js',
  php: 'PHP',
  postman: 'Postman',
  other_bot: 'Outro robô',
  empty: 'Sem user agent',
  other: 'Outro',
};

export const agentLabel = (family: string): string => AGENT_LABELS[family] ?? family;

export const ADDRESS_CLASS_LABELS: Readonly<Record<WebAddressClass, string>> = {
  direct: 'Direto',
  private: 'Rede interna',
  unverified: 'Não verificado',
};

/** A análise numa palavra, para a tabela e o CSV. */
export function analysisText(address: Pick<WebAddress, 'analysis' | 'trusted'>): string {
  const { analysis } = address;
  if (analysis.state === 'skipped') {
    return analysis.skip === 'trusted' ? 'Fonte confiável' : 'Pode ser CDN';
  }
  return analysis.state === 'outlier' ? 'Fora do padrão' : 'Normal';
}

/** "Sem erro" (2xx, 3xx e o resto), 4xx e 5xx: somam as requisições. */
export function statusShares(counts: Pick<WebAddressCounts, 'requests' | 'status'>) {
  const { s4xx, s5xx } = counts.status;
  return { ok: Math.max(0, counts.requests - s4xx - s5xx), s4xx, s5xx };
}
