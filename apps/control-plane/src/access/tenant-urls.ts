import type { AppConfig } from '../common/config/config.module.js';
import { isReservableSlug } from '../tenants/tenant.schema.js';

export type TenantDomainSettings = Pick<
  AppConfig,
  'PANEL_DOMAIN_SUFFIX' | 'API_DOMAIN_PREFIX' | 'CLOUDFLARE_ZONE_NAME'
>;

/**
 * Os endereços de um cliente, derivados do rótulo público (plano §4c, passo 1): o painel em
 * `https://<rótulo>.<PANEL_DOMAIN_SUFFIX>` e a API em `https://<API_DOMAIN_PREFIX><rótulo>.<CLOUDFLARE_ZONE_NAME>`. Os
 * mesmos que o painel de build único deriva do próprio endereço (CP-08). O rótulo é o do endereço público
 * (`publicSubdomainOf(tenant)`), nunca o slug direto: os dois só coincidem no cliente sem `publicSubdomain`.
 */
export function tenantUrls(
  label: string,
  domains: TenantDomainSettings,
): { panelUrl: string; apiUrl: string } {
  return {
    panelUrl: `https://${label}.${domains.PANEL_DOMAIN_SUFFIX}`,
    apiUrl: `https://${domains.API_DOMAIN_PREFIX}${label}.${domains.CLOUDFLARE_ZONE_NAME}`,
  };
}

/** Os endereços da própria Verax que o plano de controle conhece pela configuração. */
export type KnownHostSettings = TenantDomainSettings &
  Partial<
    Pick<
      AppConfig,
      | 'ADMIN_CONSOLE_HOSTNAME'
      | 'SSO_ISSUER'
      | 'SITE_ORIGINS'
      | 'SITE_SUCCESS_URL'
      | 'SITE_CANCEL_URL'
      | 'STRIPE_PORTAL_LOGIN_URL'
      | 'WORKER_URL'
      | 'FLEET_DEMO_ORIGIN'
      | 'FLEET_VERAX_SLUG'
    >
  >;

function hostOf(url: string | undefined): string | undefined {
  if (url === undefined) return undefined;
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

/**
 * Os rótulos de DNS que o plano de controle conhece e que nenhum cliente recebe como endereço público, além da lista
 * reservada (`RESERVED_SLUGS`): o rótulo logo abaixo da zona ou do sufixo dos painéis de cada endereço da Verax na
 * configuração (o console, o site, o worker, a demonstração, o retorno da Stripe), também sem o prefixo da API quando o
 * tem (`api-<rótulo>` ocuparia o endereço da API de um cliente), o rótulo do próprio sufixo dos painéis (`control`) e o
 * slug do nó da Verax na frota.
 */
export function knownDnsLabels(config: KnownHostSettings): Set<string> {
  const zone = config.CLOUDFLARE_ZONE_NAME.toLowerCase();
  const suffixes = [config.PANEL_DOMAIN_SUFFIX.toLowerCase(), zone];
  const hosts = [
    config.ADMIN_CONSOLE_HOSTNAME?.toLowerCase(),
    config.PANEL_DOMAIN_SUFFIX.toLowerCase(),
    ...[
      config.SSO_ISSUER,
      ...(config.SITE_ORIGINS ?? []),
      config.SITE_SUCCESS_URL,
      config.SITE_CANCEL_URL,
      config.STRIPE_PORTAL_LOGIN_URL,
      config.WORKER_URL,
      config.FLEET_DEMO_ORIGIN,
    ].map(hostOf),
  ].filter((host): host is string => host !== undefined);
  const labels = new Set<string>();
  for (const host of hosts) {
    for (const suffix of suffixes) {
      if (!host.endsWith(`.${suffix}`)) continue;
      const label = host
        .slice(0, -(suffix.length + 1))
        .split('.')
        .at(-1);
      if (label === undefined || label === '') continue;
      labels.add(label);
      const prefix = config.API_DOMAIN_PREFIX;
      if (prefix !== '' && label.startsWith(prefix)) labels.add(label.slice(prefix.length));
    }
  }
  if (config.FLEET_VERAX_SLUG !== undefined) labels.add(config.FLEET_VERAX_SLUG);
  return labels;
}

/**
 * O rótulo pode ser o endereço público de um cliente: no formato do subdomínio, fora da lista reservada e fora dos
 * rótulos que o plano de controle conhece (`knownDnsLabels`). Não confere o registro (quem chama confere, ou a
 * transação recusa).
 */
export function isPublicSubdomainAllowed(label: string, config: KnownHostSettings): boolean {
  return isReservableSlug(label) && !knownDnsLabels(config).has(label);
}
