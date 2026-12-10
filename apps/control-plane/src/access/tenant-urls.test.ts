import { describe, expect, it } from 'vitest';
import {
  isPublicSubdomainAllowed,
  knownDnsLabels,
  tenantUrls,
  type KnownHostSettings,
} from './tenant-urls.js';

const DOMAINS: KnownHostSettings = {
  CLOUDFLARE_ZONE_NAME: 'veraxsistemas.com.br',
  PANEL_DOMAIN_SUFFIX: 'control.veraxsistemas.com.br',
  API_DOMAIN_PREFIX: 'api-',
};

describe('tenantUrls', () => {
  it('o painel e a API saem do rótulo público, no sufixo dos painéis e na zona', () => {
    expect(tenantUrls('k3m9q2xa', DOMAINS)).toEqual({
      panelUrl: 'https://k3m9q2xa.control.veraxsistemas.com.br',
      apiUrl: 'https://api-k3m9q2xa.veraxsistemas.com.br',
    });
  });
});

describe('knownDnsLabels e isPublicSubdomainAllowed', () => {
  const config: KnownHostSettings = {
    ...DOMAINS,
    ADMIN_CONSOLE_HOSTNAME: 'console.veraxsistemas.com.br',
    SSO_ISSUER: 'https://entrada.veraxsistemas.com.br',
    SITE_ORIGINS: ['https://www.veraxsistemas.com.br', 'https://site.example.com'],
    SITE_SUCCESS_URL: 'https://boas-vindas.veraxsistemas.com.br/obrigado',
    WORKER_URL: 'https://cp-worker-111111111111.southamerica-east1.run.app',
    FLEET_DEMO_ORIGIN: 'https://api-vitrine.veraxsistemas.com.br',
    FLEET_VERAX_SLUG: 'verax-interno',
  };

  it('os rótulos da própria Verax na configuração, sem o prefixo da API, e o slug do nó da Verax', () => {
    const labels = knownDnsLabels(config);
    for (const label of [
      'console',
      'entrada',
      'www',
      'boas-vindas',
      'control',
      'api-vitrine',
      'vitrine',
      'verax-interno',
    ]) {
      expect(labels.has(label)).toBe(true);
    }
    // Fora da zona (o site num domínio de terceiros, o worker no Cloud Run): nenhum rótulo.
    expect(labels.has('site')).toBe(false);
    expect(labels.has('cp-worker-111111111111')).toBe(false);
  });

  it('o endereço público precisa do formato, fora da lista reservada e dos rótulos conhecidos', () => {
    expect(isPublicSubdomainAllowed('k3m9q2xa', config)).toBe(true);
    expect(isPublicSubdomainAllowed('cliente-demo-a', config)).toBe(true);
    for (const label of ['admin', 'api', 'console', 'vitrine', 'verax-interno', 'Maiuscula', 'xn--abc', '']) {
      expect(isPublicSubdomainAllowed(label, config)).toBe(false);
    }
  });

  it('um endereço inválido na configuração é ignorado, não derruba a conferência', () => {
    expect(knownDnsLabels({ ...DOMAINS, SSO_ISSUER: 'não é URL' }).has('control')).toBe(true);
  });
});
