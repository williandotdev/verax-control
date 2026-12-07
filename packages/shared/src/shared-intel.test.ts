import { describe, expect, it } from 'vitest';
import { nodeSyncRequestSchema, nodeSyncResponseSchema } from './node-sync.js';
import {
  isSharedIntelCidr,
  isSharedIntelExcluded,
  isSharedIntelValue,
  nodeSyncSharedIntelRequestSchema,
  SHARED_INTEL_MAX_REPORTED,
  SHARED_INTEL_PUBLIC_KEYS,
  sharedIntelCidrsOverlap,
  sharedIntelEntrySchema,
  sharedIntelIpValue,
  sharedIntelListSchema,
  sharedIntelReportedSchema,
  sharedIntelSignedListSchema,
  sharedIntelStatusSchema,
} from './shared-intel.js';

// Dados fictícios: IPs das faixas de documentação (RFC 5737 e RFC 3849), ids gerados para o teste.
const VERSION = '01JF0000000000000000000001';

const reported = (overrides: Record<string, unknown> = {}) => ({
  kind: 'ip',
  value: '203.0.113.7/32',
  tools: ['nuclei'],
  firstSeen: '2026-12-01',
  lastSeen: '2026-12-03',
  ...overrides,
});

function request(capabilities: string[], sharedIntel?: unknown) {
  return {
    protocol: 1,
    sequence: 7,
    sentAt: '2026-12-04T12:00:00.000Z',
    capabilities,
    node: {
      commit: 'a'.repeat(40),
      platform: 'vm',
      mode: 'dedicated',
      tenantId: '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b',
      vaultKey: null,
      serviceAccountId: null,
      egressIps: ['198.51.100.20/32'],
      audience: 'https://conta.example.com/aws-reader',
      error: null,
    },
    sources: [],
    users: [],
    ...(sharedIntel !== undefined && { sharedIntel }),
  };
}

describe('inteligência compartilhada: endereços', () => {
  it('o indicador de um endereço: o IPv4 como /32, o IPv6 pela rede /64, o mapeado como IPv4', () => {
    expect(sharedIntelIpValue('203.0.113.7')).toBe('203.0.113.7/32');
    expect(sharedIntelIpValue(' 2001:DB8:1:2:3:4:5:6 ')).toBe('2001:db8:1:2::/64');
    expect(sharedIntelIpValue('2001:db8::1')).toBe('2001:db8::/64');
    expect(sharedIntelIpValue('::ffff:198.51.100.9')).toBe('198.51.100.9/32');
    expect(sharedIntelIpValue('203.0.113.0/24')).toBeNull();
    expect(sharedIntelIpValue('nada')).toBeNull();
  });

  it('o formato aceito: só o /32 do IPv4, o /64 do IPv6 e o JA4 em minúsculas', () => {
    expect(isSharedIntelValue('ip', '203.0.113.7/32')).toBe(true);
    expect(isSharedIntelValue('ip', '2001:db8:1:2::/64')).toBe(true);
    expect(isSharedIntelValue('ip', '203.0.113.0/24')).toBe(false);
    expect(isSharedIntelValue('ip', '2001:db8::/48')).toBe(false);
    expect(isSharedIntelValue('ip', '2001:db8::1/128')).toBe(false);
    expect(isSharedIntelValue('ip', '203.0.113.7')).toBe(false);
    expect(isSharedIntelValue('ja4', 't13d1516h2_8daaf6152771_02713d6af862')).toBe(true);
    expect(isSharedIntelValue('ja4', 'T13D1516H2_8DAAF6152771_02713D6AF862')).toBe(false);
  });

  it('as faixas que nunca acusam ninguém: privadas, CGNAT, reservadas e túneis compartilhados', () => {
    for (const value of [
      '10.1.2.3/32',
      '100.64.10.1/32',
      '100.127.255.255/32',
      '127.0.0.1/32',
      '169.254.1.1/32',
      '172.16.5.4/32',
      '192.168.0.1/32',
      '198.18.0.1/32',
      '224.0.0.1/32',
      '255.255.255.255/32',
      'fe80::/64',
      'fd00:1::/64',
      '2002:cb00:7107::/64',
      '2001:0:1::/64',
      '64:ff9b::/64',
    ]) {
      expect(isSharedIntelExcluded(value), value).toBe(true);
    }
    // A faixa de documentação fica de fora da exclusão (nunca circula; é a dos testes).
    for (const value of ['203.0.113.7/32', '198.51.100.9/32', '192.0.2.1/32', '2001:db8:1::/64']) {
      expect(isSharedIntelExcluded(value), value).toBe(false);
    }
    expect(isSharedIntelExcluded('100.128.0.1/32')).toBe(false);
  });

  it('a sobreposição de faixas, nos dois sentidos, sem misturar IPv4 e IPv6', () => {
    expect(sharedIntelCidrsOverlap('203.0.113.0/24', '203.0.113.7/32')).toBe(true);
    expect(sharedIntelCidrsOverlap('203.0.113.7/32', '203.0.113.0/24')).toBe(true);
    expect(sharedIntelCidrsOverlap('203.0.113.0/25', '203.0.113.200/32')).toBe(false);
    expect(sharedIntelCidrsOverlap('2001:db8::/32', '2001:db8:1:2::/64')).toBe(true);
    expect(sharedIntelCidrsOverlap('2001:db8:1:2::/64', '2001:db8:1:2::9/128')).toBe(true);
    expect(sharedIntelCidrsOverlap('0.0.0.0/0', '2001:db8::/64')).toBe(false);
    expect(isSharedIntelCidr('203.0.113.0/24')).toBe(true);
    expect(isSharedIntelCidr('203.0.113.0/33')).toBe(false);
    expect(isSharedIntelCidr('exemplo')).toBe(false);
  });
});

describe('inteligência compartilhada: contrato', () => {
  it('o indicador que o nó manda é só valor, ferramentas e dias; campo a mais recusa', () => {
    expect(sharedIntelReportedSchema.safeParse(reported()).success).toBe(true);
    expect(sharedIntelReportedSchema.safeParse(reported({ tenantId: 'x' })).success).toBe(false);
    expect(sharedIntelReportedSchema.safeParse(reported({ value: '203.0.113.0/24' })).success).toBe(false);
    expect(sharedIntelReportedSchema.safeParse(reported({ tools: ['curl'] })).success).toBe(false);
    expect(sharedIntelReportedSchema.safeParse(reported({ tools: ['nuclei', 'nuclei'] })).success).toBe(
      false,
    );
    expect(sharedIntelReportedSchema.safeParse(reported({ firstSeen: '2026-12-04' })).success).toBe(false);
    expect(sharedIntelReportedSchema.safeParse(reported({ lastSeen: '2026-12-03T10:00:00Z' })).success).toBe(
      false,
    );
  });

  it('a seção do pedido: sem repetição e até 300 indicadores', () => {
    expect(
      nodeSyncSharedIntelRequestSchema.safeParse({ listVersion: null, indicators: [reported()] }).success,
    ).toBe(true);
    expect(
      nodeSyncSharedIntelRequestSchema.safeParse({ listVersion: null, indicators: [reported(), reported()] })
        .success,
    ).toBe(false);
    const many = Array.from({ length: SHARED_INTEL_MAX_REPORTED + 1 }, (_, i) =>
      reported({ value: `203.0.${Math.floor(i / 250)}.${i % 250}/32` }),
    );
    expect(nodeSyncSharedIntelRequestSchema.safeParse({ listVersion: null, indicators: many }).success).toBe(
      false,
    );
    expect(
      nodeSyncSharedIntelRequestSchema.safeParse({ listVersion: 'nao-e-ulid', indicators: [] }).success,
    ).toBe(false);
  });

  it('o pedido do nó leva a seção só junto com a capacidade, e o contrário também', () => {
    const section = { listVersion: null, indicators: [reported()] };
    expect(nodeSyncRequestSchema.safeParse(request(['log_sources', 'shared_intel'], section)).success).toBe(
      true,
    );
    expect(nodeSyncRequestSchema.safeParse(request(['log_sources'], section)).success).toBe(false);
    expect(nodeSyncRequestSchema.safeParse(request(['log_sources', 'shared_intel'])).success).toBe(false);
    expect(nodeSyncRequestSchema.safeParse(request(['log_sources'])).success).toBe(true);
  });

  it('a resposta: ligada ou não, o pedido de contribuir e a lista assinada (ou null)', () => {
    const base = { protocol: 1, generation: 0, pollAfterSeconds: 300 };
    const signed = { keyId: 'k'.repeat(43), payload: 'eyJ9', signature: 's'.repeat(86) };
    const parses = (sharedIntel: unknown) =>
      nodeSyncResponseSchema.safeParse({ ...base, sharedIntel }).success;
    expect(sharedIntelSignedListSchema.safeParse(signed).success).toBe(true);
    expect(parses({ enabled: true, contribute: true, list: signed })).toBe(true);
    // O nó na VM do cliente: recebe a lista, não contribui.
    expect(parses({ enabled: true, contribute: false, list: signed })).toBe(true);
    expect(parses({ enabled: false, contribute: false, list: null })).toBe(true);
    // Desligada não pede nem manda lista.
    expect(parses({ enabled: false, contribute: true, list: null })).toBe(false);
    expect(parses({ enabled: false, contribute: false, list: signed })).toBe(false);
    expect(parses({ contribute: false, list: null })).toBe(false);
    expect(parses({ enabled: true, contribute: false, list: { ...signed, signature: 'curta' } })).toBe(false);
  });

  it('a lista publicada não diz de qual cliente veio: só quantos', () => {
    const entry = {
      kind: 'ip',
      value: '203.0.113.7/32',
      tools: [],
      customers: 2,
      firstSeen: '2026-12-01',
      lastSeen: '2026-12-03',
      expiresOn: '2027-01-02',
    };
    expect(sharedIntelEntrySchema.safeParse(entry).success).toBe(true);
    expect(sharedIntelEntrySchema.safeParse({ ...entry, customers: 0 }).success).toBe(false);
    expect(sharedIntelEntrySchema.safeParse({ ...entry, tenants: ['a'] }).success).toBe(false);
    const list = {
      format: 'verax-shared-intel-v1',
      version: VERSION,
      issuedAt: '2026-12-04T12:00:00.000Z',
      notAfter: '2026-12-11T12:00:00.000Z',
      entries: [entry],
    };
    expect(sharedIntelListSchema.safeParse(list).success).toBe(true);
    expect(sharedIntelListSchema.safeParse({ ...list, entries: [entry, entry] }).success).toBe(false);
    expect(sharedIntelListSchema.safeParse({ ...list, format: 'outro' }).success).toBe(false);
  });

  it('a situação do painel não leva indicador nenhum', () => {
    expect(
      sharedIntelStatusSchema.safeParse({ state: 'on', indicators: 3, updatedAt: null, contributing: false })
        .success,
    ).toBe(true);
    expect(
      sharedIntelStatusSchema.safeParse({
        state: 'on',
        indicators: 3,
        updatedAt: null,
        contributing: false,
        values: ['203.0.113.7/32'],
      }).success,
    ).toBe(false);
  });

  it('as chaves fixadas são só chaves públicas Ed25519 (o x em base64url)', () => {
    for (const key of SHARED_INTEL_PUBLIC_KEYS) expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
