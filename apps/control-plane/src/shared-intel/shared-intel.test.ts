import { generateKeyPairSync, verify } from 'node:crypto';
import { sharedIntelListSchema, type SharedIntelReported } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import {
  aggregateSharedIntel,
  sharedIntelKeyId,
  sharedIntelListOf,
  sharedIntelPublicX,
  signSharedIntelList,
} from './shared-intel.js';

// Dados fictícios: IPs das faixas de documentação (RFC 5737 e RFC 3849).
const NOW = new Date('2026-12-04T12:00:00.000Z');

const indicator = (value: string, overrides: Partial<SharedIntelReported> = {}): SharedIntelReported => ({
  kind: 'ip',
  value,
  tools: [],
  firstSeen: '2026-12-01',
  lastSeen: '2026-12-03',
  ...overrides,
});

describe('inteligência compartilhada: juntar o que os nós mandaram', () => {
  it('conta cada cliente uma vez, junta os dias e ordena as ferramentas pelas mais citadas', () => {
    const { entries, counts } = aggregateSharedIntel(
      [
        {
          indicators: [
            indicator('203.0.113.7/32', { tools: ['nuclei', 'sqlmap'], firstSeen: '2026-11-20' }),
            indicator('198.51.100.9/32'),
          ],
        },
        { indicators: [indicator('203.0.113.7/32', { tools: ['sqlmap'], lastSeen: '2026-12-04' })] },
        // O mesmo nó mandando duas vezes o mesmo indicador conta uma.
        { indicators: [indicator('2001:db8:1:2::/64'), indicator('2001:db8:1:2::/64')] },
      ],
      { now: NOW, excluded: [] },
    );
    expect(entries).toEqual([
      {
        kind: 'ip',
        value: '203.0.113.7/32',
        tools: ['sqlmap', 'nuclei'],
        customers: 2,
        firstSeen: '2026-11-20',
        lastSeen: '2026-12-04',
        expiresOn: '2027-01-03',
      },
      {
        kind: 'ip',
        value: '198.51.100.9/32',
        tools: [],
        customers: 1,
        firstSeen: '2026-12-01',
        lastSeen: '2026-12-03',
        expiresOn: '2027-01-02',
      },
      {
        kind: 'ip',
        value: '2001:db8:1:2::/64',
        tools: [],
        customers: 1,
        firstSeen: '2026-12-01',
        lastSeen: '2026-12-03',
        expiresOn: '2027-01-02',
      },
    ]);
    expect(counts).toEqual({ expired: 0, future: 0, reserved: 0, verax: 0, overflow: 0 });
  });

  it('tira o vencido, o do futuro, as faixas reservadas e os endereços da Verax e da permissão', () => {
    const { entries, counts } = aggregateSharedIntel(
      [
        {
          indicators: [
            indicator('203.0.113.1/32', { firstSeen: '2026-10-01', lastSeen: '2026-11-01' }),
            indicator('203.0.113.2/32', { lastSeen: '2026-12-09' }),
            indicator('100.64.1.2/32'),
            indicator('10.0.0.5/32'),
            indicator('198.51.100.20/32'),
            indicator('192.0.2.0/32'),
            indicator('203.0.113.99/32'),
          ],
        },
      ],
      // O IP de saída de um nó (/32) e uma faixa da lista de permissão.
      { now: NOW, excluded: ['198.51.100.20/32', '192.0.2.0/24'] },
    );
    expect(entries.map((entry) => entry.value)).toEqual(['203.0.113.99/32']);
    expect(counts).toEqual({ expired: 1, future: 1, reserved: 2, verax: 2, overflow: 0 });
  });

  it('com mais de 1.000, ficam os confirmados por mais clientes e os mais recentes', () => {
    const many = Array.from({ length: 1001 }, (_, i) =>
      indicator(`203.0.${Math.floor(i / 250)}.${i % 250}/32`, {
        lastSeen: i === 0 ? '2026-12-01' : '2026-12-03',
      }),
    );
    const { entries, counts } = aggregateSharedIntel(
      [
        { indicators: many.slice(0, 300) },
        { indicators: many.slice(300, 600) },
        { indicators: many.slice(600) },
      ],
      { now: NOW, excluded: [] },
    );
    expect(entries).toHaveLength(1000);
    expect(counts.overflow).toBe(1);
    // O mais velho saiu.
    expect(entries.some((entry) => entry.value === '203.0.0.0/32')).toBe(false);
  });
});

describe('inteligência compartilhada: assinatura', () => {
  it('assina os bytes do conteúdo com Ed25519; a impressão digital é a da chave pública', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const list = sharedIntelListOf(
      '01JF0000000000000000000001',
      [
        {
          kind: 'ip',
          value: '203.0.113.7/32',
          tools: [],
          customers: 1,
          firstSeen: '2026-12-01',
          lastSeen: '2026-12-03',
          expiresOn: '2027-01-02',
        },
      ],
      NOW,
    );
    expect(list.notAfter).toBe('2026-12-11T12:00:00.000Z');
    const signed = signSharedIntelList(privateKey, list);
    const x = sharedIntelPublicX(publicKey);
    expect(sharedIntelPublicX(privateKey)).toBe(x);
    expect(signed.keyId).toBe(sharedIntelKeyId(x));
    expect(
      verify(
        null,
        Buffer.from(signed.payload, 'ascii'),
        publicKey,
        Buffer.from(signed.signature, 'base64url'),
      ),
    ).toBe(true);
    const decoded: unknown = JSON.parse(Buffer.from(signed.payload, 'base64url').toString('utf8'));
    expect(sharedIntelListSchema.parse(decoded)).toEqual(list);
    // Outro conteúdo, outra assinatura.
    const tampered = Buffer.from(JSON.stringify({ ...list, entries: [] })).toString('base64url');
    expect(
      verify(null, Buffer.from(tampered, 'ascii'), publicKey, Buffer.from(signed.signature, 'base64url')),
    ).toBe(false);
  });
});
