import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';
import type { SharedIntelEntry, SharedIntelList, SharedIntelSignedList } from '@verax/shared';
import { ssoKeyId } from '../../src/common/config/sso.js';

/**
 * A inteligência compartilhada nos testes: a chave de assinatura gerada no teste (nenhuma chave fica no repositório) e a
 * lista assinada como o plano de controle a monta. IPs das faixas de documentação (RFC 5737 e RFC 3849).
 */

export interface TestSigningKey {
  privateKey: KeyObject;
  /** O `x` da chave pública, como o nó a fixa. */
  x: string;
}

export function testSigningKey(): TestSigningKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, x: String(publicKey.export({ format: 'jwk' }).x) };
}

export function sharedEntry(value: string, overrides: Partial<SharedIntelEntry> = {}): SharedIntelEntry {
  return {
    kind: 'ip',
    value,
    tools: [],
    customers: 2,
    firstSeen: '2026-12-01',
    lastSeen: '2026-12-03',
    expiresOn: '2099-01-01',
    ...overrides,
  };
}

/** A lista assinada (o padrão: um indicador visto em dois clientes, publicada agora e válida por 7 dias). */
export function signedList(
  key: TestSigningKey,
  list: Partial<SharedIntelList> = {},
  now = new Date(),
): SharedIntelSignedList {
  const content: SharedIntelList = {
    format: 'verax-shared-intel-v1',
    version: '01JF0000000000000000000001',
    issuedAt: new Date(now.getTime() - 60_000).toISOString(),
    notAfter: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString(),
    entries: [sharedEntry('203.0.113.7/32')],
    ...list,
  };
  const payload = Buffer.from(JSON.stringify(content), 'utf8').toString('base64url');
  return {
    keyId: ssoKeyId(key.x),
    payload,
    signature: sign(null, Buffer.from(payload, 'ascii'), key.privateKey).toString('base64url'),
  };
}
