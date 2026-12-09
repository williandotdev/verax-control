import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  AI_API_KEY_PATTERN,
  CredentialVaultError,
  type EnvelopeKeySource,
  type EnvelopePublicKey,
  openAiKey,
  sealAiKey,
  sealEnvelope,
} from './index.js';

// Chaves geradas na hora: nenhum valor real no repositório.
const pair = generateKeyPairSync('rsa', { modulusLength: 3072 });
const publicKey: EnvelopePublicKey = { version: 1, key: pair.publicKey };
const keys: EnvelopeKeySource = { privateKey: (version) => (version === 1 ? pair.privateKey : undefined) };
const fakeKey = () => `sk-ant-api99-${randomBytes(40).toString('base64url')}`;

function codeOf(action: () => unknown): string {
  try {
    action();
  } catch (error) {
    if (error instanceof CredentialVaultError) return error.code;
    throw error;
  }
  return 'ok';
}

describe('chave da API da IA no cofre', () => {
  it('cifra e decifra com o rótulo próprio', () => {
    const apiKey = fakeKey();
    expect(AI_API_KEY_PATTERN.test(apiKey)).toBe(true);
    const sealed = sealAiKey(publicKey, apiKey);
    expect(sealed).not.toContain(apiKey);
    expect(openAiKey(keys, sealed)).toBe(apiKey);
  });

  it('recusa uma chave fora do formato antes de cifrar', () => {
    expect(codeOf(() => sealAiKey(publicKey, 'nao-e-chave'))).toBe('secret_invalid');
  });

  it('não abre um envelope cifrado com outro rótulo', () => {
    const other = sealEnvelope(publicKey, Buffer.from('outro-uso'), Buffer.from(fakeKey()));
    expect(codeOf(() => openAiKey(keys, other))).toBe('decrypt_failed');
  });

  it('não abre sem a versão da chave privada', () => {
    const sealed = sealAiKey({ version: 2, key: pair.publicKey }, fakeKey());
    expect(codeOf(() => openAiKey(keys, sealed))).toBe('key_version_missing');
  });
});
