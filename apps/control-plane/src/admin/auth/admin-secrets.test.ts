import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { pemFromEnv } from './admin-secrets.js';

describe('pemFromEnv (chave privada do ambiente em uma linha)', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const der = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');

  it('o PEM com \\n literais volta a ter as quebras de linha', () => {
    const oneLine = pem.trim().replaceAll('\n', '\\n');
    expect(oneLine).not.toContain('\n');
    const restored = pemFromEnv(oneLine);
    expect(restored).toBe(`${pem.trim()}\n`);
    expect(() => createPrivateKey(restored ?? '')).not.toThrow();
  });

  it('o DER em base64 vira o PEM que o node:crypto lê', () => {
    const restored = pemFromEnv(der);
    expect(
      createPrivateKey(restored ?? '')
        .export({ format: 'der', type: 'pkcs8' })
        .toString('base64'),
    ).toBe(der);
  });

  it('vazio ou ausente é o cofre vazio', () => {
    expect(pemFromEnv(undefined)).toBeUndefined();
    expect(pemFromEnv('  ')).toBeUndefined();
  });
});
