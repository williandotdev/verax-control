import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import {
  type EnvelopeKeySource,
  type EnvelopePublicKey,
  isVaultRsaKey,
  openAiKey,
  sealAiKey,
} from '@verax/vault-envelope';

/**
 * O cofre da chave da API da IA: um par RSA só deste uso. A pública fica no cp-admin (`AI_KEY_VAULT_PUBLIC_KEY`), que
 * cifra a chave cadastrada no console e nunca a lê de volta; a privada fica no cp-worker (`AI_KEY_VAULT_PRIVATE_KEY`),
 * o único papel que chama a IA. O cp-public não tem nenhuma das duas.
 */
export const AI_KEY_VAULT_VERSION = 1;

function pemBody(value: string): string | undefined {
  const trimmed = value.trim();
  if (trimmed === '') return undefined;
  return trimmed.startsWith('-----BEGIN') ? `${trimmed.replaceAll('\\n', '\n')}\n` : undefined;
}

/** A pública: PEM (numa linha, com `\n`) ou o DER SPKI em base64. `undefined` quando ausente ou inválida. */
export function aiVaultPublicKey(value: string | undefined): EnvelopePublicKey | undefined {
  if (value === undefined) return undefined;
  let key: KeyObject;
  try {
    const pem = pemBody(value);
    key =
      pem === undefined
        ? createPublicKey({ key: Buffer.from(value.trim(), 'base64'), format: 'der', type: 'spki' })
        : createPublicKey({ key: pem, format: 'pem' });
  } catch {
    return undefined;
  }
  const publicKey = { version: AI_KEY_VAULT_VERSION, key };
  return isVaultRsaKey(key, 'public') ? publicKey : undefined;
}

/** A privada: PEM (numa linha, com `\n`) ou o DER PKCS#8 em base64. `undefined` quando ausente ou inválida. */
export function aiVaultKeys(value: string | undefined): EnvelopeKeySource | undefined {
  if (value === undefined) return undefined;
  let key: KeyObject;
  try {
    const pem = pemBody(value);
    key =
      pem === undefined
        ? createPrivateKey({ key: Buffer.from(value.trim(), 'base64'), format: 'der', type: 'pkcs8' })
        : createPrivateKey({ key: pem, format: 'pem' });
  } catch {
    return undefined;
  }
  if (!isVaultRsaKey(key, 'private')) return undefined;
  return { privateKey: (version) => (version === AI_KEY_VAULT_VERSION ? key : undefined) };
}

export { openAiKey, sealAiKey };
