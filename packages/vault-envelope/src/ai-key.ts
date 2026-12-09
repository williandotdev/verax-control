import { type EnvelopeKeySource, openEnvelopeWith, sealEnvelope } from './envelope.js';
import { CredentialVaultError } from './errors.js';
import type { EnvelopePublicKey } from './public-key.js';

/**
 * A chave da API da IA (a conversa nos casos de uso, docs/ARQUITETURA.md): o responsável a cadastra no console, o
 * cp-admin a cifra com a chave pública do cofre da IA (só cifra; não tem a privada) e o cp-worker, o único que chama a
 * IA, a decifra na hora de cada conversa. O rótulo amarra o envelope a este uso: um envelope de outra credencial
 * do plano de controle não abre aqui, nem este lá.
 */
const LABEL = 'verax-ai-key:v1:anthropic';

/** O formato da chave da API: o prefixo e o corpo em base64url, com folga para mudanças de tamanho. */
export const AI_API_KEY_PATTERN = /^sk-ant-[A-Za-z0-9_-]{20,250}$/;

export function aiKeyLabel(): Buffer {
  return Buffer.from(LABEL, 'utf8');
}

/** Cifra a chave conferida (`secret_invalid` fora do formato). */
export function sealAiKey(publicKey: EnvelopePublicKey, plaintext: string): string {
  if (!AI_API_KEY_PATTERN.test(plaintext)) throw new CredentialVaultError('secret_invalid');
  const bytes = Buffer.from(plaintext, 'utf8');
  return sealEnvelope(publicKey, aiKeyLabel(), bytes);
}

/** Decifra e confere a chave (`payload_invalid` quando o que abriu não tem o formato). */
export function openAiKey(keys: EnvelopeKeySource, ciphertext: string): string {
  const plaintext = openEnvelopeWith(keys, ciphertext, aiKeyLabel).toString('utf8');
  if (!AI_API_KEY_PATTERN.test(plaintext)) throw new CredentialVaultError('payload_invalid');
  return plaintext;
}
