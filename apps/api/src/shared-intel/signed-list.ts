import { verify } from 'node:crypto';
import {
  SHARED_INTEL_PUBLIC_KEYS,
  type SharedIntelList,
  sharedIntelListSchema,
  sharedIntelSignedListSchema,
} from '@verax/shared';
import { ed25519PublicKey, ssoKeyId } from '../common/config/sso.js';

/**
 * A lista da inteligência compartilhada como o nó a aceita: assinada por uma chave fixada no código
 * (`SHARED_INTEL_PUBLIC_KEYS`, nunca baixada), no formato do contrato e dentro da validade (`notAfter`). Conferida ao
 * chegar (para não trocar uma lista boa por uma ruim) e de novo a cada leitura do banco.
 */

export type SharedIntelRefusal = 'invalid' | 'untrusted_key' | 'bad_signature' | 'expired';

export type OpenedList = { ok: true; list: SharedIntelList } | { ok: false; reason: SharedIntelRefusal };

/** As chaves em que o nó confia, pela impressão digital (o `keyId` da lista). Chave fora do formato fica de fora. */
function trustedByKeyId(keys: readonly string[]): Map<string, string> {
  const byId = new Map<string, string>();
  for (const x of keys) if (ed25519PublicKey(x) !== undefined) byId.set(ssoKeyId(x), x);
  return byId;
}

/** Abre a lista: contrato, chave fixada, assinatura dos bytes do conteúdo e validade. Nunca lança. */
export function openSharedIntelList(
  signed: unknown,
  now: Date,
  trustedKeys: readonly string[] = SHARED_INTEL_PUBLIC_KEYS,
): OpenedList {
  const parsed = sharedIntelSignedListSchema.safeParse(signed);
  if (!parsed.success) return { ok: false, reason: 'invalid' };
  const x = trustedByKeyId(trustedKeys).get(parsed.data.keyId);
  const key = x === undefined ? undefined : ed25519PublicKey(x);
  if (key === undefined) return { ok: false, reason: 'untrusted_key' };
  const { payload, signature } = parsed.data;
  let valid: boolean;
  try {
    valid = verify(null, Buffer.from(payload, 'ascii'), key, Buffer.from(signature, 'base64url'));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: 'bad_signature' };
  let json: unknown;
  try {
    json = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, reason: 'invalid' };
  }
  const list = sharedIntelListSchema.safeParse(json);
  if (!list.success) return { ok: false, reason: 'invalid' };
  if (Date.parse(list.data.notAfter) <= now.getTime()) return { ok: false, reason: 'expired' };
  return { ok: true, list: list.data };
}
