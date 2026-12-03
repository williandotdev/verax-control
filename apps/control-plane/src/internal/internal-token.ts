import { createPrivateKey, createPublicKey, type KeyObject, sign, verify } from 'node:crypto';
import type { Clock } from '../common/clock.js';
import type { AppConfig } from '../common/config/config.module.js';
import type { Role } from '../common/config/env.schema.js';
import type { IdTokenSource } from '../status/id-token.js';
import {
  type CredentialHeader,
  decodeSegment,
  isBase64Url,
  MAX_CREDENTIAL_LENGTH,
} from './identity-token.js';

/**
 * A credencial interna do plano de controle fora da GCP (`CP_PLATFORM=aws`): no lugar do token de identidade do Google
 * (que o Cloud Run conferia na entrada do cp-worker), um JWT curto assinado com Ed25519 pela chave do próprio papel.
 *
 * - Cada papel tem a sua chave privada (`INTERNAL_TOKEN_PRIVATE_KEY`, só no contêiner dele) e uma identidade fixa
 *   (`INTERNAL_IDENTITIES`), que vai no `kid` e no `email` do token. O cp-worker conhece só as chaves públicas
 *   (`INTERNAL_PUBLIC_KEY_PUBLIC`, `_ADMIN` e `_WORKER`) e confere a assinatura com a chave da identidade declarada:
 *   um papel não assina pelo outro.
 * - A separação das rotas continua a de `worker-caller.ts`: a identidade do cp-public só vale onde valia a conta do
 *   cp-public, a do cp-admin onde valia a do console, e a do cp-worker (a fila de passos e o relógio, que rodam no
 *   próprio worker) onde valiam as tasks e o Scheduler.
 * - O token vale 5 minutos, para a audiência `WORKER_URL`, emissor `verax-cp-internal`; só no `Authorization`.
 *
 * As chaves vêm do ambiente em uma linha (o `env_file` do Docker não aceita quebra de linha): o DER em base64
 * (`openssl genpkey -algorithm ed25519 -outform DER | base64 -w0`; a pública, `openssl pkey -inform DER -pubout
 * -outform DER | base64 -w0`), ou o PEM com `\n` literais.
 */
export const INTERNAL_ISSUER = 'verax-cp-internal';

/** A identidade de cada papel nos tokens internos (não é um e-mail de verdade: só o rótulo conferido pela guarda). */
export const INTERNAL_IDENTITIES: Readonly<Record<Role, string>> = {
  public: 'cp-public@interno.verax',
  admin: 'cp-admin@interno.verax',
  worker: 'cp-worker@interno.verax',
};

/** Vida do token emitido. */
export const INTERNAL_TOKEN_TTL_SECONDS = 300;
/** O maior prazo aceito na verificação (vida mais folga de relógio). */
const MAX_LIFETIME_SECONDS = 600;
const CLOCK_SKEW_SECONDS = 60;

/** O texto da chave: PEM (com quebras de linha reais ou `\n` literais) ou o DER em base64 numa linha. */
function keyMaterial(value: string): { key: string | Buffer; format: 'pem' | 'der' } {
  const trimmed = value.trim();
  if (trimmed.startsWith('-----BEGIN')) return { key: trimmed.replaceAll('\\n', '\n'), format: 'pem' };
  return { key: Buffer.from(trimmed, 'base64'), format: 'der' };
}

/** A chave privada Ed25519 (PKCS #8). Fora do formato, `TypeError` sem citar o valor. */
export function parseEd25519PrivateKey(value: string): KeyObject {
  try {
    const { key, format } = keyMaterial(value);
    const parsed =
      format === 'pem' ? createPrivateKey(key) : createPrivateKey({ key, format: 'der', type: 'pkcs8' });
    if (parsed.asymmetricKeyType !== 'ed25519') throw new Error('tipo');
    return parsed;
  } catch {
    throw new TypeError('chave privada Ed25519 fora do formato (PKCS #8 em DER base64 ou PEM)');
  }
}

/** A chave pública Ed25519 (SPKI). Fora do formato, `TypeError` sem citar o valor. */
export function parseEd25519PublicKey(value: string): KeyObject {
  try {
    const { key, format } = keyMaterial(value);
    const parsed =
      format === 'pem' ? createPublicKey(key) : createPublicKey({ key, format: 'der', type: 'spki' });
    if (parsed.asymmetricKeyType !== 'ed25519') throw new Error('tipo');
    return parsed;
  } catch {
    throw new TypeError('chave pública Ed25519 fora do formato (SPKI em DER base64 ou PEM)');
  }
}

function normalizeAudience(value: string): string {
  return value.endsWith('/') ? value.slice(0, -1) : value;
}

function encodeSegment(value: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

/** Emite o token interno do papel, guardado por audiência até 1 minuto antes de vencer. */
export class InternalTokenSigner implements IdTokenSource {
  private readonly cache = new Map<string, { value: string; refreshAt: number }>();

  constructor(
    private readonly key: KeyObject,
    private readonly identity: string,
    private readonly clock: Clock,
  ) {}

  get(audience: string): Promise<string> {
    const nowMs = this.clock.now().getTime();
    const cached = this.cache.get(audience);
    if (cached !== undefined && cached.refreshAt > nowMs) return Promise.resolve(cached.value);
    const iat = Math.floor(nowMs / 1000);
    const exp = iat + INTERNAL_TOKEN_TTL_SECONDS;
    const header = encodeSegment({ alg: 'EdDSA', typ: 'JWT', kid: this.identity });
    const payload = encodeSegment({
      iss: INTERNAL_ISSUER,
      aud: normalizeAudience(audience),
      sub: this.identity,
      email: this.identity,
      email_verified: true,
      iat,
      exp,
    });
    const signature = sign(null, Buffer.from(`${header}.${payload}`, 'utf8'), this.key).toString('base64url');
    const value = `${header}.${payload}.${signature}`;
    this.cache.set(audience, { value, refreshAt: (exp - 60) * 1000 });
    return Promise.resolve(value);
  }
}

export type CallerVerificationFailure =
  'malformed' | 'signature_missing' | 'algorithm' | 'unknown_key' | 'keys_unavailable' | 'invalid' | 'claims';

/** O que a guarda das rotas internas usa da verificação: quem chamou, ou o motivo da recusa. */
export type CallerVerification =
  { ok: true; claims: { email: string } } | { ok: false; reason: CallerVerificationFailure };

/** O verificador da credencial das rotas internas: o do Google (Cloud Run) ou o interno (fora da GCP). */
export interface WorkerTokenVerifier {
  verify(header: CredentialHeader, value: string, audience: string): Promise<CallerVerification>;
}

export const WORKER_TOKEN_VERIFIER = Symbol('WORKER_TOKEN_VERIFIER');

/** Confere o token interno: assinatura Ed25519 com a chave da identidade do `kid`, emissor, audiência e prazo. */
export class InternalTokenVerifier implements WorkerTokenVerifier {
  constructor(
    private readonly keys: ReadonlyMap<string, KeyObject>,
    private readonly clock: Clock,
  ) {}

  verify(header: CredentialHeader, value: string, audience: string): Promise<CallerVerification> {
    return Promise.resolve(this.check(header, value, audience));
  }

  private check(header: CredentialHeader, value: string, audience: string): CallerVerification {
    // Fora do Cloud Run ninguém remove assinatura nem acrescenta cabeçalho: só o `Authorization`.
    if (header !== 'authorization' || value.length > MAX_CREDENTIAL_LENGTH)
      return { ok: false, reason: 'malformed' };
    const [scheme, jwt, ...rest] = value.split(' ');
    if (scheme?.toLowerCase() !== 'bearer' || jwt === undefined || rest.length > 0) {
      return { ok: false, reason: 'malformed' };
    }
    const parts = jwt.split('.');
    if (parts.length !== 3) return { ok: false, reason: 'signature_missing' };
    const [encodedHeader = '', encodedPayload = '', signature = ''] = parts;
    if (!isBase64Url(encodedHeader) || !isBase64Url(encodedPayload) || !isBase64Url(signature)) {
      return { ok: false, reason: 'malformed' };
    }
    const jose = decodeSegment(encodedHeader);
    const payload = decodeSegment(encodedPayload);
    if (jose === undefined || payload === undefined) return { ok: false, reason: 'malformed' };
    if (jose['alg'] !== 'EdDSA') return { ok: false, reason: 'algorithm' };
    const kid = jose['kid'];
    if (typeof kid !== 'string') return { ok: false, reason: 'malformed' };
    const key = this.keys.get(kid);
    if (key === undefined) return { ok: false, reason: 'unknown_key' };
    let valid: boolean;
    try {
      valid = verify(
        null,
        Buffer.from(`${encodedHeader}.${encodedPayload}`, 'utf8'),
        key,
        Buffer.from(signature, 'base64url'),
      );
    } catch {
      valid = false;
    }
    if (!valid) return { ok: false, reason: 'invalid' };
    const now = Math.floor(this.clock.now().getTime() / 1000);
    const { iss, aud, email, email_verified: verified, iat, exp } = payload;
    if (
      iss !== INTERNAL_ISSUER ||
      typeof aud !== 'string' ||
      normalizeAudience(aud) !== normalizeAudience(audience) ||
      email !== kid ||
      verified !== true ||
      typeof iat !== 'number' ||
      typeof exp !== 'number' ||
      !Number.isInteger(iat) ||
      !Number.isInteger(exp) ||
      exp <= now ||
      iat > now + CLOCK_SKEW_SECONDS ||
      exp - iat > MAX_LIFETIME_SECONDS
    ) {
      return { ok: false, reason: 'claims' };
    }
    return { ok: true, claims: { email: kid } };
  }
}

/** O assinador do papel deste processo (`CP_PLATFORM=aws`); sem a chave, erro de configuração. */
export function internalSignerFor(config: AppConfig, clock: Clock): InternalTokenSigner {
  if (config.INTERNAL_TOKEN_PRIVATE_KEY === undefined) {
    throw new Error('INTERNAL_TOKEN_PRIVATE_KEY é obrigatória com CP_PLATFORM=aws');
  }
  return new InternalTokenSigner(
    parseEd25519PrivateKey(config.INTERNAL_TOKEN_PRIVATE_KEY),
    INTERNAL_IDENTITIES[config.ROLE],
    clock,
  );
}

/**
 * A fonte do token para chamar o cp-worker: na AWS, o token interno do papel; na GCP, a de sempre (`gcp`, o servidor
 * de metadados do Cloud Run ou o `google-auth-library`).
 */
export function workerTokenSource(config: AppConfig, clock: Clock, gcp: () => IdTokenSource): IdTokenSource {
  return config.CP_PLATFORM === 'aws' ? internalSignerFor(config, clock) : gcp();
}

/** O verificador do cp-worker na AWS, com as três chaves públicas do ambiente. */
export function internalVerifierFor(config: AppConfig, clock: Clock): InternalTokenVerifier {
  const entries: [string, string | undefined][] = [
    [INTERNAL_IDENTITIES.public, config.INTERNAL_PUBLIC_KEY_PUBLIC],
    [INTERNAL_IDENTITIES.admin, config.INTERNAL_PUBLIC_KEY_ADMIN],
    [INTERNAL_IDENTITIES.worker, config.INTERNAL_PUBLIC_KEY_WORKER],
  ];
  const keys = new Map<string, KeyObject>();
  for (const [identity, value] of entries) {
    if (value === undefined) throw new Error('chaves públicas internas incompletas no cp-worker');
    keys.set(identity, parseEd25519PublicKey(value));
  }
  return new InternalTokenVerifier(keys, clock);
}
