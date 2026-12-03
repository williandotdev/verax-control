import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { FakeClock } from '../../test/support/fake-clock.js';
import type { AppConfig } from '../common/config/config.module.js';
import { loadConfig } from '../common/config/load-config.js';
import {
  INTERNAL_IDENTITIES,
  InternalTokenSigner,
  InternalTokenVerifier,
  internalVerifierFor,
  parseEd25519PrivateKey,
  parseEd25519PublicKey,
} from './internal-token.js';
import { allowedCallers, callerIdentities } from './worker-caller.js';

const AUDIENCE = 'http://cp-worker:8080';

function pair(): { privateKey: KeyObject; publicKey: KeyObject; privateB64: string; publicB64: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    publicKey,
    privateB64: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    publicB64: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

const admin = pair();
const publicRole = pair();
const worker = pair();

function verifier(clock: FakeClock): InternalTokenVerifier {
  return new InternalTokenVerifier(
    new Map([
      [INTERNAL_IDENTITIES.admin, admin.publicKey],
      [INTERNAL_IDENTITIES.public, publicRole.publicKey],
      [INTERNAL_IDENTITIES.worker, worker.publicKey],
    ]),
    clock,
  );
}

function forge(header: object, payload: object, key = admin.privateKey): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign(null, Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
}

describe('token interno (CP_PLATFORM=aws)', () => {
  it('o token assinado pelo papel confere como a identidade dele', async () => {
    const clock = new FakeClock();
    const token = await new InternalTokenSigner(admin.privateKey, INTERNAL_IDENTITIES.admin, clock).get(
      AUDIENCE,
    );
    expect(await verifier(clock).verify('authorization', `Bearer ${token}`, AUDIENCE)).toEqual({
      ok: true,
      claims: { email: INTERNAL_IDENTITIES.admin },
    });
  });

  it('o mesmo token é reaproveitado até perto de vencer', async () => {
    const clock = new FakeClock();
    const signer = new InternalTokenSigner(admin.privateKey, INTERNAL_IDENTITIES.admin, clock);
    const first = await signer.get(AUDIENCE);
    expect(await signer.get(AUDIENCE)).toBe(first);
    clock.advance(5 * 60_000);
    expect(await signer.get(AUDIENCE)).not.toBe(first);
  });

  it('um papel não assina pelo outro: a chave do cp-public com o kid do cp-admin é recusada', async () => {
    const clock = new FakeClock();
    const token = await new InternalTokenSigner(publicRole.privateKey, INTERNAL_IDENTITIES.admin, clock).get(
      AUDIENCE,
    );
    expect(await verifier(clock).verify('authorization', `Bearer ${token}`, AUDIENCE)).toEqual({
      ok: false,
      reason: 'invalid',
    });
  });

  it('recusa vencido, outra audiência, outro cabeçalho, identidade desconhecida e algoritmo diferente', async () => {
    const clock = new FakeClock();
    const v = verifier(clock);
    const token = await new InternalTokenSigner(admin.privateKey, INTERNAL_IDENTITIES.admin, clock).get(
      AUDIENCE,
    );
    expect(await v.verify('authorization', `Bearer ${token}`, 'http://outro:8080')).toMatchObject({
      reason: 'claims',
    });
    expect(await v.verify('x-serverless-authorization', `Bearer ${token}`, AUDIENCE)).toMatchObject({
      reason: 'malformed',
    });
    const stranger = await new InternalTokenSigner(admin.privateKey, 'responsavel@verax.example', clock).get(
      AUDIENCE,
    );
    expect(await v.verify('authorization', `Bearer ${stranger}`, AUDIENCE)).toMatchObject({
      reason: 'unknown_key',
    });
    const now = Math.floor(clock.now().getTime() / 1000);
    const claims = {
      iss: 'verax-cp-internal',
      aud: AUDIENCE,
      email: INTERNAL_IDENTITIES.admin,
      email_verified: true,
      iat: now,
      exp: now + 300,
    };
    const kid = INTERNAL_IDENTITIES.admin;
    expect(
      await v.verify('authorization', `Bearer ${forge({ alg: 'RS256', kid }, claims)}`, AUDIENCE),
    ).toMatchObject({ reason: 'algorithm' });
    expect(
      await v.verify(
        'authorization',
        `Bearer ${forge({ alg: 'EdDSA', kid }, { ...claims, exp: now + 3600 })}`,
        AUDIENCE,
      ),
    ).toMatchObject({ reason: 'claims' });
    expect(
      await v.verify(
        'authorization',
        `Bearer ${forge({ alg: 'EdDSA', kid }, { ...claims, email: 'outro@verax.example' })}`,
        AUDIENCE,
      ),
    ).toMatchObject({ reason: 'claims' });
    const [h, p] = token.split('.');
    expect(await v.verify('authorization', `Bearer ${h}.${p}`, AUDIENCE)).toMatchObject({
      reason: 'signature_missing',
    });
    clock.advance(301_000);
    expect(await v.verify('authorization', `Bearer ${token}`, AUDIENCE)).toMatchObject({ reason: 'claims' });
  });

  it('lê as chaves em DER base64 e em PEM com \\n literais, e recusa outra coisa sem citar o valor', () => {
    expect(parseEd25519PrivateKey(admin.privateB64).asymmetricKeyType).toBe('ed25519');
    const pem = (admin.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string).replaceAll('\n', '\\n');
    expect(parseEd25519PrivateKey(pem).asymmetricKeyType).toBe('ed25519');
    expect(parseEd25519PublicKey(admin.publicB64).asymmetricKeyType).toBe('ed25519');
    expect(() => parseEd25519PublicKey(admin.privateB64)).toThrow(/fora do formato/);
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    expect(() =>
      parseEd25519PrivateKey(rsa.export({ format: 'der', type: 'pkcs8' }).toString('base64')),
    ).toThrow(/fora do formato/);
  });
});

describe('quem chama o cp-worker na AWS', () => {
  const env = {
    ROLE: 'worker',
    NODE_ENV: 'production',
    CP_PLATFORM: 'aws',
    DATABASE_URL: 'postgresql://cp:senha-de-teste@postgres:5432/cp',
    WORKER_URL: AUDIENCE,
    INTERNAL_TOKEN_PRIVATE_KEY: worker.privateB64,
    INTERNAL_PUBLIC_KEY_PUBLIC: publicRole.publicB64,
    INTERNAL_PUBLIC_KEY_ADMIN: admin.publicB64,
    INTERNAL_PUBLIC_KEY_WORKER: worker.publicB64,
    OWNER_PRINCIPALS: 'responsavel@verax.example',
    // A conta do console da GCP, se sobrar no ambiente, não vale na AWS.
    ADMIN_SA_EMAIL: 'cp-admin@projeto-demo.iam.gserviceaccount.com',
  };

  it('cada grupo aceita só a identidade interna do papel certo', () => {
    const config: AppConfig = loadConfig(env, () => undefined);
    expect(callerIdentities(config).admin).toBe(INTERNAL_IDENTITIES.admin);
    expect([...allowedCallers(config, ['console'])]).toEqual([INTERNAL_IDENTITIES.admin]);
    expect([...allowedCallers(config, ['public'])]).toEqual([INTERNAL_IDENTITIES.public]);
    expect([...allowedCallers(config, ['tasks'])]).toEqual([
      INTERNAL_IDENTITIES.worker,
      'responsavel@verax.example',
    ]);
    expect([...allowedCallers(config, ['cell-push'])]).toEqual([]);
  });

  it('o verificador sai das três chaves públicas do ambiente', async () => {
    const config: AppConfig = loadConfig(env, () => undefined);
    const clock = new FakeClock();
    const token = await new InternalTokenSigner(publicRole.privateKey, INTERNAL_IDENTITIES.public, clock).get(
      AUDIENCE,
    );
    expect(
      await internalVerifierFor(config, clock).verify('authorization', `Bearer ${token}`, AUDIENCE),
    ).toEqual({ ok: true, claims: { email: INTERNAL_IDENTITIES.public } });
  });
});
