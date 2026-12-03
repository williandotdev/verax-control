import { loadSecretManagerApi, type SecretManagerApi } from '../../access/bootstrap-secrets.js';

/**
 * O cofre do login do console no Secret Manager do projeto do plano de controle (`ADMIN_SECRETS_PROJECT_ID`), lido pela
 * API na versão `latest`: `cp-admin-totp-key`, a chave mestra (`admin-crypto.ts`), `cp-admin-sso-signing-key`, a chave
 * de assinatura da entrada única no SIEM, e `cp-admin-turnstile-key`, a chave secreta do Turnstile do login. Não é montado como variável: o
 * serviço sobe com o cofre vazio (o login responde 503 até o responsável gravar). Lido uma vez e guardado na memória do
 * processo.
 *
 * Quem lê: o cp-admin, com a identidade dele (`secretAccessor` só neste segredo, secrets.tf), e o cadastro pela linha
 * de comando (`cli/cadastro-responsavel.ts`), com as credenciais de dono do projeto de quem o roda. O antigo
 * `cp-admin-setup-token` (o token da tela de cadastro, que não existe mais) não é lido por ninguém.
 *
 * O conteúdo nunca vai a log nem a erro: uma falha da API vira só `undefined` ou `SecretUnavailableError`.
 */
export const TOTP_KEY_VAULT = 'cp-admin-totp-key';

/**
 * A chave privada que assina os tokens da entrada única no SIEM (`admin/sso/`): Ed25519, em PEM (PKCS #8). Lida só pelo
 * cp-admin, pela API, como a chave do console; a parte pública sai em `GET /sso/jwks` e fica fixada no nó da célula.
 */
export const SSO_SIGNING_KEY_VAULT = 'cp-admin-sso-signing-key';

/**
 * A chave secreta do Cloudflare Turnstile do login do console (`turnstile.ts`): a do widget cuja chave do site está em
 * `ADMIN_TURNSTILE_SITE_KEY`. Lida só pelo cp-admin, pela API, e só com o Turnstile ligado; vai no corpo do POST ao
 * siteverify e a mais nenhum lugar.
 */
export const TURNSTILE_KEY_VAULT = 'cp-admin-turnstile-key';

export const ADMIN_SECRETS = Symbol('ADMIN_SECRETS');

export interface AdminSecretSource {
  /** O conteúdo do cofre da chave mestra; `undefined` sem versão habilitada. */
  totpKey(): Promise<string | undefined>;
  /** O PEM da chave de assinatura da entrada única; `undefined` sem versão habilitada. */
  ssoSigningKey(): Promise<string | undefined>;
  /** A chave secreta do Turnstile do login; `undefined` sem versão habilitada. */
  turnstileSecretKey(): Promise<string | undefined>;
}

/** A API do Secret Manager falhou (rede, permissão): o console responde 503, sem detalhe. */
export class SecretUnavailableError extends Error {
  constructor() {
    super('cofre do console indisponível');
    this.name = 'SecretUnavailableError';
  }
}

const GRPC_NOT_FOUND = 5;
const GRPC_FAILED_PRECONDITION = 9;

function grpcCode(error: unknown): unknown {
  return typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined;
}

function asText(payload: Uint8Array | string | null | undefined): string | undefined {
  if (payload === null || payload === undefined) return undefined;
  const text = typeof payload === 'string' ? payload : Buffer.from(payload).toString('utf8');
  // Uma quebra de linha no fim (o `echo` de quem gravou) não faz parte do valor.
  const trimmed = text.replace(/\r?\n$/, '');
  return trimmed === '' ? undefined : trimmed;
}

export class SecretManagerAdminSecrets implements AdminSecretSource {
  private api: Promise<SecretManagerApi> | undefined;

  constructor(
    private readonly projectId: string,
    private readonly load: () => Promise<SecretManagerApi> = loadSecretManagerApi,
  ) {}

  totpKey(): Promise<string | undefined> {
    return this.read(TOTP_KEY_VAULT);
  }

  ssoSigningKey(): Promise<string | undefined> {
    return this.read(SSO_SIGNING_KEY_VAULT);
  }

  turnstileSecretKey(): Promise<string | undefined> {
    return this.read(TURNSTILE_KEY_VAULT);
  }

  private async read(secretId: string): Promise<string | undefined> {
    this.api ??= this.load();
    let api: SecretManagerApi;
    try {
      api = await this.api;
    } catch {
      this.api = undefined;
      throw new SecretUnavailableError();
    }
    try {
      return asText(await api.accessLatest(`projects/${this.projectId}/secrets/${secretId}`));
    } catch (error) {
      const code = grpcCode(error);
      // Sem versão nenhuma, ou a última desativada ou destruída: o cofre está "vazio".
      if (code === GRPC_NOT_FOUND || code === GRPC_FAILED_PRECONDITION) return undefined;
      throw new SecretUnavailableError();
    }
  }
}

/**
 * O PEM de uma chave privada vinda do ambiente em uma linha: o PEM com `\n` literais, ou o DER (PKCS #8) em base64,
 * embrulhado aqui no PEM que o consumidor espera. Valor vazio, `undefined`.
 */
export function pemFromEnv(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (trimmed === undefined || trimmed === '') return undefined;
  if (trimmed.startsWith('-----BEGIN')) return `${trimmed.replaceAll('\\n', '\n')}\n`;
  const body = Buffer.from(trimmed, 'base64').toString('base64');
  const lines = body.match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join('\n')}\n-----END PRIVATE KEY-----\n`;
}

/**
 * Os cofres do console fora da GCP (`CP_PLATFORM=aws`): os mesmos três valores, do ambiente do cp-admin
 * (`ADMIN_TOTP_KEY`, `ADMIN_SSO_SIGNING_KEY` e `ADMIN_TURNSTILE_SECRET_KEY`, gravados no SSM e entregues pelo
 * `env_file` do contêiner). Variável ausente é o cofre vazio, com o mesmo efeito do Secret Manager sem versão.
 */
export class EnvAdminSecrets implements AdminSecretSource {
  constructor(
    private readonly values: {
      ADMIN_TOTP_KEY?: string | undefined;
      ADMIN_SSO_SIGNING_KEY?: string | undefined;
      ADMIN_TURNSTILE_SECRET_KEY?: string | undefined;
    },
  ) {}

  totpKey(): Promise<string | undefined> {
    return Promise.resolve(asText(this.values.ADMIN_TOTP_KEY));
  }

  ssoSigningKey(): Promise<string | undefined> {
    return Promise.resolve(pemFromEnv(this.values.ADMIN_SSO_SIGNING_KEY));
  }

  turnstileSecretKey(): Promise<string | undefined> {
    return Promise.resolve(asText(this.values.ADMIN_TURNSTILE_SECRET_KEY));
  }
}
