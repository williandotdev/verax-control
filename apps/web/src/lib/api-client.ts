import { CREDENTIAL_CHANGE_REQUIRED_CODE } from '@verax/shared';
import type { z } from 'zod';
import { API_URL } from './env';

/** Erro de uma chamada à API, com o status e o código estável que a API devolve (ex.: `MFA_REQUIRED`). */
export class ApiRequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code?: string,
    readonly requestId?: string,
    readonly issues?: readonly { path: string; message: string }[],
    /** Números que a API manda junto da recusa (a contagem nova de um pedido que mudou de tamanho). */
    readonly details?: Readonly<Record<string, number>>,
  ) {
    super(message);
    this.name = 'ApiRequestError';
  }
}

/** A resposta da API não tem o formato esperado: tratada como erro, nunca usada às cegas (regra 6). */
export class UnexpectedResponseError extends Error {
  constructor() {
    super('Resposta inesperada do servidor');
    this.name = 'UnexpectedResponseError';
  }
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

interface RequestOptions<T> {
  method?: Method;
  body?: unknown;
  /** Schema zod da resposta. Toda resposta com corpo é validada antes de chegar à tela. */
  schema?: z.ZodType<T>;
  /** Headers a mais da chamada (ex.: o token do Turnstile no login). */
  headers?: Record<string, string>;
  /** Cancela a chamada (a resposta em fluxo que a pessoa parou). */
  signal?: AbortSignal;
}

/** Opções que as chamadas de escrita aceitam além do corpo e do schema. */
export type PostOptions = Pick<RequestOptions<unknown>, 'headers'>;

export interface ApiClientHooks {
  /** Sessão ausente ou expirada: o painel leva ao login. */
  onUnauthorized?: () => void;
  /** Sessão sem MFA cadastrado: o painel leva ao cadastro do MFA. */
  onMfaRequired?: () => void;
  /** Sessão aberta com a senha temporária: o painel leva à troca de senha (antes do MFA). */
  onPasswordChangeRequired?: () => void;
}

const UNSAFE: ReadonlySet<Method> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
/** Rotas de escrita sem sessão: a autenticação e as públicas (sem token CSRF). */
const SESSIONLESS_PREFIXES = ['/v1/auth/', '/v1/public/'] as const;

interface ErrorBody {
  message?: unknown;
  code?: unknown;
  requestId?: unknown;
  issues?: unknown;
  details?: unknown;
}

/** Só os números de `details`: o resto não é do contrato e não chega à tela. */
function numbersOf(value: unknown): Readonly<Record<string, number>> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const entries = Object.entries(value).filter(
    (entry): entry is [string, number] => typeof entry[1] === 'number' && Number.isFinite(entry[1]),
  );
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

/**
 * Cliente HTTP do painel. Sempre com o cookie de sessão (`credentials: 'include'`); em toda escrita, manda o
 * token CSRF da sessão (buscado uma vez e renovado se a API recusar). 401 leva ao login, 403 com
 * `PASSWORD_CHANGE_REQUIRED` leva à troca da senha temporária, 403 com `MFA_REQUIRED` leva ao cadastro do MFA, e
 * os demais erros chegam à tela como `ApiRequestError`.
 */
export class ApiClient {
  private csrfToken: Promise<string> | undefined;

  constructor(
    private readonly baseUrl: string = API_URL,
    private readonly hooks: ApiClientHooks = {},
    private readonly fetchImpl: typeof fetch = (...args) => fetch(...args),
  ) {}

  get<T>(path: string, schema?: z.ZodType<T>): Promise<T> {
    return this.request(path, { method: 'GET', schema });
  }

  /**
   * GET de uma resposta em texto (ex.: a exportação em OCSF, em JSON Lines), com os headers dela (o cursor da página
   * seguinte). Os mesmos erros e desvios das outras chamadas; quem chama valida o conteúdo antes de usar.
   */
  async getText(path: string, accept: string): Promise<{ text: string; headers: Headers }> {
    const response = await this.send(path, { method: 'GET', headers: { Accept: accept } });
    return { text: await response.text(), headers: response.headers };
  }

  /**
   * POST com resposta em fluxo (ex.: a conversa com a IA, em NDJSON): a resposta de sucesso inteira, para quem chama ler o
   * corpo aos pedaços e validar cada linha. Os mesmos erros, desvios e o mesmo token CSRF das outras escritas.
   */
  postStream(path: string, body: unknown, accept: string, signal?: AbortSignal): Promise<Response> {
    return this.send(path, {
      method: 'POST',
      body,
      headers: { Accept: accept },
      ...(signal !== undefined && { signal }),
    });
  }

  post<T>(path: string, body?: unknown, schema?: z.ZodType<T>, options: PostOptions = {}): Promise<T> {
    return this.request(path, { method: 'POST', body, schema, ...options });
  }

  patch<T>(path: string, body?: unknown, schema?: z.ZodType<T>): Promise<T> {
    return this.request(path, { method: 'PATCH', body, schema });
  }

  put<T>(path: string, body?: unknown, schema?: z.ZodType<T>): Promise<T> {
    return this.request(path, { method: 'PUT', body, schema });
  }

  delete<T>(path: string, schema?: z.ZodType<T>): Promise<T> {
    return this.request(path, { method: 'DELETE', schema });
  }

  /** Descarta o token CSRF (depois de login, logout ou troca de sessão). */
  resetCsrf(): void {
    this.csrfToken = undefined;
  }

  async request<T>(path: string, options: RequestOptions<T> = {}): Promise<T> {
    const response = await this.send(path, options);
    if (response.status === 204 || !options.schema) return undefined as T;
    const parsed = options.schema.safeParse(await response.json().catch(() => undefined));
    if (!parsed.success) throw new UnexpectedResponseError();
    return parsed.data;
  }

  /** Faz a chamada e devolve a resposta de sucesso; erro vira `ApiRequestError`, com os desvios de sessão e CSRF. */
  private async send(
    path: string,
    options: Omit<RequestOptions<unknown>, 'schema'>,
    retried = false,
  ): Promise<Response> {
    // Build único aberto fora do endereço de um cliente: sem API resolvida, nenhuma chamada sai. O `main.tsx` nem
    // monta o app nesse caso; esta é a segunda trava.
    if (!this.baseUrl) throw new ApiRequestError(0, 'Endereço do painel não reconhecido');
    const method = options.method ?? 'GET';
    const headers: Record<string, string> = { Accept: 'application/json', ...options.headers };
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    // As rotas de autenticação e as públicas (os links do contato de escalonamento) não usam a sessão: têm a checagem
    // de origem própria, e pedir o token CSRF sem sessão daria 401.
    if (UNSAFE.has(method) && !SESSIONLESS_PREFIXES.some((prefix) => path.startsWith(prefix))) {
      headers['X-CSRF-Token'] = await this.csrf();
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: 'include',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      ...(options.signal !== undefined && { signal: options.signal }),
    });

    if (!response.ok) {
      const error = await this.toError(response);
      if (error.code === 'CSRF_INVALID' && !retried) {
        this.resetCsrf();
        return this.send(path, options, true);
      }
      // Nas rotas de autenticação, 401 é resposta do próprio fluxo (senha ou código errados), não sessão expirada.
      const authRoute = SESSIONLESS_PREFIXES.some((prefix) => path.startsWith(prefix));
      if (error.status === 401 && !authRoute) this.hooks.onUnauthorized?.();
      if (error.code === 'MFA_REQUIRED' && !authRoute) this.hooks.onMfaRequired?.();
      // Este código só vem de sessão com senha temporária, inclusive nas rotas de autenticação (o cadastro do MFA
      // também espera a troca da senha).
      if (error.code === CREDENTIAL_CHANGE_REQUIRED_CODE) this.hooks.onPasswordChangeRequired?.();
      throw error;
    }
    return response;
  }

  private csrf(): Promise<string> {
    this.csrfToken ??= this.fetchCsrf().catch((error: unknown) => {
      this.csrfToken = undefined;
      throw error;
    });
    return this.csrfToken;
  }

  private async fetchCsrf(): Promise<string> {
    const response = await this.fetchImpl(`${this.baseUrl}/v1/csrf-token`, {
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    if (!response.ok) throw await this.toError(response);
    const body = (await response.json()) as { token?: unknown };
    if (typeof body.token !== 'string') throw new UnexpectedResponseError();
    return body.token;
  }

  private async toError(response: Response): Promise<ApiRequestError> {
    const body = (await response.json().catch(() => ({}))) as ErrorBody;
    const issues = Array.isArray(body.issues)
      ? (body.issues as { path?: unknown; message?: unknown }[]).map((issue) => ({
          path: typeof issue.path === 'string' ? issue.path : '',
          message: typeof issue.message === 'string' ? issue.message : '',
        }))
      : undefined;
    return new ApiRequestError(
      response.status,
      typeof body.message === 'string' ? body.message : 'Não foi possível concluir a operação',
      typeof body.code === 'string' ? body.code : undefined,
      typeof body.requestId === 'string' ? body.requestId : undefined,
      issues,
      numbersOf(body.details),
    );
  }
}
