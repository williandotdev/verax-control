import { CloudApiError } from '../provisioning/cloud-http.js';

/**
 * As versões do nó direto do GitHub, no lugar do bucket de releases da GCP (`RELEASE_BUCKET`): o manifesto, a
 * assinatura e os bundles são assets públicos do release `node-vX.Y.Z`. A confiança não vem daqui: o manifesto só é
 * lido depois de a assinatura fechar com as chaves públicas do repositório (`release-manifest.ts`), e cada bundle é
 * conferido pelo SHA-256 do manifesto antes de ser aberto.
 */
export const GITHUB_REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const RELEASE_PATTERN = /^node-v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$/;
const FILE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const TIMEOUT_MS = 30_000;

export class GithubReleases {
  constructor(
    private readonly repository: string,
    private readonly fetchFn: typeof fetch = fetch,
  ) {
    // O repositório vem da configuração (FLEET_GITHUB_REPOSITORY), com tamanho limitado antes da expressão, que é linear.
    // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
    if (repository.length > 201 || !GITHUB_REPOSITORY_PATTERN.test(repository)) {
      throw new TypeError('repositório do GitHub inválido');
    }
  }

  /**
   * Um asset (`<versão>/<arquivo>`, o mesmo nome de objeto do bucket de releases), até `maxBytes`; `undefined` se o
   * release ou o asset não existem. O `bucket` é ignorado (a interface é a do bucket).
   */
  async read(_bucket: string, object: string, maxBytes: number): Promise<Buffer | undefined> {
    const [release, file, ...extra] = object.split('/');
    if (release === undefined || file === undefined || extra.length > 0) return undefined;
    if (!RELEASE_PATTERN.test(release) || !FILE_PATTERN.test(file)) return undefined;
    const url = `https://github.com/${this.repository}/releases/download/${release}/${file}`;
    let response: Response;
    try {
      // O GitHub redireciona o download para o armazenamento dele (https); nada de credencial vai junto.
      response = await this.fetchFn(url, { redirect: 'follow', signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch {
      throw new CloudApiError('github', 'release_asset', 0);
    }
    if (response.status === 404) return undefined;
    if (!response.ok) throw new CloudApiError('github', 'release_asset', response.status);
    const declared = Number(response.headers.get('content-length') ?? '0');
    if (declared > maxBytes) throw new CloudApiError('github', 'release_asset', 502, 'too_large');
    const body = Buffer.from(await response.arrayBuffer());
    if (body.length > maxBytes) throw new CloudApiError('github', 'release_asset', 502, 'too_large');
    return body;
  }

  /** As versões do nó publicadas (as tags `node-vX.Y.Z` dos releases mais recentes). */
  async listReleases(): Promise<string[]> {
    let response: Response;
    try {
      response = await this.fetchFn(`https://api.github.com/repos/${this.repository}/releases?per_page=50`, {
        headers: { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' },
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      throw new CloudApiError('github', 'list_releases', 0);
    }
    if (!response.ok) throw new CloudApiError('github', 'list_releases', response.status);
    const data: unknown = await response.json().catch(() => undefined);
    if (!Array.isArray(data)) throw new CloudApiError('github', 'list_releases', 502, 'invalid_json');
    const tags: string[] = [];
    for (const item of data as unknown[]) {
      if (typeof item !== 'object' || item === null) continue;
      const { tag_name: tag, draft } = item as { tag_name?: unknown; draft?: unknown };
      if (typeof tag === 'string' && RELEASE_PATTERN.test(tag) && draft !== true) tags.push(tag);
    }
    return tags;
  }
}
