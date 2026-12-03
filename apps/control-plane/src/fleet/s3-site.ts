import { createHash } from 'node:crypto';

/**
 * A publicação de um site estático no S3 atrás da CloudFront, como a frota a faz na AWS (o mesmo contrato do
 * `scripts/panel-deploy-s3.mjs`, que o operador usa à mão; `s3-site.test.ts` confere os dois juntos): o Content-Type
 * pela extensão (a lista das funções viewer-request), o Cache-Control pelas regras da configuração do build
 * (`dist-hosting.json`), os arquivos com cache longo primeiro e o `index.html` por último, e a linha `HEADER_RULES` que a
 * função viewer-response dos painéis precisa ter para servir a CSP desta versão.
 */

/** Content-Type por extensão: as `FILE_EXTENSIONS` das funções da CloudFront (painéis e demonstração). */
export const CONTENT_TYPES: Readonly<Record<string, string>> = Object.freeze({
  avif: 'image/avif',
  css: 'text/css; charset=utf-8',
  gif: 'image/gif',
  html: 'text/html; charset=utf-8',
  ico: 'image/x-icon',
  jpeg: 'image/jpeg',
  jpg: 'image/jpeg',
  js: 'text/javascript; charset=utf-8',
  json: 'application/json; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8',
  png: 'image/png',
  svg: 'image/svg+xml',
  ttf: 'font/ttf',
  txt: 'text/plain; charset=utf-8',
  webmanifest: 'application/manifest+json',
  webp: 'image/webp',
  woff: 'font/woff',
  woff2: 'font/woff2',
  xml: 'application/xml',
  yaml: 'application/yaml',
  yml: 'application/yaml',
});

export const HEADER_RULES_PREFIX = 'var HEADER_RULES = ';
const SAFE_SEGMENT = /^[A-Za-z0-9_~-][A-Za-z0-9._~-]*$/;
const GLOB_SEGMENT = /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,100}$/;
const SPA_REWRITES = JSON.stringify([{ glob: '**', path: '/index.html' }]);

/** A configuração do build não é a que as funções da CloudFront reproduzem: nada é enviado. */
export class SiteConfigError extends Error {
  constructor(readonly code: string) {
    super(`configuração do site recusada: ${code}`);
    this.name = 'SiteConfigError';
  }
}

export interface HeaderRule {
  glob: string;
  headers: Record<string, string>;
}

function isSupportedGlob(glob: string): boolean {
  if (glob === '**') return true;
  if (!glob.startsWith('/') || !glob.endsWith('/**') || glob.length < 5) return false;
  return glob
    .slice(1, -3)
    .split('/')
    .every((segment) => GLOB_SEGMENT.test(segment));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const hasControl = (value: string): boolean =>
  [...value].some((char) => char.charCodeAt(0) < 0x20 || char.charCodeAt(0) === 0x7f);

/** As regras de cabeçalho da configuração do build (`headers`), conferidas como `panel-cloudfront-function.mjs`. */
export function headerRulesOf(configText: string): HeaderRule[] {
  let config: unknown;
  try {
    config = JSON.parse(configText);
  } catch {
    throw new SiteConfigError('site_config_invalid');
  }
  if (!isRecord(config) || Object.keys(config).sort().join() !== 'headers,rewrites')
    throw new SiteConfigError('site_config_invalid');
  if (JSON.stringify(config.rewrites) !== SPA_REWRITES)
    throw new SiteConfigError('site_rewrites_unsupported');
  const rules = config.headers;
  if (!Array.isArray(rules) || rules.length === 0) throw new SiteConfigError('site_config_invalid');
  for (const rule of rules as unknown[]) {
    if (!isRecord(rule) || Object.keys(rule).sort().join() !== 'glob,headers')
      throw new SiteConfigError('site_config_invalid');
    if (typeof rule.glob !== 'string' || !isSupportedGlob(rule.glob))
      throw new SiteConfigError('site_glob_unsupported');
    if (!isRecord(rule.headers)) throw new SiteConfigError('site_config_invalid');
    for (const [name, value] of Object.entries(rule.headers)) {
      if (!HEADER_NAME.test(name) || typeof value !== 'string' || hasControl(value))
        throw new SiteConfigError('site_header_invalid');
    }
  }
  return rules as HeaderRule[];
}

/** A linha da função viewer-response com as regras desta configuração (a mesma do script). */
export function headerRulesLine(configText: string): string {
  if (!configText.includes('{tenant}')) throw new SiteConfigError('site_config_not_template');
  return `${HEADER_RULES_PREFIX}${JSON.stringify(headerRulesOf(configText))};`;
}

/** A linha `HEADER_RULES` de um código de função publicado, ou `undefined` se não houver exatamente uma. */
export function findHeaderRulesLine(code: string): string | undefined {
  const lines = code.split(/\r?\n/).filter((line) => line.startsWith(HEADER_RULES_PREFIX));
  return lines.length === 1 ? lines[0] : undefined;
}

/** Os cabeçalhos das regras para um caminho do site, como a viewer-response: a regra seguinte vale. */
export function headersFor(rules: readonly HeaderRule[], path: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const rule of rules) {
    if (rule.glob !== '**' && !path.startsWith(rule.glob.slice(0, -2))) continue;
    Object.assign(headers, rule.headers);
  }
  return headers;
}

export function contentTypeFor(rel: string): string | undefined {
  const name = rel.slice(rel.lastIndexOf('/') + 1);
  const dot = name.lastIndexOf('.');
  const extension = dot > 0 ? name.slice(dot + 1) : '';
  return Object.hasOwn(CONTENT_TYPES, extension) ? CONTENT_TYPES[extension] : undefined;
}

export interface SiteUpload {
  rel: string;
  key: string;
  content: Buffer;
  contentType: string;
  cacheControl: string;
  sha256Base64: string;
}

/**
 * O que vai para o bucket, na ordem do envio: os arquivos com cache longo, os outros e o `index.html` por último.
 * `files` vem do bundle aberto (`/caminho` → conteúdo); `prefix` é a pasta no bucket (`sites/<cliente>/`, ou vazia na
 * demonstração).
 */
export function planSiteUpload(
  files: ReadonlyMap<string, Buffer>,
  configText: string,
  prefix: string,
): SiteUpload[] {
  const rules = headerRulesOf(configText);
  if (!files.has('/index.html')) throw new SiteConfigError('site_without_index');
  const uploads: SiteUpload[] = [];
  for (const [path, content] of files) {
    const rel = path.startsWith('/') ? path.slice(1) : path;
    if (!rel.split('/').every((segment) => SAFE_SEGMENT.test(segment)))
      throw new SiteConfigError('site_path_invalid');
    const contentType = contentTypeFor(rel);
    if (contentType === undefined) throw new SiteConfigError('site_extension_unknown');
    const cacheControl = headersFor(rules, `/${rel}`)['Cache-Control'];
    if (cacheControl === undefined) throw new SiteConfigError('site_cache_control_missing');
    uploads.push({
      rel,
      key: `${prefix}${rel}`,
      content,
      contentType,
      cacheControl,
      sha256Base64: createHash('sha256').update(content).digest('base64'),
    });
  }
  const rank = (upload: SiteUpload): number =>
    upload.rel === 'index.html' ? 2 : upload.cacheControl.includes('immutable') ? 0 : 1;
  uploads.sort((a, b) => rank(a) - rank(b) || (a.rel < b.rel ? -1 : 1));
  return uploads;
}

/** As chaves sob o prefixo que não são desta versão (uma chave fora do prefixo é recusada). */
export function staleSiteKeys(
  existing: readonly string[],
  uploads: readonly SiteUpload[],
  prefix: string,
): string[] {
  const wanted = new Set(uploads.map((upload) => upload.key));
  return existing.filter((key) => {
    if (!key.startsWith(prefix)) throw new SiteConfigError('site_key_outside_prefix');
    return !wanted.has(key);
  });
}

/**
 * Os caminhos a invalidar: a raiz e os arquivos sem cache longo, no endereço pedido e, nos painéis, também com o
 * prefixo do cliente (que é como a CloudFront os guarda depois da viewer-request).
 */
export function invalidationPathsFor(uploads: readonly SiteUpload[], prefix: string): string[] {
  const paths = new Set(['/']);
  for (const upload of uploads) {
    if (upload.cacheControl.includes('immutable')) continue;
    paths.add(`/${upload.rel}`);
    if (prefix !== '') paths.add(`/${prefix}${upload.rel}`);
  }
  return [...paths];
}
