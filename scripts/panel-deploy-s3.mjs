// Publica o painel de um cliente na AWS (infra/aws/envs/panel): os arquivos do build único vão para
// s3://<bucket>/sites/<cliente>/, e a CloudFront os serve em <cliente>.control.veraxsistemas.com.br com os cabeçalhos
// da função viewer-response. Substitui, na saída da GCP, a publicação no Firebase Hosting
// (scripts/firebase-hosting-deploy.mjs e o cp-worker); roteiro em docs/runbooks/painel-na-aws.md.
//
// Uso (na raiz do repositório, Node 24, AWS CLI v2 com a credencial da conta Verax Plataforma no ambiente):
//   node scripts/panel-deploy-s3.mjs --tenant <cliente> --bucket <bucket> --distribution <id> \
//     (--bundle panel-<commit>.tar.gz --sha256 <hex> | --dist <pasta dist> --hosting <dist-hosting.json>) \
//     [--function verax-panel-viewer-response] [--profile <perfil>] [--dry-run]
//
// O bundle é o da versão do nó (o asset do release `node-vX.Y.Z`), conferido pelo SHA-256 do manifesto assinado antes
// de qualquer leitura. Os passos:
//   1. confere o bundle (só arquivos, caminhos e extensões que a função viewer-request serve, o index.html na raiz) e a
//      configuração-modelo (dist-hosting.json, a mesma que ia para o Firebase);
//   2. confere que a função viewer-response no ar tem os cabeçalhos desta configuração (a CSP de uma versão nova
//      pode mudar): se não tiver, para, antes de enviar qualquer arquivo;
//   3. envia os arquivos com Content-Type pela extensão e Cache-Control pelas regras da configuração (no-cache; os de
//      /assets/, um ano), o SHA-256 de cada um conferido pelo S3, e o index.html por último;
//   4. apaga da pasta do cliente o que não é desta versão (o versionamento do bucket guarda a cópia por 30 dias);
//   5. invalida na CloudFront os arquivos sem hash (o index.html e os da raiz).
// Com --dry-run, só mostra o plano, sem chamar a AWS. Nenhuma credencial passa por aqui: o AWS CLI lê a dele.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { isTenantSlug, PANEL_DOMAIN } from '../apps/web/src/lib/tenant-address.ts';
import { findHeaderRulesLine, headerRulesLine, hostingHeaderRules } from './panel-cloudfront-function.mjs';

/** Content-Type por extensão. As chaves são as FILE_EXTENSIONS das duas funções da CloudFront (o teste confere). */
export const CONTENT_TYPES = Object.freeze({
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

/** O segmento de caminho que a viewer-request deixa passar (SAFE_SEGMENT, em viewer-request.js). */
const SAFE_SEGMENT = /^[A-Za-z0-9_~-][A-Za-z0-9._~-]*$/;
const REGION = 'us-east-1';
export const DEFAULT_FUNCTION = 'verax-panel-viewer-response';
/** Tetos do bundle, os mesmos do plano de controle (panel-bundle.ts). */
const MAX_BUNDLE_BYTES = 32 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 64 * 1024 * 1024;
const MAX_FILES = 2000;
const BLOCK = 512;
const UPLOAD_CONCURRENCY = 6;
const DELETE_BATCH = 100;

function fail(reason) {
  throw new Error(reason);
}

// ---------------------------------------------------------------------------------------------------------------
// Argumentos

const VALUE_OPTIONS = [
  'tenant',
  'bucket',
  'distribution',
  'bundle',
  'sha256',
  'dist',
  'hosting',
  'function',
  'profile',
];
const PATTERNS = {
  bucket: /^(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  distribution: /^[A-Z0-9]{8,32}$/,
  sha256: /^[0-9a-f]{64}$/,
  function: /^[A-Za-z0-9_-]{1,64}$/,
  profile: /^[A-Za-z0-9_.-]{1,64}$/,
};

/** Lê e confere os argumentos; nada vem do ambiente além da credencial que o próprio AWS CLI lê. */
export function parseArgs(argv) {
  const options = { dryRun: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--dry-run') {
      options.dryRun = true;
      continue;
    }
    const name = arg.startsWith('--') ? arg.slice(2) : '';
    if (!VALUE_OPTIONS.includes(name)) fail(`argumento desconhecido: ${arg}`);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) fail(`falta o valor de ${arg}`);
    if (Object.hasOwn(options, name)) fail(`${arg} repetido`);
    options[name] = value;
    index += 1;
  }
  options.function ??= DEFAULT_FUNCTION;
  for (const required of ['tenant', 'bucket', 'distribution']) {
    if (options[required] === undefined) fail(`falta --${required}`);
  }
  if (!isTenantSlug(options.tenant)) fail('cliente inválido (a regra do subdomínio do painel)');
  for (const [name, pattern] of Object.entries(PATTERNS)) {
    if (options[name] !== undefined && !pattern.test(options[name])) fail(`--${name} inválido`);
  }
  const fromBundle = options.bundle !== undefined || options.sha256 !== undefined;
  const fromDist = options.dist !== undefined || options.hosting !== undefined;
  if (fromBundle === fromDist) fail('use --bundle com --sha256, ou --dist com --hosting');
  if (fromBundle && (options.bundle === undefined || options.sha256 === undefined)) {
    fail('--bundle e --sha256 vão juntos (o SHA-256 é o do manifesto da versão)');
  }
  if (fromDist && (options.dist === undefined || options.hosting === undefined))
    fail('--dist e --hosting vão juntos');
  if (fromBundle && !/^panel-[0-9a-f]{40}\.tar\.gz$/.test(basename(options.bundle))) {
    fail('o bundle se chama panel-<commit>.tar.gz');
  }
  return options;
}

// ---------------------------------------------------------------------------------------------------------------
// Bundle (o mesmo contrato de apps/control-plane/src/provisioning/panel-bundle.ts)

function field(header, offset, length) {
  const raw = header.subarray(offset, offset + length);
  const end = raw.indexOf(0);
  return raw.subarray(0, end < 0 ? raw.length : end).toString('utf8');
}

function octal(header, offset, length) {
  const text = field(header, offset, length).trim();
  if (!/^[0-7]{1,12}$/.test(text)) fail('bundle inválido: campo numérico do tar');
  return Number.parseInt(text, 8);
}

function checksumMatches(header) {
  const expected = octal(header, 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i += 1) sum += i >= 148 && i < 156 ? 0x20 : header[i];
  return sum === expected;
}

/** Caminho relativo seguro dentro do tar (sem `..`, barra invertida, segmento vazio; só ASCII visível). */
function tarPath(raw) {
  const path = raw.startsWith('./') ? raw.slice(2) : raw;
  if (path === '' || path === '.') return '';
  if (path.startsWith('/') || path.includes('\\') || !/^[\x21-\x7e]+$/.test(path)) return undefined;
  const segments = (path.endsWith('/') ? path.slice(0, -1) : path).split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) return undefined;
  return segments.join('/');
}

/** Os arquivos comuns de um tar ustar, em memória. Link, dispositivo, pax por arquivo e caminho estranho: recusado. */
export function readTar(archive) {
  const files = new Map();
  let offset = 0;
  let total = 0;
  while (offset + BLOCK <= archive.length) {
    const header = archive.subarray(offset, offset + BLOCK);
    if (header.every((byte) => byte === 0)) break;
    if (!checksumMatches(header)) fail('bundle inválido: soma do cabeçalho do tar');
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156]);
    const prefix = field(header, 257, 6).startsWith('ustar') ? field(header, 345, 155) : '';
    const name = prefix === '' ? field(header, 0, 100) : `${prefix}/${field(header, 0, 100)}`;
    const dataStart = offset + BLOCK;
    const dataEnd = dataStart + size;
    if (dataEnd > archive.length) fail('bundle inválido: tar cortado');
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
    if (type === 'g') continue;
    if (type === '5') {
      if (tarPath(name) === undefined) fail(`bundle inválido: pasta ${JSON.stringify(name)}`);
      continue;
    }
    if (type !== '0' && type !== '\0')
      fail(`bundle inválido: ${JSON.stringify(name)} não é arquivo nem pasta`);
    const path = tarPath(name);
    if (path === undefined || path === '' || files.has(path))
      fail(`bundle inválido: caminho ${JSON.stringify(name)}`);
    total += size;
    if (files.size >= MAX_FILES || total > MAX_UNPACKED_BYTES) fail('bundle inválido: grande demais');
    files.set(path, Buffer.from(archive.subarray(dataStart, dataEnd)));
  }
  return files;
}

/**
 * Confere o SHA-256 do `.tar.gz` inteiro (o do manifesto) e abre o bundle: os arquivos de `dist/` (o caminho sem o
 * `dist/`) e a configuração-modelo (`dist-hosting.json`).
 */
export function openBundle(archive, expectedSha256) {
  if (archive.length > MAX_BUNDLE_BYTES) fail('bundle grande demais');
  if (createHash('sha256').update(archive).digest('hex') !== expectedSha256) {
    fail('o SHA-256 do bundle não é o informado (o do manifesto da versão)');
  }
  let tar;
  try {
    tar = gunzipSync(archive, { maxOutputLength: MAX_UNPACKED_BYTES + 1024 * 1024 });
  } catch {
    fail('bundle inválido: gzip');
  }
  const files = new Map();
  let hosting;
  for (const [path, content] of readTar(tar)) {
    if (path === 'dist-hosting.json') hosting = content.toString('utf8');
    else if (path.startsWith('dist/')) files.set(path.slice('dist/'.length), content);
    else fail(`bundle inválido: ${path} fora de dist/`);
  }
  if (hosting === undefined) fail('bundle sem dist-hosting.json');
  return { files, hosting };
}

/** Os arquivos de uma pasta `dist/` já extraída. Link e o que não for arquivo comum: recusado. */
export function readDist(root) {
  const files = new Map();
  const walk = (folder, prefix) => {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta do build passada na linha de comando
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const rel = `${prefix}${entry.name}`;
      if (entry.isDirectory()) walk(join(folder, entry.name), `${rel}/`);
      else if (entry.isFile()) {
        if (files.size >= MAX_FILES) fail('pasta com arquivos demais');
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- arquivo da pasta do build
        files.set(rel, readFileSync(join(folder, entry.name)));
      } else fail(`${rel} não é arquivo nem pasta`);
    }
  };
  walk(root, '');
  return files;
}

// ---------------------------------------------------------------------------------------------------------------
// Plano de publicação

/** O caminho relativo (`assets/x.js`) que a viewer-request serve: os segmentos de SAFE_SEGMENT. */
export function isSafeRelativePath(rel) {
  return rel.split('/').every((segment) => SAFE_SEGMENT.test(segment));
}

export function contentTypeFor(rel) {
  const name = rel.slice(rel.lastIndexOf('/') + 1);
  const dot = name.lastIndexOf('.');
  const extension = dot > 0 ? name.slice(dot + 1) : '';
  return Object.hasOwn(CONTENT_TYPES, extension) ? CONTENT_TYPES[extension] : undefined;
}

/** Os cabeçalhos das regras para um caminho do site (`/index.html`), como a viewer-response: a regra seguinte vale. */
export function headersFor(rules, path) {
  const headers = {};
  for (const rule of rules) {
    const prefix = rule.glob.slice(0, -2);
    if (rule.glob !== '**' && !path.startsWith(prefix)) continue;
    Object.assign(headers, rule.headers);
  }
  return headers;
}

export const sitePrefix = (tenant) => `sites/${tenant}/`;

/**
 * O que vai para o bucket: a chave, o Content-Type, o Cache-Control (o das regras da configuração, que a
 * viewer-response repete para o navegador) e o SHA-256 de cada arquivo. Os arquivos com cache longo vão primeiro e o
 * index.html por último, para ninguém receber um index.html que aponte para um arquivo que ainda não chegou.
 */
export function planUpload(files, hosting, tenant) {
  if (!isTenantSlug(tenant)) fail('cliente inválido');
  const rules = hostingHeaderRules(hosting);
  if (!files.has('index.html')) fail('o build não tem index.html na raiz');
  if (files.size > MAX_FILES) fail('arquivos demais');
  const uploads = [];
  for (const [rel, content] of files) {
    if (!isSafeRelativePath(rel)) fail(`caminho que a CloudFront não serviria: ${JSON.stringify(rel)}`);
    const contentType = contentTypeFor(rel);
    if (contentType === undefined) {
      fail(
        `extensão sem Content-Type conhecido: ${rel} (acrescente-a no deploy e nas duas funções da CloudFront)`,
      );
    }
    const cacheControl = headersFor(rules, `/${rel}`)['Cache-Control'];
    if (cacheControl === undefined) fail(`a configuração não dá Cache-Control para /${rel}`);
    uploads.push({
      rel,
      key: `${sitePrefix(tenant)}${rel}`,
      content,
      contentType,
      cacheControl,
      sha256: createHash('sha256').update(content).digest('base64'),
    });
  }
  const rank = (upload) =>
    upload.rel === 'index.html' ? 2 : upload.cacheControl.includes('immutable') ? 0 : 1;
  uploads.sort((a, b) => rank(a) - rank(b) || (a.rel < b.rel ? -1 : 1));
  return uploads;
}

/** O que está na pasta do cliente e não é desta versão. Só chaves dentro da pasta. */
export function staleKeys(existing, uploads, tenant) {
  const prefix = sitePrefix(tenant);
  const wanted = new Set(uploads.map((upload) => upload.key));
  return existing.filter((key) => {
    if (!key.startsWith(prefix)) fail(`chave fora da pasta do cliente: ${key}`);
    return !wanted.has(key);
  });
}

/**
 * Os caminhos a invalidar: os arquivos sem cache longo (o index.html e os da raiz), no endereço pedido e no já com o
 * prefixo do cliente, que é como a CloudFront guarda (a AWS recomenda invalidar os dois quando uma função muda o
 * caminho), e a raiz. Os de /assets/ têm o hash no nome e nunca mudam.
 */
export function invalidationPaths(uploads, tenant) {
  const paths = new Set(['/']);
  for (const upload of uploads) {
    if (upload.cacheControl.includes('immutable')) continue;
    paths.add(`/${upload.rel}`);
    paths.add(`/${sitePrefix(tenant)}${upload.rel}`);
  }
  return [...paths];
}

// ---------------------------------------------------------------------------------------------------------------
// AWS (pelo AWS CLI: nenhuma dependência nova)

const run = promisify(execFile);

function awsArgs(options, args) {
  return [
    ...args,
    '--region',
    REGION,
    '--output',
    'json',
    ...(options.profile ? ['--profile', options.profile] : []),
  ];
}

async function aws(options, args) {
  try {
    const { stdout } = await run('aws', awsArgs(options, args), {
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
    });
    return stdout.trim() === '' ? undefined : JSON.parse(stdout);
  } catch (error) {
    // Só o comando e a mensagem do AWS CLI (que não traz credencial); nunca o ambiente.
    const detail = typeof error?.stderr === 'string' ? error.stderr.trim().slice(0, 500) : String(error);
    throw new Error(`aws ${args.slice(0, 2).join(' ')} falhou: ${detail}`, { cause: error });
  }
}

async function pool(items, limit, task) {
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const item = items[next];
      next += 1;
      await task(item);
    }
  });
  await Promise.all(workers);
}

async function liveHeaderRulesLine(options, work) {
  const out = join(work, 'viewer-response.js');
  await aws(options, ['cloudfront', 'get-function', '--name', options.function, '--stage', 'LIVE', out]);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- arquivo na pasta temporária desta execução
  return findHeaderRulesLine(readFileSync(out, 'utf8'));
}

async function upload(options, work, item) {
  const body = join(work, 'files', ...item.rel.split('/'));
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta temporária desta execução
  mkdirSync(dirname(body), { recursive: true });
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta temporária desta execução
  writeFileSync(body, item.content);
  // O S3 confere o SHA-256 de cada arquivo: o que fica no bucket é exatamente o que saiu do bundle conferido.
  await aws(options, [
    's3api',
    'put-object',
    '--bucket',
    options.bucket,
    '--key',
    item.key,
    '--body',
    body,
    '--content-type',
    item.contentType,
    '--cache-control',
    item.cacheControl,
    '--checksum-algorithm',
    'SHA256',
    '--checksum-sha256',
    item.sha256,
  ]);
}

async function deploy(options) {
  const site = options.bundle
    ? // eslint-disable-next-line security/detect-non-literal-fs-filename -- bundle passado na linha de comando
      openBundle(readFileSync(options.bundle), options.sha256)
    : // eslint-disable-next-line security/detect-non-literal-fs-filename -- configuração passada na linha de comando
      { files: readDist(options.dist), hosting: readFileSync(options.hosting, 'utf8') };
  const uploads = planUpload(site.files, site.hosting, options.tenant);
  const rulesLine = headerRulesLine(site.hosting);
  const invalidation = invalidationPaths(uploads, options.tenant);
  const address = `https://${options.tenant}.${PANEL_DOMAIN}`;

  console.log(
    `Painel de ${options.tenant} (${address}): ${uploads.length} arquivos para s3://${options.bucket}/`,
  );
  for (const item of uploads) console.log(`  ${item.key}  ${item.contentType}  ${item.cacheControl}`);
  if (options.dryRun) {
    console.log(`Invalidação (${options.distribution}): ${invalidation.join(' ')}`);
    console.log('--dry-run: nada foi enviado.');
    return;
  }

  const work = mkdtempSync(join(tmpdir(), 'verax-painel-'));
  try {
    if ((await liveHeaderRulesLine(options, work)) !== rulesLine) {
      fail(
        `a função ${options.function} no ar não tem os cabeçalhos deste bundle (a CSP mudou?): gere a função com ` +
          'scripts/panel-cloudfront-function.mjs e aplique o Terraform de infra/aws/envs/panel antes. Nada foi enviado.',
      );
    }
    const last = uploads.filter((item) => item.rel === 'index.html');
    await pool(
      uploads.filter((item) => item.rel !== 'index.html'),
      UPLOAD_CONCURRENCY,
      (item) => upload(options, work, item),
    );
    for (const item of last) await upload(options, work, item);
    console.log(`Enviados ${uploads.length} arquivos.`);

    const listed = await aws(options, [
      's3api',
      'list-objects-v2',
      '--bucket',
      options.bucket,
      '--prefix',
      sitePrefix(options.tenant),
      '--query',
      'Contents[].Key',
    ]);
    const stale = staleKeys(Array.isArray(listed) ? listed : [], uploads, options.tenant);
    for (let start = 0; start < stale.length; start += DELETE_BATCH) {
      const batch = stale.slice(start, start + DELETE_BATCH);
      const result = await aws(options, [
        's3api',
        'delete-objects',
        '--bucket',
        options.bucket,
        '--delete',
        JSON.stringify({ Objects: batch.map((key) => ({ Key: key })), Quiet: true }),
      ]);
      if (Array.isArray(result?.Errors) && result.Errors.length > 0) {
        fail(
          `o S3 não apagou ${result.Errors.length} arquivos antigos (o primeiro: ${result.Errors[0].Key})`,
        );
      }
    }
    console.log(
      `Apagados ${stale.length} arquivos de versões anteriores (ficam como versão antiga no bucket).`,
    );

    const created = await aws(options, [
      'cloudfront',
      'create-invalidation',
      '--distribution-id',
      options.distribution,
      '--paths',
      ...invalidation,
    ]);
    console.log(`Invalidação ${created?.Invalidation?.Id ?? '(sem id)'}: ${invalidation.join(' ')}`);
    console.log(`Publicado: ${address}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  try {
    await deploy(parseArgs(process.argv.slice(2)));
  } catch (error) {
    console.error(`panel-deploy-s3: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
