// O deploy do painel na AWS (scripts/panel-deploy-s3.mjs), sem a AWS: os argumentos, a leitura do bundle da versão, o
// plano de publicação (chaves, Content-Type, Cache-Control, ordem, o que apagar e o que invalidar) e o --dry-run de
// ponta a ponta. As chamadas ao AWS CLI ficam de fora: nenhum teste aqui fala com a AWS.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import {
  contentTypeFor,
  DEFAULT_FUNCTION,
  headersFor,
  invalidationPaths,
  isSafeRelativePath,
  openBundle,
  parseArgs,
  planUpload,
  readDist,
  readTar,
  staleKeys,
} from './panel-deploy-s3.mjs';

const SCRIPT = fileURLToPath(new URL('./panel-deploy-s3.mjs', import.meta.url));
const work = mkdtempSync(join(tmpdir(), 'painel-deploy-'));
after(() => rmSync(work, { recursive: true, force: true }));

const TENANT = 'cliente-a';
const COMMIT = 'a'.repeat(40);
const IMMUTABLE = 'public, max-age=31536000, immutable';
const HOSTING = JSON.stringify(
  {
    headers: [
      {
        glob: '**',
        headers: {
          'Content-Security-Policy':
            "default-src 'self'; connect-src 'self' https://api-{tenant}.veraxsistemas.com.br",
          'Cache-Control': 'no-cache',
        },
      },
      { glob: '/assets/**', headers: { 'Cache-Control': IMMUTABLE } },
    ],
    rewrites: [{ glob: '**', path: '/index.html' }],
  },
  null,
  2,
);
const SITE = {
  'index.html': '<!doctype html><script type="module" src="/assets/a.js"></script>',
  'icon.svg': '<svg/>',
  'theme-init.js': 'void 0;',
  'assets/a.js': 'export {};',
  'assets/b.css': 'body{}',
  'assets/t-Cb2-6kEa.yaml': 'Resources: {}',
};
const siteFiles = (extra = {}) =>
  new Map(Object.entries({ ...SITE, ...extra }).map(([rel, text]) => [rel, Buffer.from(text)]));
const sha256 = (buffer) => createHash('sha256').update(buffer).digest('hex');

// ---------------------------------------------------------------------------------------------------------------
// Um tar ustar mínimo, como o do `tar --format=ustar` do node-release.sh.

function tarHeader(name, size, type) {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100, 'ascii');
  header.write('0000000\0', 108, 'ascii');
  header.write('0000000\0', 116, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 'ascii');
  header.write('00000000000\0', 136, 'ascii');
  header.write('        ', 148, 'ascii');
  header.write(type, 156, 'ascii');
  header.write('ustar\0', 257, 'ascii');
  header.write('00', 263, 'ascii');
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
  return header;
}

function tar(entries) {
  const blocks = [];
  for (const { name, type = '0', content = '' } of entries) {
    const data = Buffer.from(content);
    blocks.push(tarHeader(name, type === '5' ? 0 : data.length, type));
    if (type !== '5') blocks.push(data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

/** O bundle da versão: as pastas, os arquivos de `dist/` e a configuração-modelo, com o pax global do commit. */
function bundleEntries(site = SITE) {
  return [
    { name: 'pax_global_header', type: 'g', content: `52 comment=${COMMIT}\n` },
    { name: 'dist/', type: '5' },
    { name: 'dist/assets/', type: '5' },
    ...Object.entries(site).map(([rel, content]) => ({ name: `dist/${rel}`, content })),
    { name: 'dist-hosting.json', content: HOSTING },
  ];
}

describe('argumentos', () => {
  const base = [
    '--tenant',
    TENANT,
    '--bucket',
    'verax-panel-111111111111',
    '--distribution',
    'E1A2B3C4D5E6F7',
  ];
  const bundle = ['--bundle', `release/panel-${COMMIT}.tar.gz`, '--sha256', 'f'.repeat(64)];

  it('o bundle da versão, com o SHA-256 do manifesto', () => {
    assert.deepEqual(parseArgs([...base, ...bundle]), {
      dryRun: false,
      tenant: TENANT,
      bucket: 'verax-panel-111111111111',
      distribution: 'E1A2B3C4D5E6F7',
      bundle: `release/panel-${COMMIT}.tar.gz`,
      sha256: 'f'.repeat(64),
      function: DEFAULT_FUNCTION,
    });
  });

  it('ou um dist/ com a configuração-modelo, e as opções', () => {
    const options = parseArgs([
      ...base,
      '--dist',
      'apps/web/dist',
      '--hosting',
      'apps/web/dist-hosting.json',
      '--function',
      'outra-funcao',
      '--profile',
      'verax-plataforma',
      '--dry-run',
    ]);
    assert.equal(options.dist, 'apps/web/dist');
    assert.equal(options.function, 'outra-funcao');
    assert.equal(options.profile, 'verax-plataforma');
    assert.equal(options.dryRun, true);
  });

  it('recusa o que não fecha', () => {
    const replace = (name, value) => {
      const args = [...base, ...bundle];
      args[args.indexOf(name) + 1] = value;
      return args;
    };
    const cases = [
      [[...base], /use --bundle com --sha256/],
      [[...base, ...bundle, '--dist', 'x', '--hosting', 'y'], /use --bundle com --sha256/],
      [[...base, '--bundle', `panel-${COMMIT}.tar.gz`], /vão juntos/],
      [[...base, '--dist', 'apps/web/dist'], /vão juntos/],
      [[...base, ...bundle, '--extra', 'x'], /desconhecido/],
      [[...base, ...bundle, '--tenant', 'outro'], /repetido/],
      [[...base, ...bundle, '--profile'], /falta o valor/],
      [base.slice(2).concat(bundle), /falta --tenant/],
      [replace('--tenant', 'Cliente-A'), /cliente inválido/],
      [replace('--tenant', 'xn--abc'), /cliente inválido/],
      [replace('--tenant', 'a.b'), /cliente inválido/],
      [replace('--bucket', 'Verax'), /--bucket inválido/],
      [replace('--bucket', 'a..b'), /--bucket inválido/],
      [replace('--distribution', 'e1a2b3c4d5'), /--distribution inválido/],
      [replace('--sha256', 'F'.repeat(64)), /--sha256 inválido/],
      [replace('--bundle', 'panel.tar.gz'), /panel-<commit>\.tar\.gz/],
      [[...base, ...bundle, '--profile', 'a b'], /--profile inválido/],
      [[...base, ...bundle, '--function', 'x;y'], /--function inválido/],
    ];
    for (const [args, message] of cases) assert.throws(() => parseArgs(args), message, args.join(' '));
  });
});

describe('bundle da versão', () => {
  it('abre os arquivos de dist/ e a configuração-modelo, com o SHA-256 conferido', () => {
    const archive = gzipSync(tar(bundleEntries()));
    const { files, hosting } = openBundle(archive, sha256(archive));
    assert.deepEqual([...files.keys()].sort(), Object.keys(SITE).sort());
    assert.equal(files.get('index.html').toString(), SITE['index.html']);
    assert.equal(hosting, HOSTING);
  });

  it('aceita o ./ do começo dos caminhos', () => {
    const entries = bundleEntries().map((entry) => ({ ...entry, name: `./${entry.name}` }));
    const archive = gzipSync(tar(entries));
    assert.ok(openBundle(archive, sha256(archive)).files.has('assets/a.js'));
  });

  it('recusa SHA-256 diferente do informado, antes de abrir', () => {
    const archive = gzipSync(tar(bundleEntries()));
    assert.throws(() => openBundle(archive, '0'.repeat(64)), /SHA-256/);
  });

  it('recusa o bundle fora do contrato', () => {
    const cases = [
      [[...bundleEntries(), { name: 'dist/link', type: '2' }], /não é arquivo nem pasta/],
      [
        [{ name: 'PaxHeader', type: 'x', content: '20 path=dist/x.js\n' }, ...bundleEntries()],
        /não é arquivo/,
      ],
      [[...bundleEntries(), { name: 'dist/../x.js', content: 'x' }], /caminho/],
      [[...bundleEntries(), { name: '/etc/x.js', content: 'x' }], /caminho/],
      [[...bundleEntries(), { name: 'dist/a\\b.js', content: 'x' }], /caminho/],
      [[...bundleEntries(), { name: 'dist/index.html', content: 'de novo' }], /caminho/],
      [[...bundleEntries(), { name: 'README.md', content: 'x' }], /fora de dist/],
      [bundleEntries().filter((entry) => entry.name !== 'dist-hosting.json'), /sem dist-hosting\.json/],
    ];
    for (const [entries, message] of cases) {
      const archive = gzipSync(tar(entries));
      assert.throws(() => openBundle(archive, sha256(archive)), message);
    }
  });

  it('recusa tar corrompido, cortado ou gzip que não é gzip', () => {
    const corrupt = tar(bundleEntries());
    corrupt[10] ^= 0xff;
    const archive = gzipSync(corrupt);
    assert.throws(() => openBundle(archive, sha256(archive)), /soma do cabeçalho/);
    const big = tar([{ name: 'dist/assets/grande.js', content: 'x'.repeat(2000) }]);
    assert.throws(() => readTar(big.subarray(0, 512 + 1000)), /tar cortado/);
    const garbage = Buffer.from('não é gzip');
    assert.throws(() => openBundle(garbage, sha256(garbage)), /gzip/);
  });
});

describe('pasta dist/', () => {
  it('lê os arquivos com caminho relativo em barras', () => {
    const dist = join(work, 'dist');
    mkdirSync(join(dist, 'assets'), { recursive: true });
    for (const [rel, text] of Object.entries(SITE)) writeFileSync(join(dist, ...rel.split('/')), text);
    const files = readDist(dist);
    assert.deepEqual([...files.keys()].sort(), Object.keys(SITE).sort());
  });

  it('recusa link', (t) => {
    const dist = join(work, 'dist-link');
    mkdirSync(dist, { recursive: true });
    writeFileSync(join(dist, 'index.html'), 'x');
    try {
      symlinkSync(join(dist, 'index.html'), join(dist, 'atalho.html'));
    } catch {
      t.skip('sem permissão para criar link nesta máquina');
      return;
    }
    assert.throws(() => readDist(dist), /não é arquivo nem pasta/);
  });
});

describe('plano de publicação', () => {
  it('chave, Content-Type, Cache-Control e SHA-256 de cada arquivo; o index.html por último', () => {
    const uploads = planUpload(siteFiles(), HOSTING, TENANT);
    assert.deepEqual(
      uploads.map(({ rel, key, contentType, cacheControl }) => [rel, key, contentType, cacheControl]),
      [
        ['assets/a.js', 'sites/cliente-a/assets/a.js', 'text/javascript; charset=utf-8', IMMUTABLE],
        ['assets/b.css', 'sites/cliente-a/assets/b.css', 'text/css; charset=utf-8', IMMUTABLE],
        ['assets/t-Cb2-6kEa.yaml', 'sites/cliente-a/assets/t-Cb2-6kEa.yaml', 'application/yaml', IMMUTABLE],
        ['icon.svg', 'sites/cliente-a/icon.svg', 'image/svg+xml', 'no-cache'],
        ['theme-init.js', 'sites/cliente-a/theme-init.js', 'text/javascript; charset=utf-8', 'no-cache'],
        ['index.html', 'sites/cliente-a/index.html', 'text/html; charset=utf-8', 'no-cache'],
      ],
    );
    const index = uploads.at(-1);
    assert.equal(index.sha256, createHash('sha256').update(SITE['index.html']).digest('base64'));
  });

  it('recusa o que a CloudFront não serviria ou não saberia tipar', () => {
    const cases = [
      [siteFiles({ 'assets/a.js.map': '{}' }), /extensão sem Content-Type/],
      [siteFiles({ LICENSE: 'x' }), /extensão sem Content-Type/],
      [siteFiles({ 'assets/.oculto.js': 'x' }), /não serviria/],
      [siteFiles({ 'a b.js': 'x' }), /não serviria/],
      [new Map([['assets/a.js', Buffer.from('x')]]), /index\.html/],
    ];
    for (const [files, message] of cases) assert.throws(() => planUpload(files, HOSTING, TENANT), message);
    assert.throws(() => planUpload(siteFiles(), HOSTING.replace('{tenant}', 'verax'), TENANT), /build único/);
    assert.throws(() => planUpload(siteFiles(), HOSTING, 'Cliente'), /cliente inválido/);
    const noCache = JSON.stringify({
      headers: [{ glob: '**', headers: { 'Content-Security-Policy': 'connect-src https://api-{tenant}.x' } }],
      rewrites: [{ glob: '**', path: '/index.html' }],
    });
    assert.throws(() => planUpload(siteFiles(), noCache, TENANT), /Cache-Control/);
  });

  it('os cabeçalhos de um caminho: as regras na ordem, a seguinte prevalece', () => {
    const rules = JSON.parse(HOSTING).headers;
    assert.equal(headersFor(rules, '/assets/x.js')['Cache-Control'], IMMUTABLE);
    assert.equal(headersFor(rules, '/assetsx/x.js')['Cache-Control'], 'no-cache');
    assert.equal(headersFor(rules, '/index.html')['Cache-Control'], 'no-cache');
    assert.match(headersFor(rules, '/assets/x.js')['Content-Security-Policy'], /api-\{tenant\}/);
  });

  it('Content-Type pela extensão, e nada para o que não conhece', () => {
    assert.equal(contentTypeFor('index.html'), 'text/html; charset=utf-8');
    assert.equal(contentTypeFor('assets/a.min.js'), 'text/javascript; charset=utf-8');
    for (const rel of ['.env', 'x.JS', 'LICENSE', 'assets/x.map', 'x.constructor', 'x.__proto__']) {
      assert.equal(contentTypeFor(rel), undefined, rel);
    }
  });

  it('caminho relativo seguro: só segmentos simples', () => {
    for (const rel of ['index.html', 'assets/a-B_c~1.js', 'a/b/c.css'])
      assert.ok(isSafeRelativePath(rel), rel);
    for (const rel of ['', '/x.js', 'a//b.js', '../x.js', './x.js', '.x.js', 'a\\b.js', 'a%2Fb.js', 'á.js']) {
      assert.ok(!isSafeRelativePath(rel), rel);
    }
  });

  it('apaga só o que é da pasta do cliente e não é desta versão', () => {
    const uploads = planUpload(siteFiles(), HOSTING, TENANT);
    const existing = [
      ...uploads.map((upload) => upload.key),
      'sites/cliente-a/assets/velho.js',
      'sites/cliente-a/x.txt',
    ];
    assert.deepEqual(staleKeys(existing, uploads, TENANT), [
      'sites/cliente-a/assets/velho.js',
      'sites/cliente-a/x.txt',
    ]);
    assert.throws(() => staleKeys(['sites/cliente-ab/index.html'], uploads, TENANT), /fora da pasta/);
    assert.throws(() => staleKeys(['sites/outro/index.html'], uploads, TENANT), /fora da pasta/);
  });

  it('invalida a raiz e os arquivos sem hash, no caminho pedido e no do cache', () => {
    const uploads = planUpload(siteFiles(), HOSTING, TENANT);
    assert.deepEqual(invalidationPaths(uploads, TENANT).sort(), [
      '/',
      '/icon.svg',
      '/index.html',
      '/sites/cliente-a/icon.svg',
      '/sites/cliente-a/index.html',
      '/sites/cliente-a/theme-init.js',
      '/theme-init.js',
    ]);
  });
});

describe('linha de comando (--dry-run, sem a AWS)', () => {
  const run = (args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', timeout: 60_000 });
  const base = [
    '--tenant',
    TENANT,
    '--bucket',
    'verax-panel-111111111111',
    '--distribution',
    'E1A2B3C4D5E6F7',
  ];

  it('mostra o plano do bundle da versão e não envia nada', () => {
    const file = join(work, `panel-${COMMIT}.tar.gz`);
    const archive = gzipSync(tar(bundleEntries()));
    writeFileSync(file, archive);
    const result = run([...base, '--bundle', file, '--sha256', sha256(archive), '--dry-run']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /sites\/cliente-a\/index\.html {2}text\/html; charset=utf-8 {2}no-cache/);
    assert.match(result.stdout, /Invalidação \(E1A2B3C4D5E6F7\): \/ /);
    assert.match(result.stdout, /--dry-run: nada foi enviado\./);
  });

  it('para com SHA-256 errado, sem mostrar plano', () => {
    const file = join(work, `panel-${COMMIT}.tar.gz`);
    writeFileSync(file, gzipSync(tar(bundleEntries())));
    const result = run([...base, '--bundle', file, '--sha256', '0'.repeat(64), '--dry-run']);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /SHA-256 do bundle não é o informado/);
    assert.equal(result.stdout, '');
  });

  it('aceita um dist/ com a configuração-modelo', () => {
    const hosting = join(work, 'dist-hosting.json');
    writeFileSync(hosting, HOSTING);
    const dist = join(work, 'dist-cli');
    mkdirSync(join(dist, 'assets'), { recursive: true });
    for (const [rel, text] of Object.entries(SITE)) writeFileSync(join(dist, ...rel.split('/')), text);
    const result = run([...base, '--dist', dist, '--hosting', hosting, '--dry-run']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /6 arquivos/);
  });
});
