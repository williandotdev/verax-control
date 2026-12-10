// As funções da CloudFront dos painéis (infra/aws/envs/panel/functions) e o gerador da linha HEADER_RULES
// (scripts/panel-cloudfront-function.mjs). Cada função roda como na CloudFront: um script em modo estrito, num contexto
// do Node só dele (sem `require`, `process` nem globais do navegador), com eventos no formato da CloudFront. A ligação
// com o painel (os cabeçalhos byte a byte e o domínio) fica em apps/web/src/hosting-cloudfront.test.ts.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';
import { generatePublicSubdomain } from '../apps/control-plane/src/tenants/public-subdomain.ts';
import { PANEL_DOMAIN, tenantFromHostname } from '../apps/web/src/lib/tenant-address.ts';
import {
  findHeaderRulesLine,
  HEADER_RULES_PREFIX,
  headerRulesLine,
  hostingHeaderRules,
  isSupportedGlob,
  MAX_FUNCTION_BYTES,
  withHeaderRules,
} from './panel-cloudfront-function.mjs';
import { CONTENT_TYPES, isSafeRelativePath } from './panel-deploy-s3.mjs';

const FUNCTIONS = new URL('../infra/aws/envs/panel/functions/', import.meta.url);
const REQUEST_CODE = readFileSync(new URL('viewer-request.js', FUNCTIONS), 'utf8');
const RESPONSE_CODE = readFileSync(new URL('viewer-response.js', FUNCTIONS), 'utf8');

/** O código de uma função num contexto isolado, em modo estrito (o padrão do runtime da CloudFront). */
function load(code, filename) {
  const context = {};
  runInNewContext(`'use strict';\n${code}`, context, { filename, timeout: 1000 });
  return context;
}

const viewerRequest = load(REQUEST_CODE, 'viewer-request.js');
const viewerResponse = load(RESPONSE_CODE, 'viewer-response.js');
/** O que volta do contexto da função tem outros protótipos: compara-se a cópia em JSON. */
const plain = (value) => JSON.parse(JSON.stringify(value));

function requestEvent(host, uri, eventType = 'viewer-request') {
  return {
    version: '1.0',
    context: {
      distributionDomainName: 'd111111abcdef8.cloudfront.net',
      distributionId: 'EDFDVBD6EXAMPLE',
      eventType,
    },
    viewer: { ip: '192.0.2.10' },
    request: {
      method: 'GET',
      uri,
      querystring: { tela: { value: 'alertas' } },
      headers: host === undefined ? {} : { host: { value: host }, accept: { value: 'text/html' } },
      cookies: {},
    },
  };
}

const onRequest = (host, uri) => plain(viewerRequest.handler(requestEvent(host, uri)));

function onResponse(host, uri, headers = {}) {
  const event = requestEvent(host, uri, 'viewer-response');
  event.response = { statusCode: 200, statusDescription: 'OK', headers, cookies: {} };
  return plain(viewerResponse.handler(event));
}

const TENANT = 'cliente-a';
const HOST = `${TENANT}.${PANEL_DOMAIN}`;
const NOT_FOUND = {
  statusCode: 404,
  statusDescription: 'Not Found',
  headers: { 'cache-control': { value: 'no-store' }, 'x-content-type-options': { value: 'nosniff' } },
};
const RULES = JSON.parse(findHeaderRulesLine(RESPONSE_CODE).slice(HEADER_RULES_PREFIX.length, -1));
const SPA_REWRITES = [{ glob: '**', path: '/index.html' }];
const hostingConfig = (headers = RULES) => JSON.stringify({ headers, rewrites: SPA_REWRITES }, null, 2);

/** Gerador pseudoaleatório com semente: a mesma lista de casos em toda execução. */
function random(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function fuzzHosts(count) {
  const next = random(20261201);
  const alphabet = 'abcxz019-_.A';
  const suffixes = [`.${PANEL_DOMAIN}`, `.${PANEL_DOMAIN}.`, '.localhost', '.veraxsistemas.com.br', ''];
  return Array.from({ length: count }, () => {
    const length = Math.floor(next() * 20);
    let label = '';
    for (let i = 0; i < length; i += 1) label += alphabet[Math.floor(next() * alphabet.length)];
    return label + suffixes[Math.floor(next() * suffixes.length)];
  });
}

const HOSTS = [
  ...['cliente-a', 'abc', 'verax', 'a1b2c3d4e5f6g7h8', 'x9-y'].map((tenant) => `${tenant}.${PANEL_DOMAIN}`),
  '',
  PANEL_DOMAIN,
  `.${PANEL_DOMAIN}`,
  `ab.${PANEL_DOMAIN}`,
  `a1b2c3d4e5f6g7h8i.${PANEL_DOMAIN}`,
  `1abc.${PANEL_DOMAIN}`,
  `abc-.${PANEL_DOMAIN}`,
  `ab--c.${PANEL_DOMAIN}`,
  `xn--abc.${PANEL_DOMAIN}`,
  `Cliente-a.${PANEL_DOMAIN}`,
  `cliente_a.${PANEL_DOMAIN}`,
  `${HOST}.`,
  `${HOST}:443`,
  `a.${HOST}`,
  `${HOST}.evil.example`,
  `${TENANT}.CONTROL.veraxsistemas.com.br`,
  `${TENANT}.control-veraxsistemas.com.br`,
  `api-${TENANT}.veraxsistemas.com.br`,
  `${TENANT}.localhost`,
  'd111111abcdef8.cloudfront.net',
  ...fuzzHosts(3000),
];

/** O cliente esperado: a regra do painel, só no domínio dos painéis (o `.localhost` não chega à CloudFront). */
const expectedTenant = (host) => (host.endsWith(`.${PANEL_DOMAIN}`) ? tenantFromHostname(host) : undefined);

describe('viewer-request: o cliente sai do Host', () => {
  it('pela regra do subdomínio do painel, e qualquer outro endereço é 404', () => {
    let accepted = 0;
    for (const host of HOSTS) {
      const tenant = expectedTenant(host);
      const result = onRequest(host, '/');
      if (tenant === undefined) {
        assert.deepEqual(result, NOT_FOUND, `Host ${JSON.stringify(host)}`);
      } else {
        accepted += 1;
        assert.equal(result.uri, `/sites/${tenant}/index.html`, `Host ${JSON.stringify(host)}`);
      }
    }
    assert.ok(accepted >= 5);
  });

  it('o subdomínio público sorteado pelo console vai à pasta dele, com a CSP da API dele', () => {
    const next = random(20261210);
    const labels = [
      ...Array.from({ length: 500 }, () => generatePublicSubdomain((max) => Math.floor(next() * max))),
      ...Array.from({ length: 100 }, () => generatePublicSubdomain()),
      generatePublicSubdomain(() => 0),
      generatePublicSubdomain((max) => max - 1),
    ];
    for (const label of labels) {
      const host = `${label}.${PANEL_DOMAIN}`;
      assert.equal(tenantFromHostname(host), label, host);
      assert.equal(onRequest(host, '/login').uri, `/sites/${label}/index.html`, host);
      assert.equal(
        onRequest(host, '/assets/index-Cb2-6kEa.js').uri,
        `/sites/${label}/assets/index-Cb2-6kEa.js`,
      );
    }
    const [label] = labels;
    const csp = onResponse(`${label}.${PANEL_DOMAIN}`, '/').headers['content-security-policy'].value;
    assert.ok(csp.includes(`connect-src 'self' https://api-${label}.veraxsistemas.com.br;`), csp);
  });

  it('sem Host, 404', () => {
    assert.deepEqual(onRequest(undefined, '/'), NOT_FOUND);
  });

  it('o resto do pedido não muda', () => {
    const result = onRequest(HOST, '/login');
    assert.equal(result.method, 'GET');
    assert.deepEqual(result.querystring, { tela: { value: 'alertas' } });
    assert.deepEqual(result.headers, { host: { value: HOST }, accept: { value: 'text/html' } });
  });
});

describe('viewer-request: o caminho', () => {
  it('as rotas da aplicação vão para o index.html do cliente', () => {
    const routes = [
      '/',
      '/login',
      '/login/codigo',
      '/minha-conta',
      '/minha-conta/',
      '/assets',
      '/assets/',
      '/catalogo/x.y/z',
      '/dominios/exemplo.com.br',
      '/.env',
      '/x.JS',
      '/a/../b',
      '/%2e%2e/%2e%2e/',
    ];
    for (const uri of routes) assert.equal(onRequest(HOST, uri).uri, `/sites/${TENANT}/index.html`, uri);
  });

  it('os arquivos ficam na pasta do cliente', () => {
    const files = [
      '/index.html',
      '/icon.svg',
      '/theme-init.js',
      '/assets/index-Cb2-6kEa.js',
      '/assets/verax-control-reader-Cb2-6kEa.yaml',
      '/assets/a/b/c_d~e.css',
      '/sites/outro-cliente/index.html',
    ];
    for (const uri of files) assert.equal(onRequest(HOST, uri).uri, `/sites/${TENANT}${uri}`, uri);
  });

  it('um caminho de arquivo fora da regra é 404', () => {
    const unsafe = [
      '/../x.js',
      '/assets/../../outro-cliente/index.html',
      '/%2e%2e/x.js',
      '/assets%2Findex.html',
      '/assets%2f..%2fx.js',
      '/a//b.js',
      '//x.js',
      '/a\\b.js',
      '/./x.js',
      '/.well-known/x.json',
      '/assets/.x.js',
      '/assets/x y.js',
      '/assets/ç.js',
      '/assets/x.js\u0000.html',
    ];
    for (const uri of unsafe) assert.deepEqual(onRequest(HOST, uri), NOT_FOUND, uri);
    for (const uri of ['index.html', '', 'x.js']) assert.deepEqual(onRequest(HOST, uri), NOT_FOUND, uri);
  });

  it('nenhum caminho sai da pasta do cliente', () => {
    const next = random(7);
    const alphabet = 'ab./%2e\\~_-Z9';
    const extensions = ['js', 'html', 'css', 'yaml', 'svg', 'map', ''];
    for (let i = 0; i < 5000; i += 1) {
      let uri = '/';
      const length = Math.floor(next() * 24);
      for (let j = 0; j < length; j += 1) uri += alphabet[Math.floor(next() * alphabet.length)];
      const extension = extensions[Math.floor(next() * extensions.length)];
      if (extension !== '') uri += `.${extension}`;
      const result = onRequest(HOST, uri);
      if (result.statusCode === 404) continue;
      const prefix = `/sites/${TENANT}/`;
      assert.ok(result.uri.startsWith(prefix), uri);
      assert.ok(isSafeRelativePath(result.uri.slice(prefix.length)), uri);
    }
  });

  it('o arquivo passa na função se, e só se, o deploy o publicaria', () => {
    const names = [
      'assets/x.js',
      'assets/.x.js',
      'a b.js',
      'a//b.js',
      'a/../b.js',
      'x~y_z-1.css',
      '~x.js',
      '-x.js',
    ];
    for (const rel of names) {
      const served = onRequest(HOST, `/${rel}`).statusCode !== 404;
      assert.equal(served, isSafeRelativePath(rel), rel);
    }
  });
});

describe('viewer-response: os cabeçalhos do painel', () => {
  const csp = (headers) => headers['content-security-policy'].value;

  it('a CSP de cada painel libera só a API do cliente do Host', () => {
    const a = onResponse(HOST, '/');
    const b = onResponse(`verax.${PANEL_DOMAIN}`, '/');
    assert.match(csp(a.headers), /connect-src 'self' https:\/\/api-cliente-a\.veraxsistemas\.com\.br;/);
    assert.match(csp(b.headers), /connect-src 'self' https:\/\/api-verax\.veraxsistemas\.com\.br;/);
    assert.ok(!JSON.stringify(a).includes('{tenant}'));
    const withoutCsp = (response) => {
      const { ['content-security-policy']: _csp, ...rest } = response.headers;
      return rest;
    };
    assert.deepEqual(withoutCsp(a), withoutCsp(b));
  });

  it('os de segurança e o HSTS em toda resposta, com nomes em minúsculas', () => {
    const { headers } = onResponse(HOST, '/assets/index-Cb2-6kEa.js');
    assert.equal(headers['strict-transport-security'].value, 'max-age=63072000; includeSubDomains');
    assert.equal(headers['x-frame-options'].value, 'DENY');
    assert.equal(headers['x-content-type-options'].value, 'nosniff');
    assert.equal(headers['referrer-policy'].value, 'no-referrer');
    assert.equal(headers['cross-origin-opener-policy'].value, 'same-origin');
    for (const name of Object.keys(headers)) assert.equal(name, name.toLowerCase());
  });

  it('cache: /assets/ por um ano; o resto (o index.html das rotas também) revalidado', () => {
    const cache = (uri) =>
      onResponse(HOST, uri, { 'cache-control': { value: 'max-age=60' } }).headers['cache-control'];
    const immutable = { value: 'public, max-age=31536000, immutable' };
    const revalidate = { value: 'no-cache' };
    assert.deepEqual(cache('/assets/index-Cb2-6kEa.js'), immutable);
    assert.deepEqual(cache(`/sites/${TENANT}/assets/index-Cb2-6kEa.js`), immutable);
    for (const uri of ['/', '/login', '/index.html', '/icon.svg', '/theme-init.js', '/assets/', '/assets']) {
      assert.deepEqual(cache(uri), revalidate, uri);
    }
    assert.deepEqual(cache(`/sites/${TENANT}/index.html`), revalidate);
  });

  it('é exatamente o que as regras dão para o arquivo servido, e o resto da resposta fica', () => {
    const origin = { 'content-type': { value: 'text/html; charset=utf-8' }, etag: { value: '"abc"' } };
    const result = onResponse(HOST, '/login', { ...origin });
    const expected = { ...origin };
    for (const rule of RULES) {
      if (rule.glob !== '**') continue;
      for (const [name, value] of Object.entries(rule.headers)) {
        expected[name.toLowerCase()] = { value: value.replaceAll('{tenant}', TENANT) };
      }
    }
    assert.deepEqual(result.headers, expected);
    assert.equal(result.statusCode, 200);
  });

  it('decide o cliente como a viewer-request: fora dela, a resposta não muda', () => {
    for (const host of HOSTS) {
      const result = onResponse(host, '/', { etag: { value: '"x"' } });
      const changed = Object.keys(result.headers).length > 1;
      assert.equal(changed, expectedTenant(host) !== undefined, `Host ${JSON.stringify(host)}`);
    }
  });
});

describe('as duas funções e o deploy', () => {
  it('têm a mesma lista de extensões (as do Content-Type do deploy)', () => {
    const extensions = Object.keys(CONTENT_TYPES).sort();
    assert.deepEqual(plain(viewerRequest.FILE_EXTENSIONS).sort(), extensions);
    assert.deepEqual(plain(viewerResponse.FILE_EXTENSIONS).sort(), extensions);
  });

  it('cabem no teto de 10 KB do CloudFront', () => {
    assert.ok(Buffer.byteLength(REQUEST_CODE) <= MAX_FUNCTION_BYTES);
    assert.ok(Buffer.byteLength(RESPONSE_CODE) <= MAX_FUNCTION_BYTES);
  });

  // O runtime aceita ES 5.1 e só parte do que veio depois: as funções ficam no ES 5.1, sem exceção.
  it('só usam a sintaxe do ES 5.1', () => {
    const newer = new Set([
      ts.SyntaxKind.ArrowFunction,
      ts.SyntaxKind.TemplateExpression,
      ts.SyntaxKind.NoSubstitutionTemplateLiteral,
      ts.SyntaxKind.SpreadElement,
      ts.SyntaxKind.SpreadAssignment,
      ts.SyntaxKind.ObjectBindingPattern,
      ts.SyntaxKind.ArrayBindingPattern,
      ts.SyntaxKind.ForOfStatement,
      ts.SyntaxKind.ClassDeclaration,
      ts.SyntaxKind.ClassExpression,
      ts.SyntaxKind.AwaitExpression,
      ts.SyntaxKind.YieldExpression,
      ts.SyntaxKind.QuestionDotToken,
      ts.SyntaxKind.QuestionQuestionToken,
      ts.SyntaxKind.ComputedPropertyName,
      ts.SyntaxKind.ShorthandPropertyAssignment,
      ts.SyntaxKind.MethodDeclaration,
      ts.SyntaxKind.ImportDeclaration,
      ts.SyntaxKind.ExportDeclaration,
    ]);
    for (const [name, code] of [
      ['viewer-request.js', REQUEST_CODE],
      ['viewer-response.js', RESPONSE_CODE],
    ]) {
      const found = [];
      const visit = (node) => {
        if (newer.has(node.kind)) found.push(ts.SyntaxKind[node.kind]);
        if (ts.isVariableDeclarationList(node) && node.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) {
          found.push('let/const');
        }
        if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && node.arguments?.hasTrailingComma) {
          found.push('vírgula depois do último argumento');
        }
        if (ts.isFunctionLike(node) && node.parameters.hasTrailingComma)
          found.push('vírgula depois do último parâmetro');
        ts.forEachChild(node, visit);
      };
      visit(ts.createSourceFile(name, code, ts.ScriptTarget.ES5, true, ts.ScriptKind.JS));
      assert.deepEqual(found, [], name);
    }
  });
});

describe('gerador da linha HEADER_RULES', () => {
  it('a linha gerada da configuração é a da função', () => {
    assert.equal(headerRulesLine(hostingConfig()), findHeaderRulesLine(RESPONSE_CODE));
    assert.equal(withHeaderRules(RESPONSE_CODE, headerRulesLine(hostingConfig())), RESPONSE_CODE);
  });

  it('troca só a linha, e a função continua dentro do teto', () => {
    const other = RULES.map((rule) => ({ ...rule, headers: { ...rule.headers, 'X-Teste': 'sim' } }));
    const updated = withHeaderRules(RESPONSE_CODE, headerRulesLine(hostingConfig(other)));
    const changed = updated.split('\n').filter((line, index) => line !== RESPONSE_CODE.split('\n')[index]);
    assert.equal(changed.length, 1);
    assert.equal(plain(load(updated, 'gerada.js').HEADER_RULES)[1].headers['X-Teste'], 'sim');
    const huge = [{ glob: '**', headers: { 'X-Grande': `{tenant}${'x'.repeat(MAX_FUNCTION_BYTES)}` } }];
    assert.throws(() => withHeaderRules(RESPONSE_CODE, headerRulesLine(hostingConfig(huge))), /10240 bytes/);
  });

  it('exige uma linha HEADER_RULES, e só uma', () => {
    assert.throws(() => findHeaderRulesLine('var x = 1;\n'), /exatamente uma/);
    const twice = `${findHeaderRulesLine(RESPONSE_CODE)}\n${RESPONSE_CODE}`;
    assert.throws(() => findHeaderRulesLine(twice), /exatamente uma/);
  });

  it('entende só os globs `**` e `/pasta/**`', () => {
    for (const glob of ['**', '/assets/**', '/a/b-c_d.e/**']) assert.ok(isSupportedGlob(glob), glob);
    for (const glob of [
      '/**',
      '///**',
      '/assets/*.js',
      '**/*.js',
      '/assets/**/x',
      'assets/**',
      '/as*ts/**',
      '/a//**',
    ]) {
      assert.ok(!isSupportedGlob(glob), glob);
    }
  });

  it('recusa a configuração que a função não reproduziria', () => {
    const cases = [
      ['{"headers":[],"rewrites":[]}', /build único/],
      [hostingConfig().replace('{tenant}', 'verax'), /build único/],
      ['{tenant}', /não é JSON/],
      [
        JSON.stringify({ headers: RULES, rewrites: SPA_REWRITES, cleanUrls: true, x: '{tenant}' }),
        /só headers/,
      ],
      [JSON.stringify({ headers: RULES, rewrites: [] }), /reescrita/],
      [JSON.stringify({ headers: RULES, rewrites: [{ glob: '**', path: '/app.html' }] }), /reescrita/],
      [JSON.stringify({ headers: [], rewrites: SPA_REWRITES, x: '{tenant}' }), /só headers|headers vazio/],
      [hostingConfig([{ glob: '/assets/*.js', headers: { A: '{tenant}' } }]), /glob/],
      [hostingConfig([{ glob: '**', headers: { 'Nome Ruim': '{tenant}' } }]), /nome de cabeçalho/],
      [
        hostingConfig([{ glob: '**', headers: { 'X-Injetado': '{tenant}\r\nSet-Cookie: a=b' } }]),
        /valor inválido/,
      ],
      [hostingConfig([{ glob: '**', headers: { A: 1, B: '{tenant}' } }]), /valor inválido/],
      [hostingConfig([{ glob: '**', headers: { A: '{tenant}' }, extra: true }]), /fora do formato/],
    ];
    for (const [config, message] of cases) assert.throws(() => hostingHeaderRules(config), message, config);
  });
});
