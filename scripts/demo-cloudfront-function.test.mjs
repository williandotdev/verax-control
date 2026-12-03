// A função viewer-request da demonstração na CloudFront (infra/aws/envs/demo/functions). Roda como na CloudFront: um
// script em modo estrito, num contexto do Node só dele, com eventos no formato da CloudFront. A ligação com o build (os
// cabeçalhos e a lista de extensões) fica em apps/web/src/hosting-demo-aws.test.ts.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { runInNewContext } from 'node:vm';

const CODE = readFileSync(
  new URL('../infra/aws/envs/demo/functions/viewer-request.js', import.meta.url),
  'utf8',
);
const context = {};
runInNewContext(`'use strict';\n${CODE}`, context, { filename: 'viewer-request.js', timeout: 1000 });
const plain = (value) => JSON.parse(JSON.stringify(value));

const DEMO = 'control.veraxsistemas.com.br';
const run = (uri, host = DEMO) =>
  plain(
    context.handler({
      version: '1.0',
      context: { eventType: 'viewer-request' },
      request: {
        method: 'GET',
        uri,
        querystring: {},
        headers: host === null ? {} : { host: { value: host } },
        cookies: {},
      },
    }),
  );

describe('viewer-request da demonstração', () => {
  it('rotas da aplicação vão para o index.html', () => {
    for (const uri of ['/', '/login', '/cadastros/regras', '/postura/', '/a.b/c']) {
      assert.equal(run(uri).uri, '/index.html', uri);
    }
  });

  it('arquivos do build passam como estão', () => {
    for (const uri of [
      '/index.html',
      '/assets/index-Abc_123.js',
      '/assets/app.css',
      '/mockServiceWorker.js',
      '/favicon.svg',
    ]) {
      assert.equal(run(uri).uri, uri, uri);
    }
  });

  it('caminho de arquivo estranho é 404, sem chegar ao bucket', () => {
    for (const uri of [
      '/assets/../index.html',
      '/assets//x.js',
      '/.env.js',
      '/assets/%2e%2e/x.js',
      '/a\b.js',
    ]) {
      assert.equal(run(uri).statusCode, 404, uri);
    }
  });

  it('só o endereço da demonstração é servido', () => {
    for (const host of [
      null,
      'd1xdv4izopxqsg.cloudfront.net',
      'meubilhete.control.veraxsistemas.com.br',
      'CONTROL.veraxsistemas.com.br',
      `${DEMO}:443`,
    ]) {
      assert.equal(run('/', host).statusCode, 404, String(host));
    }
  });
});
