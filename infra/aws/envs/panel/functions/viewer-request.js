// Função viewer-request dos painéis na CloudFront (infra/aws/envs/panel), runtime cloudfront-js-2.0.
//
// Uma distribuição para todos os painéis (<cliente>.control.veraxsistemas.com.br) e um bucket com uma pasta por
// cliente (sites/<cliente>/). Antes do cache, esta função:
//   1. tira o cliente do Host pela regra do subdomínio do painel (tenantFromHostname, em
//      apps/web/src/lib/tenant-address.ts): qualquer outro endereço, inclusive o domínio da própria CloudFront, é 404;
//   2. manda as rotas da aplicação para o index.html (a regra `**` do Firebase Hosting): todo caminho que não termina
//      numa extensão de arquivo do painel (FILE_EXTENSIONS, as mesmas do deploy, scripts/panel-deploy-s3.mjs);
//   3. põe o prefixo /sites/<cliente>. Um caminho de arquivo só passa com segmentos de letras, dígitos, `-`, `_`, `.`
//      e `~`, sem segmento vazio e sem ponto no começo (nada de `..`, `%2F`, barra invertida ou `//`): o pedido nunca
//      sai da pasta do cliente.
// O cache guarda o caminho já com o prefixo, então cada cliente tem os seus objetos. Só ES 5.1, que o runtime aceita
// por inteiro. Testes: scripts/panel-cloudfront-function.test.mjs e apps/web/src/hosting-cloudfront.test.ts.

/* exported handler */

var PANEL_DOMAIN = 'control.veraxsistemas.com.br';
var SITES_PREFIX = '/sites/';
var FILE_EXTENSIONS = [
  'avif',
  'css',
  'gif',
  'html',
  'ico',
  'jpeg',
  'jpg',
  'js',
  'json',
  'mjs',
  'png',
  'svg',
  'ttf',
  'txt',
  'webmanifest',
  'webp',
  'woff',
  'woff2',
  'xml',
  'yaml',
  'yml',
];
var SAFE_SEGMENT = /^[A-Za-z0-9_~-][A-Za-z0-9._~-]*$/;

// Subdomínio de cliente: 3 a 16 caracteres entre a-z, 0-9 e -, começando por letra, terminando em letra ou dígito, sem
// hífen na 3.ª e na 4.ª posições (isTenantSlug, em tenant-address.ts).
function isTenantSlug(value) {
  if (value.length < 3 || value.length > 16) return false;
  if (value.charAt(2) === '-' && value.charAt(3) === '-') return false;
  var last = value.length - 1;
  for (var index = 0; index <= last; index += 1) {
    var c = value.charAt(index);
    if (c >= 'a' && c <= 'z') continue;
    if (index === 0) return false;
    if (c >= '0' && c <= '9') continue;
    if (c === '-' && index !== last) continue;
    return false;
  }
  return true;
}

// O cliente de <cliente>.control.veraxsistemas.com.br; qualquer outra forma devolve undefined (rótulos a mais, o
// domínio sem cliente, maiúscula, porta, ponto final).
function tenantFromHost(host) {
  var dot = host.indexOf('.');
  if (dot <= 0 || host.slice(dot + 1) !== PANEL_DOMAIN) return undefined;
  var label = host.slice(0, dot);
  return isTenantSlug(label) ? label : undefined;
}

// A extensão do último segmento, sem o ponto ('' se não houver, ou se o nome começar por ponto).
function fileExtension(uri) {
  var name = uri.slice(uri.lastIndexOf('/') + 1);
  var dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot + 1) : '';
}

function isSafeFilePath(uri) {
  var segments = uri.slice(1).split('/');
  for (var index = 0; index < segments.length; index += 1) {
    if (!SAFE_SEGMENT.test(segments[index])) return false;
  }
  return true;
}

function notFound() {
  return {
    statusCode: 404,
    statusDescription: 'Not Found',
    headers: {
      'cache-control': { value: 'no-store' },
      'x-content-type-options': { value: 'nosniff' },
    },
  };
}

function handler(event) {
  var request = event.request;
  var host = request.headers.host;
  var tenant = host === undefined ? undefined : tenantFromHost(host.value);
  var uri = request.uri;
  if (tenant === undefined || typeof uri !== 'string' || uri.charAt(0) !== '/') return notFound();
  if (FILE_EXTENSIONS.indexOf(fileExtension(uri)) === -1) {
    request.uri = SITES_PREFIX + tenant + '/index.html';
    return request;
  }
  if (!isSafeFilePath(uri)) return notFound();
  request.uri = SITES_PREFIX + tenant + uri;
  return request;
}
