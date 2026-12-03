// Função viewer-request da demonstração na CloudFront (infra/aws/envs/demo), runtime cloudfront-js-2.0.
//
// Faz o que a regra `**` do Firebase Hosting fazia: toda rota da aplicação (caminho que não termina numa extensão de
// arquivo do painel, a mesma lista da função dos painéis, infra/aws/envs/panel/functions/viewer-request.js) vai para o
// /index.html. Um caminho de arquivo só passa com segmentos de letras, dígitos, `-`, `_`, `.` e `~`, sem segmento vazio e
// sem ponto no começo (nada de `..`, `%2F`, barra invertida ou `//`). Só o endereço da demonstração é servido: o
// domínio da própria CloudFront é 404. Só ES 5.1, que o runtime aceita por inteiro.

/* exported handler */

var DEMO_HOST = 'control.veraxsistemas.com.br';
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
  var uri = request.uri;
  if (host === undefined || host.value !== DEMO_HOST || typeof uri !== 'string' || uri.charAt(0) !== '/') {
    return notFound();
  }
  if (FILE_EXTENSIONS.indexOf(fileExtension(uri)) === -1) {
    request.uri = '/index.html';
    return request;
  }
  if (!isSafeFilePath(uri)) return notFound();
  return request;
}
