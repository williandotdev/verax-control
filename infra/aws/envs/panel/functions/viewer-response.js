// Função viewer-response dos painéis na CloudFront (infra/aws/envs/panel), runtime cloudfront-js-2.0.
//
// Põe em toda resposta de um painel os cabeçalhos que o Firebase Hosting punha: os de segurança (securityHeaders, em
// apps/web/src/build-guards.ts, mais o HSTS) e o Cache-Control (tudo revalidado; /assets/, com hash no nome, um ano).
// As regras estão em HEADER_RULES, os `headers` da configuração-modelo do build único (firebaseHostingConfig com a API
// https://api-{tenant}..., o dist-hosting.json do build), na mesma ordem e com a mesma regra de glob: a regra que vem
// depois prevalece. A linha é gerada por scripts/panel-cloudfront-function.mjs e não se edita à mão; o teste
// apps/web/src/hosting-cloudfront.test.ts a confere byte a byte. O marcador {tenant} vira o cliente do Host, para a CSP
// de cada painel liberar só a API dele.
//
// O caminho comparado com os globs é o do arquivo servido: o index.html para as rotas da aplicação (como decide a
// viewer-request, com a mesma lista de extensões), qualquer que seja o caminho que a CloudFront entregue no evento (o
// pedido ou o já com o prefixo do cliente). A CloudFront não roda esta função quando a origem responde 400 ou mais.
// Só ES 5.1. Testes: scripts/panel-cloudfront-function.test.mjs e apps/web/src/hosting-cloudfront.test.ts.

/* exported handler */

var PANEL_DOMAIN = 'control.veraxsistemas.com.br';
var SITES_PREFIX = '/sites/';
var TENANT_PLACEHOLDER = '{tenant}';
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
// prettier-ignore
var HEADER_RULES = [{"glob":"**","headers":{"Content-Security-Policy":"default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://api-{tenant}.veraxsistemas.com.br; frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=(), payment=(), usb=()","Cross-Origin-Opener-Policy":"same-origin","Strict-Transport-Security":"max-age=63072000; includeSubDomains","Cache-Control":"no-cache"}},{"glob":"/assets/**","headers":{"Cache-Control":"public, max-age=31536000, immutable"}}];

// Subdomínio de cliente (isTenantSlug, em tenant-address.ts), igual ao da viewer-request.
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

function tenantFromHost(host) {
  var dot = host.indexOf('.');
  if (dot <= 0 || host.slice(dot + 1) !== PANEL_DOMAIN) return undefined;
  var label = host.slice(0, dot);
  return isTenantSlug(label) ? label : undefined;
}

function fileExtension(uri) {
  var name = uri.slice(uri.lastIndexOf('/') + 1);
  var dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot + 1) : '';
}

// O caminho do arquivo servido, sem o prefixo do cliente.
function servedPath(uri, tenant) {
  var own = SITES_PREFIX + tenant + '/';
  if (uri.slice(0, own.length) === own) return uri.slice(own.length - 1);
  return FILE_EXTENSIONS.indexOf(fileExtension(uri)) === -1 ? '/index.html' : uri;
}

// Os dois globs do Firebase Hosting que o painel usa: `**` (tudo) e `/pasta/**` (o que está dentro da pasta).
function globMatches(glob, path) {
  if (glob === '**') return true;
  var prefix = glob.slice(0, glob.length - 2);
  return glob.slice(-3) === '/**' && path.slice(0, prefix.length) === prefix;
}

function handler(event) {
  var response = event.response;
  var host = event.request.headers.host;
  var tenant = host === undefined ? undefined : tenantFromHost(host.value);
  if (tenant === undefined) return response;
  var path = servedPath(event.request.uri, tenant);
  for (var r = 0; r < HEADER_RULES.length; r += 1) {
    var rule = HEADER_RULES[r];
    if (!globMatches(rule.glob, path)) continue;
    var names = Object.keys(rule.headers);
    for (var n = 0; n < names.length; n += 1) {
      var value = rule.headers[names[n]].split(TENANT_PLACEHOLDER).join(tenant);
      response.headers[names[n].toLowerCase()] = { value: value };
    }
  }
  return response;
}
