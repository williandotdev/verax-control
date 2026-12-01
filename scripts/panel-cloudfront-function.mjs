// Gera a linha HEADER_RULES da função viewer-response dos painéis na CloudFront
// (infra/aws/envs/panel/functions/viewer-response.js) a partir da configuração-modelo do build único: o
// `dist-hosting.json` que o build do painel grava ao lado do `dist` (firebaseHostingConfig com
// VITE_API_URL=https://api-{tenant}.veraxsistemas.com.br). Os cabeçalhos que a CloudFront põe são, assim, os mesmos
// que o Firebase Hosting punha, sem cópia à mão; apps/web/src/hosting-cloudfront.test.ts confere byte a byte e falha
// quando a CSP do painel muda e a função não foi gerada de novo.
//
// Uso (na raiz do repositório):
//   VITE_API_URL='https://api-{tenant}.veraxsistemas.com.br' pnpm --filter @verax/web build
//   node scripts/panel-cloudfront-function.mjs apps/web/dist-hosting.json
// Depois, `terraform apply` em infra/aws/envs/panel publica a função (docs/runbooks/painel-na-aws.md).
//
// Os mesmos auxiliares servem ao deploy (scripts/panel-deploy-s3.mjs), que confere se a função no ar tem os cabeçalhos
// do bundle que vai publicar.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const VIEWER_RESPONSE_FILE = fileURLToPath(
  new URL('../infra/aws/envs/panel/functions/viewer-response.js', import.meta.url),
);
export const HEADER_RULES_PREFIX = 'var HEADER_RULES = ';
/** O teto de código de uma função do CloudFront (10 KB). */
export const MAX_FUNCTION_BYTES = 10 * 1024;
const TENANT_PLACEHOLDER = '{tenant}';
/** A única regra de reescrita que a viewer-request implementa: a aplicação de página única. */
const SPA_REWRITES = JSON.stringify([{ glob: '**', path: '/index.html' }]);
const GLOB_SEGMENT = /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,100}$/;

/** Os globs que a função entende: `**` e `/pasta/**` (pastas com nome simples, sem curinga no meio). */
export function isSupportedGlob(glob) {
  if (glob === '**') return true;
  if (!glob.startsWith('/') || !glob.endsWith('/**') || glob.length < 5) return false;
  return glob
    .slice(1, -3)
    .split('/')
    .every((segment) => GLOB_SEGMENT.test(segment));
}

function fail(reason) {
  throw new Error(`configuração do painel recusada: ${reason}`);
}

const isPlainObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Quebra de linha, NUL e afins: num valor de cabeçalho, abririam espaço para injetar outro cabeçalho. */
const hasControlCharacter = (value) =>
  [...value].some((char) => char.charCodeAt(0) < 0x20 || char.charCodeAt(0) === 0x7f);

/**
 * Confere a configuração-modelo e devolve os `headers` dela. Recusa o que a função não reproduziria: uma configuração
 * sem o marcador `{tenant}` (de destino único), outro glob, outra reescrita, cabeçalho com nome estranho ou valor com
 * quebra de linha.
 */
export function hostingHeaderRules(configText) {
  if (!configText.includes(TENANT_PLACEHOLDER)) fail('não é do build único (falta o marcador {tenant})');
  let config;
  try {
    config = JSON.parse(configText);
  } catch {
    fail('não é JSON');
  }
  if (!isPlainObject(config) || Object.keys(config).sort().join() !== 'headers,rewrites') {
    fail('esperado só headers e rewrites');
  }
  if (JSON.stringify(config.rewrites) !== SPA_REWRITES) {
    fail(
      `a função viewer-request só implementa a reescrita ${SPA_REWRITES}; reveja-a antes de mudar o rewrites`,
    );
  }
  if (!Array.isArray(config.headers) || config.headers.length === 0) fail('headers vazio');
  for (const rule of config.headers) {
    if (!isPlainObject(rule) || Object.keys(rule).sort().join() !== 'glob,headers')
      fail('regra fora do formato');
    if (typeof rule.glob !== 'string' || !isSupportedGlob(rule.glob)) {
      fail(`glob que a função não entende: ${JSON.stringify(rule.glob)}`);
    }
    if (!isPlainObject(rule.headers)) fail('headers de uma regra fora do formato');
    for (const [name, value] of Object.entries(rule.headers)) {
      if (!HEADER_NAME.test(name)) fail(`nome de cabeçalho inválido: ${JSON.stringify(name)}`);
      if (typeof value !== 'string' || hasControlCharacter(value)) fail(`valor inválido em ${name}`);
    }
  }
  return config.headers;
}

/** A linha da função com as regras: o JSON compacto dos `headers`, na ordem da configuração. */
export function headerRulesLine(configText) {
  return `${HEADER_RULES_PREFIX}${JSON.stringify(hostingHeaderRules(configText))};`;
}

/** A linha HEADER_RULES de um código de função (a única que começa com o prefixo). */
export function findHeaderRulesLine(code) {
  const lines = code.split(/\r?\n/).filter((line) => line.startsWith(HEADER_RULES_PREFIX));
  if (lines.length !== 1) throw new Error('a função não tem exatamente uma linha HEADER_RULES');
  return lines[0];
}

/** O código da função com a linha HEADER_RULES trocada, dentro do teto de tamanho do CloudFront. */
export function withHeaderRules(code, line) {
  const current = findHeaderRulesLine(code);
  const updated = code.replace(current, () => line);
  if (Buffer.byteLength(updated, 'utf8') > MAX_FUNCTION_BYTES) {
    throw new Error(`a função passaria de ${MAX_FUNCTION_BYTES} bytes, o teto do CloudFront`);
  }
  return updated;
}

function main() {
  const [configFile, ...rest] = process.argv.slice(2);
  if (!configFile || rest.length > 0) {
    console.error('Uso: node scripts/panel-cloudfront-function.mjs <dist-hosting.json>');
    process.exit(2);
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- configuração do build passada na linha de comando
  const line = headerRulesLine(readFileSync(configFile, 'utf8'));
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, relativo a este script
  const code = readFileSync(VIEWER_RESPONSE_FILE, 'utf8');
  const updated = withHeaderRules(code, line);
  if (updated === code) {
    console.log('A função viewer-response já tem os cabeçalhos desta configuração.');
    return;
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- caminho fixo, relativo a este script
  writeFileSync(VIEWER_RESPONSE_FILE, updated);
  console.log('Função viewer-response gerada de novo: aplique o Terraform de infra/aws/envs/panel.');
}

if (import.meta.main) {
  try {
    main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
