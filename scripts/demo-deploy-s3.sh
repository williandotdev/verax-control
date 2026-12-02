#!/usr/bin/env bash
# Publica a demonstração do painel na AWS (infra/aws/envs/demo): o build de `pnpm --filter @verax/web build:demo` vai
# para o bucket da demonstração, e a CloudFront o serve em control.veraxsistemas.com.br. Substitui, na saída da GCP, a
# publicação no Firebase Hosting (scripts/firebase-hosting-deploy.mjs).
#
# Uso (na raiz do repositório, AWS CLI v2 com a credencial da conta Verax Plataforma no ambiente):
#   scripts/demo-deploy-s3.sh <pasta dist> <dist-hosting.json> <bucket> <distribuição>
#
# Os passos:
#   1. confere que os cabeçalhos do build são os da response headers policy da distribuição (infra/aws/envs/demo/
#      headers.json): se a CSP mudou, para antes de enviar qualquer arquivo (aplique o envs/demo com o headers.json novo);
#   2. envia /assets/ (nomes com hash) com cache de um ano, depois o resto com no-cache e o index.html por último;
#   3. apaga do bucket o que não é desta versão (o versionamento guarda a cópia por 30 dias);
#   4. invalida o cache da distribuição.
# Nenhuma credencial passa por aqui: o AWS CLI lê a dele.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "Uso: $0 <pasta dist> <dist-hosting.json> <bucket> <distribuição>" >&2
  exit 2
fi
dist=$1
hosting=$2
bucket=$3
distribution=$4
root=$(cd "$(dirname "$0")/.." && pwd)

[[ -f "$dist/index.html" ]] || { echo "Sem $dist/index.html: rode o build da demonstração antes." >&2; exit 1; }
[[ "$bucket" =~ ^[a-z0-9.-]{3,63}$ ]] || { echo "Bucket inválido." >&2; exit 2; }
[[ "$distribution" =~ ^[A-Z0-9]{8,20}$ ]] || { echo "Distribuição inválida." >&2; exit 2; }

# 1. Os cabeçalhos do build (regra `**`, sem o Cache-Control) têm de ser os da distribuição; o /assets/** só muda o
# cache, que vai em cada arquivo.
node --input-type=module - "$hosting" "$root/infra/aws/envs/demo/headers.json" <<'EOF'
import { readFileSync } from 'node:fs';
const [hostingFile, headersFile] = process.argv.slice(2);
const config = JSON.parse(readFileSync(hostingFile, 'utf8'));
const expected = JSON.parse(readFileSync(headersFile, 'utf8'));
const all = config.headers.find((rule) => rule.glob === '**');
const assets = config.headers.find((rule) => rule.glob === '/assets/**');
const { 'Cache-Control': cache, ...security } = all?.headers ?? {};
const same = JSON.stringify(security) === JSON.stringify(expected);
if (!same || cache !== 'no-cache' || assets?.headers['Cache-Control'] !== 'public, max-age=31536000, immutable') {
  console.error('Os cabeçalhos do build não são os de infra/aws/envs/demo/headers.json: atualize o arquivo e aplique o envs/demo antes de publicar.');
  process.exit(1);
}
EOF

# No Windows (Git Bash), o AWS CLI quer o caminho do Windows.
local_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
src=$(local_path "$dist")
long='public, max-age=31536000, immutable'

# 2. Os arquivos com hash primeiro (o index.html antigo continua achando os dele), depois o resto e o index.html.
if [[ -d "$dist/assets" ]]; then
  aws s3 sync "$(local_path "$dist/assets")" "s3://$bucket/assets" --only-show-errors --cache-control "$long"
fi
aws s3 sync "$src" "s3://$bucket" --only-show-errors --cache-control no-cache --exclude 'assets/*' --exclude index.html
aws s3 cp "$(local_path "$dist/index.html")" "s3://$bucket/index.html" --only-show-errors --cache-control no-cache \
  --content-type 'text/html; charset=utf-8'

# 3. O que sobrou da versão anterior (os arquivos desta já estão iguais no bucket, então nada é reenviado).
aws s3 sync "$src" "s3://$bucket" --only-show-errors --delete --exclude 'assets/*' --exclude index.html \
  --cache-control no-cache
if [[ -d "$dist/assets" ]]; then
  aws s3 sync "$(local_path "$dist/assets")" "s3://$bucket/assets" --only-show-errors --delete --cache-control "$long"
fi

# 4. O cache da CloudFront (um caminho curinga conta como um só).
id=$(aws cloudfront create-invalidation --distribution-id "$distribution" --paths '/*' --query Invalidation.Id \
  --output text)
aws cloudfront wait invalidation-completed --distribution-id "$distribution" --id "$id"
echo "Demonstração publicada (invalidação $id concluída)."
