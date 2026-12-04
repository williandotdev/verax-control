#!/bin/bash
# Deploy do plano de controle na VM (roda como root, pelo Run Command, em /opt/verax-cp com o docker-compose.yml e o
# Caddyfile ao lado). Grava os arquivos de ambiente a partir do SSM, entra no ECR com o papel da VM, baixa a imagem da
# tag pedida e sobe a pilha. Não imprime nenhum valor.
#
#   deploy.sh <tag> [--so-env]     (--so-env: só grava os arquivos, para a importação do banco antes do primeiro up)
#
# Os parâmetros (String ou SecureString), um por variável, com o nome da variável no fim do caminho:
#   /verax-cp/db-password            senha do Postgres (vai para o db e, como parte da conexão, para os três papéis)
#   /verax-cp/comum/<VARIÁVEL>       para os três papéis      -> .env.comum
#   /verax-cp/public/<VARIÁVEL>      só o cp-public           -> .env.public
#   /verax-cp/admin/<VARIÁVEL>       só o cp-admin            -> .env.admin
#   /verax-cp/worker/<VARIÁVEL>      só o cp-worker           -> .env.worker
# Cada valor ocupa uma linha só (chaves em base64url ou JWK de uma linha, nunca PEM com quebras).
#
# Os responsáveis vão nos DOIS papéis, com a mesma lista (e-mails separados por vírgula):
#   /verax-cp/admin/OWNER_PRINCIPALS     quem entra no console
#   /verax-cp/worker/OWNER_PRINCIPALS    quem o cp-worker aceita como responsável: o `actor` de toda operação pedida
#                                        pelo console (frota, clientes, revelação...) tem de estar nela
# Sem a do worker, o cp-worker não sobe (desde 04/12/2026; antes, subia e recusava o console com 403). Pessoa nova
# no console: acrescente nas duas e rode o deploy.sh de novo; só na do admin, o console abre e o cp-worker recusa
# (log `worker_caller_refused`, `reason: actor_not_owner`).
set -euo pipefail

tag=${1:?uso: deploy.sh <tag> [--so-env]}
only_env=${2:-}
[[ $tag =~ ^[0-9a-f]{7,40}$ ]] || {
  echo "Tag inválida: $tag" >&2
  exit 2
}

cd /opt/verax-cp
region=$(TOKEN=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60') &&
  curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
account=$(aws sts get-caller-identity --query Account --output text)
registry="$account.dkr.ecr.$region.amazonaws.com"

umask 077

# Grava um arquivo de ambiente a partir de um prefixo do SSM (sem descer em subpastas).
write_env() {
  local prefix=$1 file=$2 tmp names
  tmp=$(mktemp "/opt/verax-cp/.env.XXXXXX")
  # shellcheck disable=SC2064
  trap "rm -f '$tmp'" RETURN
  names=$(aws ssm get-parameters-by-path --region "$region" --path "$prefix" --with-decryption \
    --query 'Parameters[].Name' --output text)
  for name in $names; do
    local var=${name##*/} value
    [[ $var =~ ^[A-Z][A-Z0-9_]*$ ]] || {
      echo "Nome de variável inválido em $name" >&2
      return 1
    }
    value=$(aws ssm get-parameter --region "$region" --name "$name" --with-decryption --query Parameter.Value \
      --output text)
    if [[ $value == *"'"* || $value == *$'\n'* ]]; then
      echo "Valor com aspas simples ou quebra de linha em $name (use base64url)" >&2
      return 1
    fi
    printf "%s='%s'\n" "$var" "$value" >>"$tmp"
  done
  mv "$tmp" "$file"
}

db_password=$(aws ssm get-parameter --region "$region" --name /verax-cp/db-password --with-decryption \
  --query Parameter.Value --output text)
[[ $db_password =~ ^[A-Za-z0-9_-]{24,}$ ]] || {
  echo "Falta /verax-cp/db-password (ou fora do formato: base64url, 24+ caracteres)" >&2
  exit 1
}

tmp=$(mktemp /opt/verax-cp/.env.XXXXXX)
{
  echo "IMAGE=$registry/verax-control-plane/control-plane:$tag"
  printf "DB_PASSWORD='%s'\n" "$db_password"
} >"$tmp"
mv "$tmp" .env

write_env /verax-cp/comum .env.comum
# A conexão do Postgres é a mesma para os três papéis e sai da senha acima (o host é o contêiner db).
printf "DATABASE_URL='postgres://verax_cp:%s@db:5432/verax_cp'\n" "$db_password" >>.env.comum
write_env /verax-cp/public .env.public
write_env /verax-cp/admin .env.admin
write_env /verax-cp/worker .env.worker
unset db_password
[ "$only_env" = --so-env ] && exit 0

aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "$registry" >/dev/null
docker compose pull --quiet
docker compose up -d --remove-orphans
docker compose ps --format '{{.Service}} {{.State}} {{.Status}}'
