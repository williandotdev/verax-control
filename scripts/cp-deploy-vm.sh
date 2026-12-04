#!/bin/bash
# Roda na VM do plano de controle (infra/aws/envs/control-plane), como root, pelo Run Command (documento
# AWS-RunShellScript): o scripts/cp-deploy-ssm.sh manda este arquivo com os argumentos na segunda linha. Não fica na VM.
#
#   cp-deploy-vm.sh <tag> <volta: 1|0>
#
# Anota a tag que está no ar (o IMAGE do /opt/verax-cp/.env), roda o deploy.sh da VM com a tag nova e espera os três
# papéis (cp-public, cp-admin e cp-worker) no ar com a imagem dessa tag e o HEALTHCHECK da imagem (o /health) saudável.
# Se a tag nova não fica saudável e a volta está ligada, roda o deploy.sh com a tag anterior e espera do mesmo jeito.
# Imprime só as tags e o estado dos contêineres (as linhas verax-cp-* são lidas pelo cp-deploy-ssm.sh); nenhum valor de
# configuração. Termina com 0 só se a tag pedida ficou no ar e saudável.
set -euo pipefail

tag=${1:?uso: cp-deploy-vm.sh <tag> <volta: 1|0>}
rollback=${2:?uso: cp-deploy-vm.sh <tag> <volta: 1|0>}
[[ $tag =~ ^[0-9a-f]{7,40}$ ]] || {
  echo "Tag inválida: $tag" >&2
  exit 2
}

cd /opt/verax-cp

# A tag no ar, antes de o deploy.sh reescrever o .env (vazio na primeira implantação).
previous=$(sed -n 's/^IMAGE=.*:\([0-9a-f]\{7,40\}\)$/\1/p' .env 2>/dev/null || true)
echo "verax-cp-previous=$previous"

# Os três papéis no ar, cada um com a imagem da tag e o HEALTHCHECK saudável.
healthy() {
  local service id state
  for service in cp-public cp-admin cp-worker; do
    id=$(docker compose ps -q "$service" 2>/dev/null) || return 1
    [ -n "$id" ] || return 1
    state=$(docker inspect --format '{{.Config.Image}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id") ||
      return 1
    [[ $state == *":$1 healthy" ]] || return 1
  done
}

# A sonda da imagem roda a cada 30 s, depois de 30 s de partida: 3 minutos cobrem a partida e duas falhas seguidas.
deploy_and_wait() {
  ./deploy.sh "$1" || return 1
  for _ in $(seq 1 36); do
    if healthy "$1"; then
      echo "Versão $1 no ar: cp-public, cp-admin e cp-worker saudáveis."
      return 0
    fi
    sleep 5
  done
  docker compose ps --format '{{.Service}} {{.State}} {{.Status}}' || true
  return 1
}

if deploy_and_wait "$tag"; then
  echo "verax-cp-deployed=$tag"
  exit 0
fi

echo "A versão $tag não ficou saudável." >&2
if [ "$rollback" = 1 ] && [ -n "$previous" ] && [ "$previous" != "$tag" ]; then
  echo "Voltando para a versão anterior, $previous." >&2
  if deploy_and_wait "$previous"; then
    echo "verax-cp-rolled-back=$previous"
  else
    echo "A volta para $previous também não ficou saudável." >&2
  fi
fi
exit 1
