#!/usr/bin/env bash
# Implanta uma versão do plano de controle na VM da AWS (infra/aws/envs/control-plane) pelo Run Command: manda o
# scripts/cp-deploy-vm.sh (o deploy.sh da VM, a espera pelos três papéis saudáveis e a volta para a versão anterior) com o
# documento AWS-RunShellScript, espera o fim e mostra a saída. Usado pelo .github/workflows/plano-controle.yml, com as
# credenciais do papel verax-cp-deployer (que só roda esse documento e só nessa VM).
#
#   cp-deploy-ssm.sh <instância> <tag> [--sem-volta]
#
# --sem-volta: não volta para a versão anterior se a tag pedida falhar (a própria volta, depois de o /health público
# falhar). Em $GITHUB_OUTPUT, quando existe: previous=<tag que estava no ar> e rolled_back=<tag>, se voltou. Termina com
# 0 só se o comando na VM terminou com sucesso.
set -euo pipefail

instance=${1:?uso: cp-deploy-ssm.sh <instância> <tag> [--sem-volta]}
tag=${2:?uso: cp-deploy-ssm.sh <instância> <tag> [--sem-volta]}
rollback=1
[ "${3:-}" = --sem-volta ] && rollback=0
[[ $instance =~ ^i-[0-9a-f]{8,17}$ ]] || {
  echo "::error::ID de instância inválido: $instance" >&2
  exit 2
}
[[ $tag =~ ^[0-9a-f]{7,40}$ ]] || {
  echo "::error::Tag inválida: $tag" >&2
  exit 2
}

here=$(cd "$(dirname "$0")" && pwd)
params=$(mktemp)
trap 'rm -f "$params"' EXIT

# O AWS-RunShellScript grava as linhas num arquivo e o executa: a primeira linha (o shebang) escolhe o bash, a segunda
# entrega os argumentos (já conferidos acima) e o resto é o cp-deploy-vm.sh. O prazo de execução (15 min) cobre o pull,
# a partida e, se for o caso, a volta.
{
  echo '#!/bin/bash'
  printf 'set -- %s %s\n' "$tag" "$rollback"
  tail -n +2 "$here/cp-deploy-vm.sh"
} | jq -Rn '{commands: [inputs], executionTimeout: ["900"]}' >"$params"

command_id=$(aws ssm send-command \
  --instance-ids "$instance" \
  --document-name AWS-RunShellScript \
  --comment "plano-controle $tag (execucao ${GITHUB_RUN_ID:-manual})" \
  --timeout-seconds 120 \
  --parameters "file://$params" \
  --query Command.CommandId --output text)
echo "Comando $command_id enviado para $instance (versão $tag)."

# Até ~17 minutos (o prazo do comando mais a entrega). Logo depois do envio, a invocação pode ainda não existir; um
# erro que se repete por um minuto (sem permissão, por exemplo) para a espera.
status=Pending
errors=0
for _ in $(seq 1 200); do
  sleep 5
  if ! status=$(aws ssm get-command-invocation --command-id "$command_id" --instance-id "$instance" \
    --query Status --output text 2>/dev/null); then
    errors=$((errors + 1))
    [ "$errors" -lt 12 ] || {
      echo "::error::Não foi possível acompanhar o comando $command_id." >&2
      exit 1
    }
    status=Pending
    continue
  fi
  errors=0
  case $status in
  Pending | InProgress | Delayed) ;;
  *) break ;;
  esac
done

stdout=$(aws ssm get-command-invocation --command-id "$command_id" --instance-id "$instance" \
  --query StandardOutputContent --output text)
stderr=$(aws ssm get-command-invocation --command-id "$command_id" --instance-id "$instance" \
  --query StandardErrorContent --output text)

# A saída da VM entra no log sem virar comando do workflow.
stop=$(openssl rand -hex 16)
echo "::group::Saída do comando na VM ($status)"
echo "::stop-commands::$stop"
printf '%s\n' "$stdout"
[ -z "$stderr" ] || printf '%s\n' "$stderr"
echo "::$stop::"
echo "::endgroup::"

previous=$(sed -n 's/^verax-cp-previous=\([0-9a-f]\{7,40\}\)$/\1/p' <<<"$stdout" | head -n 1)
rolled_back=$(sed -n 's/^verax-cp-rolled-back=\([0-9a-f]\{7,40\}\)$/\1/p' <<<"$stdout" | head -n 1)
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "previous=$previous"
    echo "rolled_back=$rolled_back"
  } >>"$GITHUB_OUTPUT"
fi

if [ "$status" != Success ]; then
  if [ -n "$rolled_back" ]; then
    echo "::error::A versão $tag falhou na VM ($status); a versão anterior, $rolled_back, voltou ao ar." >&2
  else
    echo "::error::A versão $tag falhou na VM ($status), sem volta para a versão anterior." >&2
  fi
  exit 1
fi
echo "Versão $tag no ar."
