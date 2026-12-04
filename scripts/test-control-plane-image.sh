#!/usr/bin/env bash
# Testa a imagem do plano de controle como ela roda no Cloud Run (CP-01): produção, raiz só leitura, sem
# capabilities, sem ganho de privilégio e usuário sem privilégio. Numa rede Docker isolada (sem internet), confere:
# - com ROLE=public, ROLE=worker e ROLE=admin, o processo sobe e /health responde 200;
# - com ROLE=admin, as telas do console estão na imagem (/app/console) e abrem sem sessão (a tela de login; o código é
#   o do repositório público), e a API do console não responde sem a sessão de um responsável;
# - o processo não é root e a raiz do contêiner não aceita escrita;
# - sem ROLE o processo não sobe, e a mensagem cita só o nome da variável;
# - sem OWNER_PRINCIPALS o cp-worker não sobe (em vez de recusar em silêncio as operações do responsável);
# - um valor inválido de segredo não aparece na mensagem de erro.
# Uso: scripts/test-control-plane-image.sh [imagem]   (padrão: verax-control-plane:teste). Precisa de Docker.
set -euo pipefail

image=${1:-verax-control-plane:teste}
run_id=verax-cp-teste-$$
network=$run_id

failures=0
expect() { # <descrição> <esperado (regex)> <obtido>
  if [[ $3 =~ ^($2)$ ]]; then
    printf 'ok     %s\n' "$1"
  else
    printf 'FALHA  %s (esperado %s, obtido %s)\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

cleanup() {
  docker rm -f "$run_id-public" "$run_id-worker" "$run_id-admin" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --internal "$network" >/dev/null

# Só NODE_ENV, como o Terraform dá aos serviços: TRUST_PROXY_HOPS fica no padrão do app (1, o front end do Cloud Run).
hardened=(--network "$network" --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL
  --security-opt no-new-privileges:true -e NODE_ENV=production)

# Requisição de dentro da rede isolada, pelo Node da própria imagem (a rede não tem saída para o host).
probe() { # <contêiner> [caminho]
  docker exec "$1" node -e "fetch('http://127.0.0.1:8080${2:-/health}').then(r => console.log(r.status)).catch(() => console.log(0))"
}

# O admin exige o projeto dos segredos do console e a lista de responsáveis (fictícios: projeto e e-mail de exemplo);
# o worker, a lista de responsáveis. Sem rede, os segredos nunca são lidos: só o login e o cadastro precisariam deles.
role_env() { # <papel>
  if [[ $1 == admin ]]; then
    printf '%s\n' -e ADMIN_SECRETS_PROJECT_ID=projeto-exemplo -e OWNER_PRINCIPALS=responsavel@example.com
  elif [[ $1 == worker ]]; then
    printf '%s\n' -e OWNER_PRINCIPALS=responsavel@example.com
  fi
}

for role in public worker admin; do
  name=$run_id-$role
  echo "== ROLE=$role"
  mapfile -t extra < <(role_env "$role")
  docker run -d --name "$name" "${hardened[@]}" -e ROLE="$role" "${extra[@]}" "$image" >/dev/null
  for _ in {1..30}; do
    [[ $(probe "$name" 2>/dev/null || true) == 200 ]] && break
    sleep 2
  done
  expect "/health ($role)" 200 "$(probe "$name")"
  expect "processo sem root ($role)" 1000 "$(docker exec "$name" id -u)"
  expect "raiz só leitura ($role)" 1 "$(docker exec "$name" sh -c 'touch /app/x 2>/dev/null && echo 0 || echo 1')"
done

echo "== Console do responsável (ROLE=admin)"
expect "telas do console na imagem" 0 "$(docker exec "$run_id-admin" sh -c 'test -f /app/console/index.html && echo 0 || echo 1')"
expect "sem source map no console" 0 "$(docker exec "$run_id-admin" sh -c 'ls /app/console/assets | grep -c "\.map$" || true')"
expect "tela do console sem sessão (o login)" 200 "$(probe "$run_id-admin" /)"
expect "API do console sem sessão" 401 "$(probe "$run_id-admin" /v1/admin/me)"

echo "== Configuração inválida"
output=$(docker run --rm "${hardened[@]}" "$image" 2>&1 || true)
expect "sem ROLE o processo não sobe e cita a variável" '.*ROLE: obrigatória e não definida.*' "$(tr '\n' ' ' <<<"$output")"

output=$(docker run --rm "${hardened[@]}" -e ROLE=worker "$image" 2>&1 || true)
expect "worker sem OWNER_PRINCIPALS não sobe e cita a variável" '.*OWNER_PRINCIPALS: obrigatória e não definida.*' "$(tr '\n' ' ' <<<"$output")"

# Chave de produção com STRIPE_LIVE=false: o erro cita a variável e nunca o valor (gerado aqui, nunca literal).
fake_key="sk_live_$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
output=$(docker run --rm "${hardened[@]}" -e ROLE=public -e STRIPE_SECRET_KEY="$fake_key" "$image" 2>&1 || true)
expect "chave de produção com STRIPE_LIVE=false é recusada" '.*STRIPE_SECRET_KEY: chave de produção com STRIPE_LIVE=false.*' "$(tr '\n' ' ' <<<"$output")"
if [[ $output == *"$fake_key"* ]]; then
  expect "o valor da chave não aparece na mensagem" 0 1
else
  expect "o valor da chave não aparece na mensagem" 0 0
fi

if ((failures > 0)); then
  echo "--- log do serviço público"
  docker logs "$run_id-public" 2>&1 | tail -20
  echo "$failures verificação(ões) falharam." >&2
  exit 1
fi
echo "Imagem do plano de controle aprovada."
