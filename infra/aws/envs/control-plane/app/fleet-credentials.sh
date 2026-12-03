#!/bin/bash
# Credenciais da frota para o cp-worker (verax-cp-fleet-credentials.timer, a cada 20 minutos; envs/control-plane,
# fleet.tf). O host assume o papel `verax-cp-fleet` (esta conta) e, com ele, o `verax-fleet-operator` da conta Servidores,
# e grava as duas credenciais temporárias (1 hora) em /var/lib/verax-cp/fleet/credentials, no formato do arquivo de
# credenciais da AWS (perfis `plataforma` e `servidores`). Só o contêiner do cp-worker monta a pasta, só leitura; o papel
# da VM nunca chega a ele. Sem o parâmetro /verax-cp/fleet-servers-account, a frota está desligada e nada é gravado.
# Não imprime nenhum valor.
set -euo pipefail
umask 077

dir=/var/lib/verax-cp/fleet
# O usuário `node` da imagem do plano de controle (uid e gid 1000) lê o arquivo.
reader_gid=1000

region=$(TOKEN=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60') &&
  curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
export AWS_REGION=$region
account=$(aws sts get-caller-identity --query Account --output text)
if ! servers=$(aws ssm get-parameter --name /verax-cp/fleet-servers-account --query Parameter.Value --output text 2>/dev/null); then
  echo 'Sem /verax-cp/fleet-servers-account: a frota está desligada.'
  exit 0
fi
[[ $servers =~ ^[0-9]{12}$ ]] || {
  echo '/verax-cp/fleet-servers-account fora do formato (12 dígitos).' >&2
  exit 1
}

# Uma credencial: a chave, o segredo e o token, separados por tabulação.
assume() { # <arn do papel>
  aws sts assume-role --role-arn "$1" --role-session-name verax-cp-fleet --duration-seconds 3600 \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text
}

IFS=$'\t' read -r p_key p_secret p_token < <(assume "arn:aws:iam::$account:role/verax-cp/verax-cp-fleet")
IFS=$'\t' read -r s_key s_secret s_token < <(
  AWS_ACCESS_KEY_ID=$p_key AWS_SECRET_ACCESS_KEY=$p_secret AWS_SESSION_TOKEN=$p_token \
    assume "arn:aws:iam::$servers:role/verax/verax-fleet-operator"
)
for value in "$p_key" "$p_secret" "$p_token" "$s_key" "$s_secret" "$s_token"; do
  [[ $value =~ ^[A-Za-z0-9/+=]{16,2048}$ ]] || {
    echo 'O STS devolveu uma credencial fora do formato.' >&2
    exit 1
  }
done

install -d -m 0750 -o root -g "$reader_gid" "$dir"
tmp=$(mktemp "$dir/.credentials.XXXXXX")
trap 'rm -f "$tmp"' EXIT
printf '[plataforma]\naws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n\n[servidores]\naws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n' \
  "$p_key" "$p_secret" "$p_token" "$s_key" "$s_secret" "$s_token" >"$tmp"
chown "root:$reader_gid" "$tmp"
chmod 0440 "$tmp"
mv "$tmp" "$dir/credentials"
trap - EXIT
echo 'Credenciais da frota renovadas.'
