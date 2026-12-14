#!/bin/bash
# Testes do nó na AWS no pacote do nó (NODE_PLATFORM=aws, a EC2 da Verax), sem root e sem tocar na máquina nem na
# nuvem. No CI:
#   bash infra/node/tests/aws-node-test.sh
#
# O install.sh, o start.sh e o backup.sh rodam numa pasta temporária que faz o papel da raiz (/etc/verax, /opt/verax,
# /var/lib/verax, /run/verax e /etc/systemd/system viram caminhos dentro dela), com o pacote como o release o monta
# (infra/node mais os scripts do Wazuh; os do Wazuh que falam com os contêineres e o aws-token.sh são trocados por
# simulados que só anotam a chamada). Os comandos que mexem na máquina ou na nuvem (docker, systemctl, iptables,
# ip6tables, chown, id, gcloud, curl e aws) são simulados e anotam cada chamada; o gcloud e o curl falham sempre: no nó
# na AWS, nada fala com a GCP. O openssl, o base64 e o resto são os de verdade.
#
# Cenários: o install.sh (a guarda do metadata da EC2 e o verax-node de systemd/aws, sem a guarda dos nós da GCP nem a da
# VM própria, sem o atualizador, com o timer das sessões da AWS, a chave do cofre gerada no cofre local) e as recusas
# (célula, agentes, imagens fora do GHCR, o ExternalId, o papel da instância e a região fora do formato, o bucket de
# backups inválido); o start.sh up com o cofre local, NODE_PLATFORM=aws, o ExternalId e o papel da instância na API e no
# worker, sem o estado nos guest attributes, sem o tópico do sink, sem o ID da conta de serviço e com a sincronização
# com o plano de controle no modo cliente (só CONTROL_PLANE_SYNC, sem chave do nó: a identidade é o papel da
# instância); a guarda da EC2 com a exceção só do worker; o primeiro acesso com as
# duas senhas em arquivos só de root; o wazuh-up; e o backup local e no S3 (o envio que falha deixa o dump e sai com
# erro).
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
repo_root=$(cd "$here/../.." && pwd)
scenario=ambiente

fail() {
  echo "FALHOU ($scenario): $*" >&2
  exit 1
}

[[ $(id -u) != 0 ]] || fail "rode como usuário comum"
for tool in openssl base64 install sed grep; do
  command -v "$tool" >/dev/null || fail "falta $tool"
done
real_install=$(command -v install)

work=$(readlink -f "$(mktemp -d)")
trap 'rm -rf "$work"' EXIT
case $work in
  */etc/verax* | */opt/verax* | */var/lib/verax* | */run/verax* | */etc/systemd/*) fail "pasta temporária num caminho que o teste troca: $work" ;;
esac
mkdir -p "$work/bin"

stub() {
  {
    # shellcheck disable=SC2016 # o simulado lê a variável quando roda, não quando é escrito
    printf '#!/bin/bash\nset -euo pipefail\nstate=$VERAX_TEST_STATE\n'
    cat
  } >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
# No nó na AWS, nada fala com a GCP nem com o metadata do Google.
for tool in gcloud curl; do
  stub "$tool" <<EOF
echo "$tool \$*" >>"\$state/proibido.log"
exit 1
EOF
done
# O AWS CLI do host: anota (nenhum argumento é segredo) e, no `s3 cp`, copia o arquivo para o "bucket" do cenário, ou
# falha com o erro do cenário.
stub aws <<'EOF'
printf 'aws %s\n' "$*" >>"$state/aws.log"
if [[ $1 == s3 && $2 == cp ]]; then
  if [[ -e $state/s3-fails ]]; then echo 'upload failed: An error occurred (AccessDenied) (simulado)' >&2; exit 1; fi
  mkdir -p "$state/s3"
  cp "${@: -2:1}" "$state/s3/"
fi
EOF
# docker: anota. O `config --images` não lista nada; o pg_dump do backup imprime um dump; o `run` do bootstrap (primeiro
# acesso) anota o ambiente que o contêiner receberia e deixa na pasta montada as senhas do cenário.
stub docker <<'EOF'
printf 'docker %s\n' "$*" >>"$state/docker.log"
args=("$@")
if [[ " $* " == *' pg_dump '* ]]; then echo 'dump-de-teste'; exit 0; fi
# A conferência do metadata de dentro do Wazuh: sem resposta (000), como com a guarda.
if [[ " $* " == *'//169.254.169.254/'* ]]; then printf 000; exit 0; fi
if [[ ${args[-1]} == bootstrap && " $* " == *' run --rm -T '* ]]; then
  mount='' names=()
  for ((i = 0; i < ${#args[@]}; i++)); do
    case ${args[i]} in
      -v) mount=${args[i + 1]} ;;
      -e) names+=("${args[i + 1]}") ;;
    esac
  done
  for name in "${names[@]}"; do printf '%s=%s\n' "$name" "${!name-<ausente>}"; done >"$state/bootstrap-env"
  dir=${mount%%:*}
  printf '{"email":"admin@cliente-demo-a.example","password":"Abcde-Fghij-Kmnop-Qrstu","expiresAt":"2026-11-25T12:00:00.000Z"}' \
    >"$dir/admin-bootstrap.json"
  printf '{"email":"suporte@verax.example","password":"Vwxyz-Abcde-Fghij-Kmnop","expiresAt":"2026-11-25T12:00:00.000Z"}' \
    >"$dir/support-bootstrap.json"
fi
EOF
# A guarda do metadata: o iptables e o ip6tables anotam (o conteúdo da transação do restore também). A regra ainda não
# existe: o -C falha, e o script a insere. tests/aws-metadata-guard-test.sh testa o script de verdade, num espaço de
# nomes de rede próprio.
for tool in iptables ip6tables; do
  stub "$tool" <<EOF
echo "$tool \$*" >>"\$state/iptables.log"
[[ \$1 != -C ]]
EOF
  stub "$tool-restore" <<EOF
echo "$tool-restore \$*" >>"\$state/iptables.log"
cat >>"\$state/iptables.log"
EOF
done
stub systemctl <<'EOF'
echo "systemctl $*" >>"$state/systemctl.log"
EOF
stub chown <<'EOF'
echo "chown $*" >>"$state/chown.log"
EOF
stub id <<'EOF'
echo 0
EOF
stub install <<EOF
args=()
while ((\$#)); do
  case \$1 in
    -o | -g) shift 2 ;;
    *) args+=("\$1"); shift ;;
  esac
done
exec "$real_install" "\${args[@]}"
EOF

# O pacote como o release o monta (node-release.sh package), com os caminhos trocados. Os scripts que falam com os
# contêineres do Wazuh e o aws-token.sh viram simulados que anotam.
pkg=$work/pkg
cp -R "$here" "$pkg"
mkdir -p "$pkg/wazuh/config"
cp -R "$repo_root/infra/wazuh/scripts" "$pkg/wazuh/"
cp -R "$repo_root/infra/wazuh/config/indexer" "$repo_root/infra/wazuh/config/manager" "$pkg/wazuh/config/"
# shellcheck disable=SC2016 # o simulado lê a variável quando roda
simulated='#!/bin/bash\necho "%s" >>"$VERAX_TEST_STATE/wazuh.log"\n'
for script in security-admin.sh configure-indexer.sh init-api-users.sh smoke-test.sh; do
  # shellcheck disable=SC2059 # o formato é o simulado acima
  printf "$simulated" "$script" >"$pkg/wazuh/scripts/$script"
done
for script in aws-token.sh wazuh-apply.sh; do
  # shellcheck disable=SC2059 # idem
  printf "$simulated" "$script" >"$pkg/bin/$script"
done
# O wazuh-apply.sh também anota no docker.log: a ordem das chamadas dele com a parada e a partida do manager.
# shellcheck disable=SC2016 # idem
printf 'echo wazuh-apply.sh >>"$VERAX_TEST_STATE/docker.log"\n' >>"$pkg/bin/wazuh-apply.sh"

EXTERNAL_ID=verax-cliente-demo-a-0001
NODE_ROLE_ARN=arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a

root='' state=''
new_node() { # [CHAVE=valor...] (linhas a mais ou trocadas no node.conf; CHAVE= sem valor tira a linha)
  root=$work/root-$RANDOM$RANDOM
  state=$root.state
  mkdir -p "$state" "$root/tmp" "$root/etc/systemd/system"
  cp -R "$pkg" "$root/pkg"
  local file line
  for file in "$root/pkg/bin/install.sh" "$root/pkg/bin/start.sh" "$root/pkg/bin/backup.sh"; do
    sed -i -e "s#/etc/verax#$root/etc/verax#g" -e "s#/opt/verax#$root/opt/verax#g" \
      -e "s#/var/lib/verax#$root/var/lib/verax#g" -e "s#/run/verax#$root/run/verax#g" \
      -e "s#/etc/systemd/system#$root/etc/systemd/system#g" "$file"
  done
  # O node.conf que o verax-install.sh --aws escreve.
  cat >"$root/node.conf" <<EOF
NODE_PLATFORM=aws
AWS_SSM_PREFIX=/verax/nodes/cliente-demo-a
AWS_NODE_REGION=us-east-1
AWS_READER_EXTERNAL_ID=$EXTERNAL_ID
AWS_NODE_ROLE_ARN=$NODE_ROLE_ARN
IMAGES_REPOSITORY=ghcr.io/dono-teste/verax-teste
WEB_ORIGIN=https://cliente-demo-a.control.example.com
API_ORIGIN=https://api-cliente-demo-a.example.com
MAIL_TRANSPORT=smtp
MAIL_FROM=nao-responda@example.com
SMTP_HOST=smtp.example.com
SMTP_PORT=465
SMTP_USER=nao-responda@example.com
SYNC_SOURCES=wazuh,cloudflare,gcp
PLAN=profissional
NODE_PROFILE=standard
NODE_EGRESS_IPS=203.0.113.10/32
BACKUP_BUCKET=verax-backups-exemplo
CREDENTIALS_VAULT=true
WAZUH_AGENTS=false
CUSTOMER_MODE=true
EOF
  for line in "$@"; do
    if [[ $line == *= ]]; then
      sed -i "/^${line%%=*}=/d" "$root/node.conf"
    elif grep -q "^${line%%=*}=" "$root/node.conf"; then
      sed -i "s|^${line%%=*}=.*|$line|" "$root/node.conf"
    else
      echo "$line" >>"$root/node.conf"
    fi
  done
  # O cofre local e as entradas do primeiro acesso, como o verax-install.sh --aws os grava (sem a chave do nó: não há
  # registro no plano de controle).
  mkdir -p "$root/etc/verax/vault" "$root/etc/verax/customer"
  chmod 0700 "$root/etc/verax/vault" "$root/etc/verax/customer"
  printf 'token-ficticio-do-tunel-0123456789abcdef' >"$root/etc/verax/vault/cloudflare-tunnel-token"
  printf 'senha-ficticia-da-caixa' >"$root/etc/verax/vault/smtp-password"
  printf "Cliente Demo A D'Ávila \$HOME" >"$root/etc/verax/customer/verax-tenant-name"
  printf 'admin@cliente-demo-a.example' >"$root/etc/verax/customer/verax-admin-email"
  printf 'suporte@verax.example' >"$root/etc/verax/customer/verax-support-email"
  chmod 0600 "$root"/etc/verax/vault/* "$root"/etc/verax/customer/*
}

run() { # <install|start|backup> [argumentos...]
  local script=$1
  shift
  case $script in
    install)
      set -- --version "$(printf 'a%.0s' {1..40})" --api-digest "sha256:$(printf '1%.0s' {1..64})" \
        --migrate-digest "sha256:$(printf '2%.0s' {1..64})" --release node-v1.2.3 --config "$root/node.conf" "$@"
      script=$root/pkg/bin/install.sh
      ;;
    start) script=$root/opt/verax/bin/start.sh ;;
    backup) script=$root/opt/verax/bin/backup.sh ;;
  esac
  env -i PATH="$work/bin:$PATH" VERAX_TEST_STATE="$state" TMPDIR="$root/tmp" bash "$script" "$@" >"$state/out" 2>&1
}

value_of() { # <arquivo de ambiente> <CHAVE>
  sed -n "s/^$2='\\(.*\\)'\$/\\1/p" "$root/run/verax/$1"
}
nothing_forbidden() {
  [[ ! -s $state/proibido.log ]] || fail "chamou o que não existe no nó na AWS: $(cat "$state/proibido.log")"
}

# --- install.sh --------------------------------------------------------------------------------------------------------
scenario='install.sh no nó na AWS'
new_node
run install || fail "install.sh falhou: $(cat "$state/out")"
nothing_forbidden
units=$root/etc/systemd/system
cmp -s "$units/verax-node.service" "$here/systemd/aws/verax-node.service" || fail "o verax-node não é o de systemd/aws"
grep -qx 'Requires=docker.service verax-aws-metadata-guard.service' "$units/verax-node.service" ||
  fail "o verax-node não exige a guarda da EC2"
cmp -s "$units/verax-aws-metadata-guard.service" "$here/systemd/aws/verax-aws-metadata-guard.service" ||
  fail "não instalou a guarda da EC2"
for line in RequiredBy=docker.service Before=docker.service RefuseManualStop=yes RefuseManualStart=yes \
  ExecStart=/opt/verax/bin/aws-metadata-guard.sh; do
  grep -qx "$line" "$units/verax-aws-metadata-guard.service" || fail "a guarda da EC2 sem $line"
done
[[ -x $root/opt/verax/bin/aws-metadata-guard.sh ]] || fail "não instalou o aws-metadata-guard.sh"
[[ ! -e $root/opt/verax/bin/vm-metadata-guard.sh ]] || fail "instalou a guarda da VM própria"
for unit in verax-metadata-guard.service verax-vm-metadata-guard.service verax-update.service verax-update.timer \
  verax-tenant-bootstrap.path verax-wazuh-agents.timer; do
  [[ ! -e $units/$unit ]] || fail "instalou $unit"
done
for unit in verax-backup.service verax-backup.timer verax-wazuh.service verax-wazuh-alerts.timer \
  verax-wazuh-apply.path verax-wazuh-apply.timer verax-customer-bootstrap.service verax-aws-token.service \
  verax-aws-token.timer; do
  [[ -f $units/$unit ]] || fail "não instalou $unit"
done
grep -qx 'systemctl enable verax-aws-metadata-guard.service verax-node.service verax-backup.timer' "$state/systemctl.log" ||
  fail "não ligou a guarda da EC2, o nó e o backup: $(cat "$state/systemctl.log")"
grep -q -e ' verax-metadata-guard' -e 'verax-vm-metadata-guard' -e 'verax-update' "$state/systemctl.log" &&
  fail "ligou outra guarda ou o atualizador: $(cat "$state/systemctl.log")"
grep -q 'enable --now .*verax-aws-token.timer' "$state/systemctl.log" ||
  fail "não ligou o timer das sessões da AWS: $(cat "$state/systemctl.log")"
key=$root/etc/verax/vault/credentials-key
grep -q 'Private-Key: (3072 bit' < <(openssl pkey -in "$key" -noout -text 2>/dev/null) || fail "a chave do cofre não é RSA-3072"
[[ $(stat -c %a "$key") == 600 ]] || fail "modo da chave do cofre"

for line in NODE_MODE=cell WAZUH_AGENTS=true IMAGES_REPOSITORY=us-docker.pkg.dev/projeto/repo \
  AWS_SSM_PREFIX= AWS_SSM_PREFIX=sem-barra AWS_READER_EXTERNAL_ID= AWS_READER_EXTERNAL_ID=curto-demais \
  AWS_NODE_ROLE_ARN= AWS_NODE_ROLE_ARN=arn:aws:iam::111111111111:role/admin AWS_NODE_REGION= AWS_NODE_REGION=Virginia \
  BACKUP_BUCKET=Bucket_Invalido BACKUP_BUCKET=a..b; do
  scenario="install.sh recusa ($line)"
  new_node "$line"
  if run install; then fail "instalou"; fi
  grep -q -e "${line%%=*}" -e 'NODE_PLATFORM=aws' "$state/out" || fail "sem o motivo: $(cat "$state/out")"
  [[ ! -e $root/opt/verax/bin/start.sh ]] || fail "instalou os arquivos antes de recusar"
done
scenario='install.sh sem o bucket de backups (opcional)'
new_node BACKUP_BUCKET=
run install || fail "install.sh falhou: $(cat "$state/out")"

# --- start.sh up --------------------------------------------------------------------------------------------------------
scenario='start.sh up no nó na AWS'
new_node
run install || fail "install.sh falhou: $(cat "$state/out")"
: >"$state/docker.log"
: >"$state/iptables.log"
run start up || fail "start.sh up falhou: $(cat "$state/out")"
nothing_forbidden
[[ $(value_of cloudflared.env TUNNEL_TOKEN) == token-ficticio-do-tunel-0123456789abcdef ]] || fail "token do túnel"
[[ $(value_of api.env SMTP_PASSWORD) == senha-ficticia-da-caixa ]] || fail "senha do e-mail na API"
[[ $(value_of worker.env CREDENTIALS_KEY_CURRENT) == 1 ]] || fail "versão da chave do cofre no worker"
# A plataforma e os dois valores da confiança do papel de leitura, na API (para a pilha) e no worker (para o AssumeRole).
for env_file in api.env worker.env; do
  [[ $(value_of "$env_file" NODE_PLATFORM) == aws ]] || fail "NODE_PLATFORM no $env_file"
  [[ $(value_of "$env_file" AWS_READER_EXTERNAL_ID) == "$EXTERNAL_ID" ]] || fail "ExternalId no $env_file"
  [[ $(value_of "$env_file" AWS_NODE_ROLE_ARN) == "$NODE_ROLE_ARN" ]] || fail "papel da instância no $env_file"
  [[ $(value_of "$env_file" NODE_EGRESS_IPS) == 203.0.113.10/32 ]] || fail "IP de saída no $env_file"
done
# Nenhuma credencial da AWS no ambiente: a do worker é o papel da instância, pelo metadata da EC2.
! grep -qE '^AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN|PROFILE|ROLE_ARN)=' "$root/run/verax/worker.env" ||
  fail "credencial da AWS no worker.env"
for key_name in NODE_STATUS GCP_SINK_TOPIC_PREFIX NODE_SA_UNIQUE_ID; do
  ! grep -q "^$key_name=" "$root/run/verax/api.env" "$root/run/verax/worker.env" || fail "$key_name no ambiente"
done
# Modo cliente: a sincronização com o plano de controle liga só no worker, sem a chave do nó (a identidade é o papel da
# instância, que o worker assina a cada chamada) e sem aviso sobre ela, que não existe aqui.
[[ $(value_of worker.env CONTROL_PLANE_SYNC) == true ]] || fail "a sincronização não ligou no nó na AWS"
! grep -q CONTROL_PLANE_NODE_KEY_FILE "$root/run/verax/worker.env" || fail "chave do nó no worker do nó na AWS"
! grep -q CONTROL_PLANE_ "$root/run/verax/api.env" || fail "a sincronização foi para a API"
! grep -q 'chave do nó' "$state/out" || fail "aviso da chave do nó no nó na AWS: $(cat "$state/out")"
[[ $(value_of worker.env VERAX_NODE_COMMIT) == "$(printf 'a%.0s' {1..40})" ]] || fail "o commit não foi para o worker"
[[ $(value_of worker.env SYNC_SOURCES) == wazuh,cloudflare,gcp ]] || fail "fontes do worker"
grep -q 'up --detach cloudflared' "$state/docker.log" || fail "o túnel não subiu"
# A guarda da EC2 reafirmada na partida: só o worker, só no TCP 80, no IPv4; no IPv6, ninguém. Nunca a da GCP nem a da
# VM própria (a exceção do DNS).
guard=$(cat "$state/iptables.log")
grep -qx -- '-A VERAX-IMDS -s 172.30.53.10 -p tcp --dport 80 -j RETURN' <<<"$guard" || fail "sem a exceção do worker: $guard"
[[ $(grep -c -- '-j RETURN' <<<"$guard") == 1 ]] || fail "exceção além do worker: $guard"
[[ $(grep -cx -- '-A VERAX-IMDS -j DROP' <<<"$guard") == 2 ]] || fail "sem o DROP no IPv4 e no IPv6: $guard"
! grep -q -e VERAX-METADATA -e 'dport 53' <<<"$guard" || fail "a guarda da GCP ou a da VM própria rodou: $guard"
grep -qx 'iptables -I DOCKER-USER 1 -d 169.254.169.254 -j VERAX-IMDS' <<<"$guard" || fail "sem o salto do IPv4: $guard"
grep -qx 'ip6tables -I DOCKER-USER 1 -d fd00:ec2::254 -j VERAX-IMDS' <<<"$guard" || fail "sem o salto do IPv6: $guard"

scenario='start.sh recusa o nó na AWS sem o ExternalId ou com o papel fora do formato, sem escrever nada'
for line in AWS_READER_EXTERNAL_ID= AWS_NODE_ROLE_ARN=arn:aws:iam::111111111111:role/verax/nodes/Outro; do
  new_node
  run install || fail "install.sh falhou"
  rm -rf "$root/run/verax"
  if [[ $line == *= ]]; then
    sed -i "/^${line%%=*}=/d" "$root/etc/verax/node.conf"
  else
    sed -i "s|^${line%%=*}=.*|$line|" "$root/etc/verax/node.conf"
  fi
  if run start render; then fail "subiu com $line"; fi
  grep -q "${line%%=*} ausente ou inválido" "$state/out" || fail "sem o motivo: $(cat "$state/out")"
  [[ ! -e $root/run/verax/api.env ]] || fail "escreveu o api.env"
done

scenario='o ID da conta de serviço do Google não vale no nó na AWS'
new_node NODE_SA_UNIQUE_ID=123456789012345678901
run install || fail "install.sh falhou: $(cat "$state/out")"
run start up || fail "start.sh up falhou: $(cat "$state/out")"
grep -q 'NODE_SA_UNIQUE_ID não vale no modo aws' "$state/out" || fail "sem o aviso"
! grep -q NODE_SA_UNIQUE_ID "$root/run/verax/worker.env" || fail "o worker recebeu o ID"
nothing_forbidden

# --- Primeiro acesso ----------------------------------------------------------------------------------------------------
scenario='customer-bootstrap com as entradas do instalador: as duas senhas em arquivos só de root'
new_node
run install || fail "install.sh falhou"
run start up || fail "start.sh up falhou"
run start customer-bootstrap || fail "customer-bootstrap falhou: $(cat "$state/out")"
nothing_forbidden
grep -qxF "BOOTSTRAP_TENANT_NAME=Cliente Demo A D'Ávila \$HOME" "$state/bootstrap-env" ||
  fail "nome do cliente: $(cat "$state/bootstrap-env")"
for line in BOOTSTRAP_ADMIN_EMAIL=admin@cliente-demo-a.example BOOTSTRAP_SUPPORT_EMAIL=suporte@verax.example \
  BOOTSTRAP_MODE=customer; do
  grep -qx "$line" "$state/bootstrap-env" || fail "ambiente do bootstrap sem $line: $(cat "$state/bootstrap-env")"
done
enrollment=$root/var/lib/verax/enrollment
[[ $(cat "$enrollment/admin-bootstrap.json") == *'"password":"Abcde-Fghij-Kmnop-Qrstu"'* ]] ||
  fail "senha do administrador: $(cat "$enrollment/admin-bootstrap.json" 2>/dev/null)"
[[ $(cat "$enrollment/support-bootstrap.json") == *'"password":"Vwxyz-Abcde-Fghij-Kmnop"'* ]] ||
  fail "senha da conta de suporte: $(cat "$enrollment/support-bootstrap.json" 2>/dev/null)"
[[ $(stat -c %a "$enrollment/admin-bootstrap.json" "$enrollment/support-bootstrap.json" "$enrollment" | sort -u | tr '\n' ' ') == '600 700 ' ]] ||
  fail "modos das senhas"
[[ ! -e $root/run/verax/customer-bootstrap/support-bootstrap.json ]] || fail "a senha ficou na pasta do contêiner"
if grep -q -e 'Abcde-Fghij' -e 'Vwxyz-Abcde' "$state/out"; then fail "senha na saída"; fi
grep -q "support-bootstrap.json (só root)" "$state/out" || fail "sem dizer onde a senha de suporte ficou: $(cat "$state/out")"

# --- Wazuh ---------------------------------------------------------------------------------------------------------------
scenario='wazuh-up com as sessões do papel de leitura, com a conferência do metadata'
new_node
run install || fail "install.sh falhou"
run start up || fail "start.sh up falhou"
: >"$state/docker.log"
run start wazuh-up || fail "wazuh-up falhou: $(cat "$state/out")"
nothing_forbidden
grep -q aws-token.sh "$state/wazuh.log" || fail "as sessões da AWS não foram renovadas antes do manager"
grep -q wazuh-apply.sh "$state/wazuh.log" || fail "a configuração do manager não foi aplicada"
grep -q 'exec -T wazuh.manager curl .*169.254.169.254' "$state/docker.log" || fail "não conferiu o metadata do manager"
# O manager sempre num contêiner novo (o init da imagem só copia a configuração gerada assim), só ele, e o
# wazuh-apply.sh de novo com ele no ar, para conferir o que ele lê.
grep -q ' up --detach --wait --wait-timeout 900 --force-recreate --no-deps wazuh.manager$' "$state/docker.log" ||
  fail "o manager não subiu num contêiner novo"
[[ $(grep -c wazuh-apply.sh "$state/wazuh.log") == 2 ]] || fail "a configuração do manager não foi conferida depois da partida"
# A ordem: o manager parado antes da primeira chamada (ele pode estar no ar, religado pelo Docker depois de uma queda do
# nó; a chamada só deixa a configuração pronta, sem partida nem sinal), a única partida dele e a conferência.
order=$(grep -E -e ' stop wazuh\.manager$' -e ' up --detach --wait --wait-timeout 900 --force-recreate --no-deps wazuh\.manager$' \
  -e '^wazuh-apply\.sh$' "$state/docker.log" | sed -E -e 's/.* stop wazuh\.manager$/stop/' -e 's/.* up .*/up/' | paste -sd' ' -)
[[ $order == 'stop wazuh-apply.sh up wazuh-apply.sh' ]] || fail "a ordem da parada, da configuração e da partida: $order"

# --- Backup ------------------------------------------------------------------------------------------------------------
scenario='backup local e no S3, na pasta do nó, com a cifra padrão do bucket (sem --sse)'
new_node
run install || fail "install.sh falhou"
backups=$root/var/lib/verax/backups
touch -d '10 days ago' "$backups/verax-20261108T063000Z.dump"
touch -d '5 days ago' "$backups/verax-20261113T063000Z.dump"
run backup || fail "backup falhou: $(cat "$state/out")"
nothing_forbidden
[[ ! -e $backups/verax-20261108T063000Z.dump && -e $backups/verax-20261113T063000Z.dump ]] || fail "retenção de 7 dias"
dump=$(find "$backups" -name 'verax-*.dump' -newer "$backups/verax-20261113T063000Z.dump" -printf '%f\n')
[[ -n $dump && $(cat "$backups/$dump") == dump-de-teste ]] || fail "o dump novo"
# A pasta do nó é o último segmento do prefixo do SSM (o papel da instância só grava nela), e nenhum --sse.
grep -qx "aws s3 cp --only-show-errors --region us-east-1 $backups/$dump s3://verax-backups-exemplo/cliente-demo-a/postgres/$dump" \
  "$state/aws.log" || fail "o envio ao S3: $(cat "$state/aws.log")"
! grep -q -- '--sse' "$state/aws.log" || fail "escolheu a cifra no lugar do bucket: $(cat "$state/aws.log")"
[[ $(cat "$state/s3/$dump") == dump-de-teste ]] || fail "o dump não chegou ao bucket"
grep -q "Backup enviado: s3://verax-backups-exemplo/cliente-demo-a/postgres/$dump" "$state/out" ||
  fail "sem a mensagem: $(cat "$state/out")"

scenario='o envio ao S3 falha: o dump fica na VM e o backup sai com erro'
new_node
run install || fail "install.sh falhou"
: >"$state/s3-fails"
if run backup; then fail "o backup passou sem chegar ao bucket"; fi
[[ $(find "$root/var/lib/verax/backups" -name 'verax-*.dump' -exec cat {} +) == dump-de-teste ]] || fail "o dump local sumiu"
grep -q 'não chegou a s3://verax-backups-exemplo/cliente-demo-a/postgres/' "$state/out" ||
  fail "sem o erro: $(cat "$state/out")"

scenario='sem o bucket de backups: só o local, sem o AWS CLI'
new_node BACKUP_BUCKET=
run install || fail "install.sh falhou"
run backup || fail "backup falhou: $(cat "$state/out")"
[[ ! -s $state/aws.log ]] || fail "chamou o AWS CLI sem bucket: $(cat "$state/aws.log")"
grep -q 'Backup local:' "$state/out" || fail "sem a mensagem: $(cat "$state/out")"

echo 'aws-node-test: todos os cenários passaram.'
