#!/bin/bash
# Testes do instalador no nó na AWS (bin/verax-install.sh --aws, NODE_PLATFORM=aws), sem root, sem Docker e sem nuvem.
# No CI:
#   bash infra/node/tests/aws-install-test.sh
#
# O instalador é o que o release publica: montado pelo scripts/node-release.sh installer num repositório git
# descartável, com uma chave de release P-256 gerada aqui. O release do GitHub e o metadata da EC2 (IMDSv2: o token por
# PUT e a região) são o tests/fake-gcp.py, em HTTP no 127.0.0.1; o SSM Parameter Store é o AWS CLI simulado, que devolve
# os parâmetros do cenário (o JSON do get-parameters-by-path) e anota os argumentos (nenhum é segredo). O pacote é falso:
# os compose de verdade e um install.sh que anota o que recebeu e faz o papel do primeiro acesso (as duas senhas nos
# arquivos só de root do start.sh no nó na AWS). O systemctl, o docker, o apt-get, o snap, o sysctl, o id, o uname, o
# nproc e o df são simulados; o AWS CLI e o snap têm nomes que não existem em máquina nenhuma (as linhas aws_cmd e
# snap_cmd trocadas), para o teste nunca chamar os de verdade do runner.
#
# Cenários: a instalação completa (o node.conf byte a byte, o cofre local, as entradas do primeiro acesso, os argumentos
# do SSM, a região pelo IMDSv2 com o token, o aviso de onde ficaram as senhas sem o conteúdo, nada do plano de controle,
# nenhum segredo ou dado pessoal na saída); a região do AWS_REGION, sem o metadata; o AWS CLI que falta (o apt instala o
# awscli; sem ele, o snap; sem os dois, a recusa); o SSM que não responde; parâmetros hostis ou fora do contrato (nada
# gravado, nada instalado); a versão do SSM que não é a do instalador; o perfil lean; o porte; os prefixos inválidos; o
# --atualizar (versão nova com backup e sem tocar no node.conf; a versão do SSM diferente recusada; o prefixo do
# node.conf); a reinstalação; e a máquina que já é outro nó.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
repo_root=$(cd "$here/../.." && pwd)
scenario=ambiente

fail() {
  echo "FALHOU ($scenario): $*" >&2
  exit 1
}

[[ $(id -u) != 0 ]] || fail "rode como usuário comum"
for tool in curl jq openssl python3 tar gzip sha256sum flock base64 cmp git; do
  command -v "$tool" >/dev/null || fail "falta $tool"
done

work=$(readlink -f "$(mktemp -d)")
server=''
cleanup() {
  if [[ -n $server ]]; then kill "$server" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

source_installer=$here/bin/verax-install.sh

# --- O instalador de produção: os valores que o teste troca ----------------------------------------------------------
for name in imds_url aws_cmd snap_cmd snap_bin; do
  [[ $(grep -c "^$name=" "$source_installer") == 1 ]] || fail "a linha $name= não aparece uma vez só no instalador"
done
grep -qx 'imds_url=http://169.254.169.254' "$source_installer" || fail "o metadata da EC2 mudou"
grep -qx 'aws_cmd=aws' "$source_installer" || fail "o comando do AWS CLI mudou"
grep -qx 'snap_cmd=snap' "$source_installer" || fail "o comando do snap mudou"
grep -qx 'snap_bin=/snap/bin' "$source_installer" || fail "a pasta do snap mudou"

# --- Servidor falso (o release e o metadata da EC2) -------------------------------------------------------------------
fake=$work/fake
mkdir -p "$fake/releases"
python3 "$here/tests/fake-gcp.py" "$fake" &
server=$!
for _ in $(seq 100); do
  [[ -s $fake/port ]] && break
  sleep 0.1
done
[[ -s $fake/port ]] || fail "o servidor falso não subiu"
base=http://127.0.0.1:$(cat "$fake/port")

# --- Chaves e o instalador montado como no release -------------------------------------------------------------------
keys=$work/keys
mkdir -p "$keys"
openssl ecparam -name prime256v1 -genkey -noout -out "$keys/teste.key" 2>/dev/null
openssl ec -in "$keys/teste.key" -pubout -out "$keys/release-teste.pem" 2>/dev/null
tag=node-v1.2.3
gitrepo=$work/repo
mkdir -p "$gitrepo/infra/node/bin" "$gitrepo/infra/node/keys"
cp "$source_installer" "$here/bin/verify-release.sh" "$gitrepo/infra/node/bin/"
cp "$keys/release-teste.pem" "$gitrepo/infra/node/keys/"
export GIT_AUTHOR_NAME=Teste GIT_AUTHOR_EMAIL=teste@exemplo.com.br GIT_COMMITTER_NAME=Teste
export GIT_COMMITTER_EMAIL=teste@exemplo.com.br GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git -C "$gitrepo" init -q -b main
git -C "$gitrepo" add -A
git -C "$gitrepo" commit -q -m 'instalador de teste'
mkdir -p "$work/built"
(cd "$gitrepo" && bash "$repo_root/scripts/node-release.sh" installer "$(git rev-parse HEAD)" "$tag" \
  "$work/built/verax-install.sh")
built=$work/built/verax-install.sh

commit=$(printf 'c%.0s' {1..40})
api_digest=sha256:$(printf 'a%.0s' {1..64})
migrate_digest=sha256:$(printf 'b%.0s' {1..64})

# O pacote falso: os compose de verdade e um install.sh que anota o que recebeu, escreve o node.conf e o images.env como
# o de verdade e, no papel do verax-customer-bootstrap no nó na AWS, deixa as duas senhas temporárias nos arquivos do
# start.sh (sem $root/no-password: as contas já existiam).
build_package() { # <saída.tar.gz>
  local stage=$work/stage-$RANDOM
  mkdir -p "$stage/verax-node/bin"
  cp "$here"/compose*.yaml "$stage/verax-node/"
  cat >"$stage/verax-node/bin/install.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
root=$VERAX_TEST_ROOT
printf '%s\n' "$@" >"$root/install.args"
echo install >>"$root/calls.log"
version='' release='' config=''
while (($#)); do
  case $1 in
    --version) version=$2 ;;
    --release) release=$2 ;;
    --config) config=$2 ;;
  esac
  shift 2
done
mkdir -p "$root/etc/verax"
if [[ -n $config ]]; then cp "$config" "$root/etc/verax/node.conf"; fi
if [[ -e $root/install-fails ]]; then exit 1; fi
printf 'API_IMAGE=x\nMIGRATE_IMAGE=y\nNODE_VERSION=%s\nNODE_RELEASE=%s\n' "$version" "$release" >"$root/etc/verax/images.env"
if [[ ! -e $root/no-password ]]; then
  mkdir -p "$root/var/lib/verax/enrollment"
  printf '{"email":"admin@cliente-demo-a.example","password":"%s","expiresAt":"2026-11-25T12:00:00.000Z"}' \
    "$ADMIN_PASSWORD" >"$root/var/lib/verax/enrollment/admin-bootstrap.json"
  printf '{"email":"suporte@verax.example","password":"%s","expiresAt":"2026-11-25T12:00:00.000Z"}' \
    "$SUPPORT_PASSWORD" >"$root/var/lib/verax/enrollment/support-bootstrap.json"
fi
EOF
  tar -C "$stage" -czf "$1" verax-node
  rm -rf "$stage"
}

# Publica o release no servidor falso, com o instalador do cenário no manifesto.
publish() { # <instalador>
  local dir=$fake/releases/$tag pkg
  rm -rf "$dir"
  mkdir -p "$dir"
  pkg=$dir/verax-node.tar.gz
  build_package "$pkg"
  (cd "$repo_root" && bash scripts/node-release.sh manifest --commit "$commit" --release "$tag" \
    --api-digest "$api_digest" --migrate-digest "$migrate_digest" --package "$pkg" \
    --repository dono-teste/verax-teste --installer "$1") |
    jq --arg url "$base/releases/download/$tag/verax-node.tar.gz" '.package.url = $url' >"$dir/manifest.json"
  openssl dgst -sha256 -sign "$keys/teste.key" -out "$dir/manifest.json.sig" "$dir/manifest.json"
}

# --- Simulados -------------------------------------------------------------------------------------------------------
mkdir -p "$work/bin"
stub() { # <pasta> <nome>
  {
    # shellcheck disable=SC2016 # o simulado lê a variável quando roda, não quando é escrito
    printf '#!/bin/bash\nset -euo pipefail\nroot=$VERAX_TEST_ROOT\n'
    cat
  } >"$1/$2"
  chmod +x "$1/$2"
}
stub "$work/bin" id <<'EOF'
if [[ ${1:-} == -u ]]; then echo 0; else /usr/bin/id "$@"; fi
EOF
stub "$work/bin" uname <<'EOF'
echo x86_64
EOF
stub "$work/bin" nproc <<'EOF'
cat "$root/cpus" 2>/dev/null || echo 2
EOF
stub "$work/bin" df <<'EOF'
echo '1B-blocks'
echo 64424509440
EOF
stub "$work/bin" systemctl <<'EOF'
echo "systemctl $*" >>"$root/systemctl.log"
if [[ $1 == show && $2 == -p && $3 == ActiveState && $4 == --value ]]; then
  if [[ -f $root/units/$5 ]]; then cat "$root/units/$5"; else echo active; fi
fi
EOF
stub "$work/bin" docker <<'EOF'
echo "docker $*" >>"$root/docker.log"
if [[ " $* " == *' logs --no-color cloudflared '* ]]; then
  echo '2026-11-18T12:00:01Z INF Registered tunnel connection connIndex=0 location=gru01 protocol=quic'
fi
EOF
stub "$work/bin" sysctl <<'EOF'
echo "sysctl $*" >>"$root/calls.log"
EOF
# O apt: anota; o pacote awscli traz o AWS CLI (o simulado, no PATH), a não ser que o cenário diga que o apt não o tem.
stub "$work/bin" apt-get <<'EOF'
echo "apt-get $*" >>"$root/calls.log"
if [[ " $* " == *' install '* && " $* " == *' awscli '* ]]; then
  [[ ! -e $root/apt-no-awscli ]] || { echo 'E: Unable to locate package awscli' >&2; exit 100; }
  cp "$root/aws-cli" "$root/apt-bin/verax-teste-aws"
fi
EOF
# O AWS CLI: anota os argumentos (nenhum é segredo) e o AWS_PAGER, e devolve os parâmetros do cenário, ou o erro dele.
cat >"$work/aws-cli" <<'EOF'
#!/bin/bash
set -euo pipefail
root=$VERAX_TEST_ROOT
echo "aws $* pager=${AWS_PAGER-ausente}" >>"$root/aws.log"
[[ $1 == ssm && $2 == get-parameters-by-path ]] || exit 2
if [[ -e $root/ssm-fails ]]; then
  echo 'An error occurred (AccessDeniedException) when calling the GetParametersByPath operation: not authorized (simulado)' >&2
  exit 254
fi
cat "$root/ssm.json"
EOF
chmod +x "$work/aws-cli"

# --- Valores do cenário (fictícios) ----------------------------------------------------------------------------------
prefix=/verax/nodes/cliente-demo-a
tunnel_token=tunel-ficticio-de-teste-aaaaaaaaaaaaaaaaaaaa
smtp_password=senha-ficticia-da-caixa-de-envio
turnstile_secret=segredo-ficticio-do-desafio
admin_password=Abcde-Fghij-Kmnop-Qrstu
support_password=Vwxyz-Abcde-Fghij-Kmnop
admin_email=admin@cliente-demo-a.example
support_email=suporte@verax.example
external_id=verax-cliente-demo-a-0001
# shellcheck disable=SC2016 # texto literal: o teste confere que ninguém o executa
tenant_name='Ação & "Filhos" $(touch pwned) D'\''Ávila Ltda.'

# Os parâmetros de um nó válido, como o get-parameters-by-path os devolve; <filtro> muda a lista (`.` é a lista).
ssm_response() { # [filtro do jq]
  jq -n --arg p "$prefix" --arg tenant "$tenant_name" --arg admin "$admin_email" --arg support "$support_email" \
    --arg tag "$tag" --arg token "$tunnel_token" --arg smtp "$smtp_password" --arg turnstile "$turnstile_secret" \
    --arg external "$external_id" '
    def c($n; $v): {Name: "\($p)/config/\($n)", Type: "String", Value: $v, Version: 1};
    def s($n; $v): {Name: "\($p)/secret/\($n)", Type: "SecureString", Value: $v, Version: 1};
    [c("release"; $tag), c("tenant-name"; $tenant), c("admin-email"; $admin), c("support-email"; $support),
     c("web-origin"; "https://cliente-demo-a.control.example.com"), c("api-origin"; "https://api-cliente-demo-a.example.com"),
     c("external-id"; $external),
     c("role-arn"; "arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a"),
     c("plan"; "enterprise"), c("plan-max-cloud-accounts"; "15"), c("plan-max-users"; "10"),
     c("plan-monthly-gib"; "155"), c("plan-history-days"; "90"), c("egress-ips"; "203.0.113.10/32"),
     c("mail-from"; "nao-responda@example.com"), c("smtp-host"; "smtp.example.com"), c("smtp-port"; "465"),
     c("smtp-user"; "nao-responda@example.com"), c("turnstile-site-key"; "0x4AAAAAAAexemploDeChave00"),
     c("backup-bucket"; "verax-backups-exemplo"), c("backup-retention-days"; "14"),
     s("cloudflare-tunnel-token"; $token), s("smtp-password"; $smtp), s("turnstile-secret-key"; $turnstile)]' |
    jq "${1:-.}" | jq '{Parameters: .}' >"$root/ssm.json"
}

expected_conf="# Escrito pelo verax-install.sh a partir do SSM Parameter Store ($prefix), na versão $tag.
# Os segredos ficam no cofre local (/etc/verax/vault). Atualizar: sudo bash verax-install.sh --atualizar
NODE_PLATFORM=aws
AWS_SSM_PREFIX=$prefix
AWS_NODE_REGION=us-east-1
AWS_READER_EXTERNAL_ID=$external_id
AWS_NODE_ROLE_ARN=arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-demo-a
IMAGES_REPOSITORY=ghcr.io/dono-teste/verax-teste
WEB_ORIGIN=https://cliente-demo-a.control.example.com
API_ORIGIN=https://api-cliente-demo-a.example.com
MAIL_TRANSPORT=smtp
MAIL_FROM=nao-responda@example.com
SMTP_HOST=smtp.example.com
SMTP_PORT=465
SMTP_USER=nao-responda@example.com
SYNC_SOURCES=wazuh,cloudflare,gcp
PLAN=enterprise
PLAN_MAX_CLOUD_ACCOUNTS=15
PLAN_MAX_USERS=10
PLAN_MONTHLY_GIB=155
PLAN_HISTORY_DAYS=90
NODE_PROFILE=standard
NODE_EGRESS_IPS=203.0.113.10/32
TURNSTILE_SITE_KEY=0x4AAAAAAAexemploDeChave00
BACKUP_BUCKET=verax-backups-exemplo
BACKUP_RETENTION_DAYS=14
CREDENTIALS_VAULT=true
WAZUH_AGENTS=false
CUSTOMER_MODE=true"

# Uma raiz nova por cenário: o instalador montado com os caminhos trocados, o release publicado com ele, o SSM pronto,
# a EC2 em us-east-1 (o metadata do servidor falso), o host de uma VM P com Debian 12, o AWS CLI já instalado (sem
# $root/no-aws) e o backup.sh simulado.
root=''
new_root() { # [no-aws]
  root=$work/root-$RANDOM$RANDOM
  mkdir -p "$root/units" "$root/run" "$root/opt/verax/bin" "$root/var/lib/verax" "$root/apt-bin" "$root/snap-cmd"
  : >"$root/calls.log"
  sed -e "s|^release_base=.*|release_base=$base/releases/download|" \
    -e "s|^download_proto=.*|download_proto='=http'|" \
    -e "s|^etc_dir=.*|etc_dir=$root/etc/verax|" \
    -e "s|^lib_dir=.*|lib_dir=$root/var/lib/verax|" \
    -e "s|^opt_dir=.*|opt_dir=$root/opt/verax|" \
    -e "s|^run_base=.*|run_base=$root/run|" \
    -e "s|^os_release=.*|os_release=$root/os-release|" \
    -e "s|^meminfo=.*|meminfo=$root/meminfo|" \
    -e "s|^sysctl_dir=.*|sysctl_dir=$root/etc/sysctl.d|" \
    -e "s|^imds_url=.*|imds_url=$base|" \
    -e 's|^aws_cmd=.*|aws_cmd=verax-teste-aws|' \
    -e 's|^snap_cmd=.*|snap_cmd=verax-teste-snap|' \
    -e "s|^snap_bin=.*|snap_bin=$root/snap/bin|" \
    -e 's|^retry_pause=.*|retry_pause=0|' -e 's|^poll_pause=.*|poll_pause=0|' \
    -e 's|^node_timeout=.*|node_timeout=1|' -e 's|^wazuh_timeout=.*|wazuh_timeout=1|' \
    -e 's|^customer_timeout=.*|customer_timeout=1|' -e 's|^tunnel_timeout=.*|tunnel_timeout=1|' \
    "$built" >"$root/verax-install.sh"
  publish "$root/verax-install.sh"
  printf 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n' \
    >"$root/os-release"
  printf 'MemTotal:        8148172 kB\nMemFree:         7000000 kB\n' >"$root/meminfo"
  printf 'us-east-1' >"$fake/imds-region"
  cp "$work/aws-cli" "$root/aws-cli"
  if [[ ${1:-} != no-aws ]]; then cp "$work/aws-cli" "$root/apt-bin/verax-teste-aws"; fi
  ssm_response
  cat >"$root/opt/verax/bin/backup.sh" <<'EOF'
#!/bin/bash
echo backup >>"$VERAX_TEST_ROOT/calls.log"
EOF
  chmod +x "$root/opt/verax/bin/backup.sh"
  : >"$fake/requests.log"
}

# O snap simulado (só nos cenários que o têm): instala o AWS CLI na pasta dele.
with_snap() {
  stub "$root/snap-cmd" verax-teste-snap <<'EOF'
echo "snap $*" >>"$root/calls.log"
mkdir -p "$root/snap/bin"
cp "$root/aws-cli" "$root/snap/bin/verax-teste-aws"
EOF
}

# Roda o instalador como na EC2 (num ambiente limpo). Devolve o código de saída; a saída fica em $root/out.
run_installer() { # [argumentos]
  local status=0
  (cd "$root" && env -i HOME="$root" PATH="$work/bin:$root/apt-bin:$root/snap-cmd:$PATH" VERAX_TEST_ROOT="$root" \
    ADMIN_PASSWORD="$admin_password" SUPPORT_PASSWORD="$support_password" ${REGION:+AWS_REGION="$REGION"} \
    bash "$root/verax-install.sh" "$@") >"$root/out" 2>&1 || status=$?
  return "$status"
}
install_aws() { run_installer --aws "$prefix"; }
installs() { grep -c '^install$' "$root/calls.log" || true; }

# Depois de toda execução: nenhum segredo nem dado pessoal na saída, nenhum `pwned`, a pasta de trabalho apagada, nada
# do plano de controle.
common_checks() {
  local value
  for value in "$tunnel_token" "$smtp_password" "$turnstile_secret" "$admin_password" "$support_password" \
    "$admin_email" "$support_email" 'Filhos' "$external_id"; do
    if grep -qF -- "$value" "$root/out"; then fail "a saída traz um segredo ou dado pessoal: $value"; fi
  done
  [[ ! -e $root/pwned && ! -e $work/pwned ]] || fail "um valor de fora foi executado"
  if compgen -G "$root/run/verax-install.*/" >/dev/null; then fail "a pasta de trabalho ficou"; fi
  ! grep -q 'node-enrollment' "$fake/requests.log" || fail "falou com o plano de controle"
}
expect_refusal() { # <código>
  grep -q "ERRO ($1)" "$root/out" || fail "sem o erro $1: $(cat "$root/out")"
  [[ $(installs) == 0 && ! -e $root/etc/verax/node.conf ]] || fail "instalou depois da recusa"
}

# --- A instalação completa -------------------------------------------------------------------------------------------
scenario='instalação completa (a região pelo metadata da EC2)'
new_root
install_aws || fail "o instalador falhou: $(cat "$root/out")"
common_checks
[[ $(installs) == 1 ]] || fail "install.sh rodou $(installs) vezes"
[[ $(tr '\n' ' ' <"$root/install.args") == "--version $commit --api-digest $api_digest --migrate-digest $migrate_digest --release $tag --config "* ]] ||
  fail "argumentos do install.sh: $(tr '\n' ' ' <"$root/install.args")"
[[ $(cat "$root/etc/verax/node.conf") == "$expected_conf" ]] || fail "node.conf: $(cat "$root/etc/verax/node.conf")"
vault=$root/etc/verax/vault
[[ $(cat "$vault/cloudflare-tunnel-token") == "$tunnel_token" && $(cat "$vault/smtp-password") == "$smtp_password" &&
  $(cat "$vault/turnstile-secret-key") == "$turnstile_secret" ]] || fail "cofre local com o conteúdo errado"
[[ ! -e $vault/node-key ]] || fail "chave do nó sem registro"
[[ $(stat -c %a "$vault") == 700 && $(stat -c %a "$vault"/* | sort -u) == 600 ]] ||
  fail "modos do cofre local: $(stat -c '%n %a' "$vault" "$vault"/*)"
inputs=$root/etc/verax/customer
[[ $(cat "$inputs/verax-tenant-name") == "$tenant_name" && $(cat "$inputs/verax-admin-email") == "$admin_email" &&
  $(cat "$inputs/verax-support-email") == "$support_email" ]] || fail "entradas do primeiro acesso erradas"
[[ $(stat -c %a "$inputs"/* | sort -u) == 600 ]] || fail "entradas do primeiro acesso fora do 0600"
# O SSM: o prefixo inteiro, decifrado, na região da EC2, em JSON, sem paginador.
[[ $(cat "$root/aws.log") == "aws ssm get-parameters-by-path --path $prefix --recursive --with-decryption --region us-east-1 --output json pager=" ]] ||
  fail "chamada do SSM: $(cat "$root/aws.log")"
# O metadata da EC2 pelo IMDSv2: o token por PUT, com o prazo, e a região com ele.
grep -qx 'IMDS PUT /latest/api/token ttl=60' "$fake/requests.log" || fail "sem o token do IMDSv2: $(cat "$fake/requests.log")"
grep -qx 'IMDS GET /latest/meta-data/placement/region token=True' "$fake/requests.log" ||
  fail "a região sem o token: $(cat "$fake/requests.log")"
# As senhas ficam nos arquivos só de root, e a saída diz onde, sem o conteúdo.
for name in admin-bootstrap support-bootstrap; do
  grep -q "Senha temporária ($name) em $root/var/lib/verax/enrollment/$name.json (só root)" "$root/out" ||
    fail "sem dizer onde está a senha $name: $(cat "$root/out")"
done
grep -q 'Configuração do SSM aceita: perfil standard, porte P.' "$root/out" || fail "sem o resumo da configuração"
grep -q 'Pronto: o Verax Control está no ar nesta EC2' "$root/out" || fail "sem a mensagem final: $(cat "$root/out")"
grep -q 'apt-get' "$root/calls.log" && fail "o apt rodou com tudo instalado"

scenario='a região do AWS_REGION, sem o metadata'
new_root
rm -f "$fake/imds-region"
REGION=sa-east-1 install_aws || fail "o instalador falhou: $(cat "$root/out")"
grep -qx 'AWS_NODE_REGION=sa-east-1' "$root/etc/verax/node.conf" || fail "região no node.conf"
grep -q -- '--region sa-east-1 ' "$root/aws.log" || fail "região do SSM: $(cat "$root/aws.log")"
! grep -q IMDS "$fake/requests.log" || fail "chamou o metadata com o AWS_REGION"

scenario='sem o metadata e sem o AWS_REGION: para antes do SSM'
new_root
rm -f "$fake/imds-region"
if install_aws; then fail "instalou"; fi
common_checks
expect_refusal aws_region_unknown
[[ ! -e $root/aws.log ]] || fail "chamou o SSM sem a região"
for region in 'us-east' 'US-EAST-1' 'us-east-1;x'; do
  scenario="AWS_REGION fora do formato ($region)"
  new_root
  if REGION=$region install_aws; then fail "instalou"; fi
  expect_refusal aws_region_unknown
done

# --- O AWS CLI ---------------------------------------------------------------------------------------------------------
scenario='sem o AWS CLI: o apt instala o awscli'
new_root no-aws
install_aws || fail "o instalador falhou: $(cat "$root/out")"
grep -q 'apt-get .*install .*awscli' "$root/calls.log" || fail "o apt não instalou o awscli: $(cat "$root/calls.log")"
! grep -q '^snap ' "$root/calls.log" || fail "chamou o snap com o apt funcionando"
[[ -s $root/aws.log ]] || fail "não leu o SSM"

scenario='sem o awscli no apt: o snap instala o AWS CLI'
new_root no-aws
: >"$root/apt-no-awscli"
with_snap
install_aws || fail "o instalador falhou: $(cat "$root/out")"
grep -qx 'snap install aws-cli --classic' "$root/calls.log" || fail "o snap não instalou: $(cat "$root/calls.log")"
[[ -s $root/aws.log ]] || fail "não leu o SSM com o AWS CLI do snap"

scenario='sem o awscli no apt e sem o snap: recusa'
new_root no-aws
: >"$root/apt-no-awscli"
if install_aws; then fail "instalou"; fi
common_checks
expect_refusal aws_cli_missing

# --- O SSM ---------------------------------------------------------------------------------------------------------------
scenario='o SSM recusa a leitura (permissão do papel da instância)'
new_root
: >"$root/ssm-fails"
if install_aws; then fail "instalou"; fi
common_checks
expect_refusal ssm_read_failed
grep -q 'AccessDeniedException' "$root/out" || fail "sem o motivo do AWS CLI: $(cat "$root/out")"

# Parâmetros fora do contrato: nada gravado, nada instalado, e o segredo nunca na saída.
# shellcheck disable=SC2016 # os filtros do jq são texto literal
for filter in '[]' '. + [{Name: "/verax/nodes/cliente-demo-a/config/desconhecido", Type: "String", Value: "x"}]' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/x/y", Type: "String", Value: "x"}]' \
  'map(if .Name | endswith("/secret/smtp-password") then .Type = "String" else . end)' \
  'map(if .Name | endswith("/config/plan") then .Type = "SecureString" else . end)' \
  'map(select(.Name | endswith("/secret/cloudflare-tunnel-token") | not))' \
  'map(if .Name | endswith("/secret/cloudflare-tunnel-token") then .Value = "curto" else . end)' \
  'map(select(.Name | endswith("/config/external-id") | not))' \
  'map(if .Name | endswith("/config/external-id") then .Value = "curto-demais" else . end)' \
  'map(if .Name | endswith("/config/external-id") then .Value = "verax-cliente-demo-a-0001\n$(touch pwned)" else . end)' \
  'map(if .Name | endswith("/config/role-arn") then .Value = "arn:aws:iam::111111111111:role/admin" else . end)' \
  'map(if .Name | endswith("/config/api-origin") then .Value = "https://api.exemplo.com/$(touch pwned)" else . end)' \
  'map(if .Name | endswith("/config/web-origin") then .Value = "https://api-cliente-demo-a.example.com" else . end)' \
  'map(if .Name | endswith("/config/support-email") then .Value = "ADMIN@cliente-demo-a.example" else . end)' \
  'map(if .Name | endswith("/config/plan") then .Value = "interno" else . end)' \
  'map(select(.Name | endswith("/config/plan-max-users") | not))' \
  'map(if .Name | endswith("/config/plan-max-users") then .Value = "10\nPLAN=interno" else . end)' \
  'map(select(.Name | endswith("/secret/smtp-password") | not))' \
  'map(if .Name | endswith("/secret/smtp-password") then .Value = ("com" + ([39] | implode) + "aspa") else . end)' \
  'map(select(.Name | endswith("/config/mail-from") | not))' \
  'map(if .Name | endswith("/config/smtp-port") then .Value = "99999" else . end)' \
  'map(if .Name | endswith("/config/tenant-name") then .Value = "linha\nquebrada" else . end)' \
  'map(select(.Name | endswith("/secret/turnstile-secret-key") | not))' \
  'map(if .Name | endswith("/config/backup-bucket") then .Value = "Bucket_Invalido" else . end)' \
  'map(if .Name | endswith("/config/backup-retention-days") then .Value = "400" else . end)' \
  'map(if .Name | endswith("/config/egress-ips") then .Value = "203.0.113.10/24" else . end)' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/sync-sources", Type: "String", Value: "wazuh,wazuh"}]' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/node-profile", Type: "String", Value: "lean"}, {Name: "/verax/nodes/cliente-demo-a/config/sync-sources", Type: "String", Value: "wazuh,gcp"}]' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/size", Type: "String", Value: "XL"}]' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/sso-issuer", Type: "String", Value: "https://admin.example.com"}]' \
  '. + [{Name: "/verax/nodes/cliente-demo-a/config/sso-issuer", Type: "String", Value: "https://admin.example.com/$(touch pwned)"}, {Name: "/verax/nodes/cliente-demo-a/config/sso-public-key", Type: "String", Value: "Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0"}]'; do
  scenario="SSM fora do contrato: ${filter:0:90}"
  new_root
  ssm_response "$filter"
  if install_aws; then fail "instalou"; fi
  common_checks
  grep -qE 'ERRO \((ssm_invalid|ssm_read_failed)\)' "$root/out" || fail "sem o erro: $(cat "$root/out")"
  [[ $(installs) == 0 && ! -e $root/etc/verax/node.conf && ! -e $root/etc/verax/vault ]] || fail "gravou ou instalou"
done

scenario='o SSM pede outra versão'
new_root
ssm_response 'map(if .Name | endswith("/config/release") then .Value = "node-v1.3.0" else . end)'
if install_aws; then fail "instalou"; fi
common_checks
expect_refusal release_mismatch
grep -q 'o SSM pede a versão node-v1.3.0' "$root/out" || fail "sem a versão pedida: $(cat "$root/out")"

scenario='porte M contratado numa EC2 P'
new_root
ssm_response '. + [{Name: "/verax/nodes/cliente-demo-a/config/size", Type: "String", Value: "M"}]'
if install_aws; then fail "instalou"; fi
expect_refusal host_below_size

scenario='perfil lean: sem o Wazuh (nem as fontes dele, nem a espera dele) e sem o porte'
new_root
echo 1 >"$root/cpus"
echo failed >"$root/units/verax-wazuh.service"
ssm_response '. + [{Name: "/verax/nodes/cliente-demo-a/config/node-profile", Type: "String", Value: "lean"}]'
install_aws || fail "o instalador falhou: $(cat "$root/out")"
for line in NODE_PROFILE=lean SYNC_SOURCES=cloudflare,gcp; do
  grep -qx "$line" "$root/etc/verax/node.conf" || fail "node.conf sem $line: $(cat "$root/etc/verax/node.conf")"
done

scenario='sem e-mail, sem Turnstile, sem bucket, sem IP de saída: só o obrigatório'
new_root
ssm_response 'map(select(.Name | test("/(config/(mail-from|smtp-.*|turnstile-site-key|backup-.*|egress-ips|plan-.*)|secret/(smtp-password|turnstile-secret-key))$") | not))
  | map(if .Name | endswith("/config/plan") then .Value = "profissional" else . end)'
install_aws || fail "o instalador falhou: $(cat "$root/out")"
for line in MAIL_TRANSPORT=none MAIL_FROM=nao-responda@cliente-demo-a.control.example.com PLAN=profissional; do
  grep -qx "$line" "$root/etc/verax/node.conf" || fail "node.conf sem $line: $(cat "$root/etc/verax/node.conf")"
done
! grep -q -e '^SMTP_' -e '^PLAN_' -e '^TURNSTILE' -e '^BACKUP' -e '^NODE_EGRESS' "$root/etc/verax/node.conf" ||
  fail "sobrou linha no node.conf: $(cat "$root/etc/verax/node.conf")"
[[ ! -e $root/etc/verax/vault/smtp-password && ! -e $root/etc/verax/vault/turnstile-secret-key ]] ||
  fail "gravou um segredo que não veio"

# --- Argumentos ----------------------------------------------------------------------------------------------------------
scenario='prefixos e combinações inválidos: nada de rede'
new_root
for args in "--aws verax/nodes/x" "--aws /aws/nodes/x" "--aws /SSM/x" "--aws /x//y" "--aws /x/" "--aws" \
  "--aws /x --codigo $(printf 'C%.0s' {1..43})" "--aws /x --aws /y" "--aws /x;touch-pwned"; do
  # shellcheck disable=SC2086 # os argumentos do cenário, separados por espaço de propósito
  if run_installer $args; then fail "aceitou: $args"; fi
  common_checks
done
[[ ! -s $fake/requests.log && ! -e $root/aws.log ]] || fail "falou com a rede: $(cat "$fake/requests.log")"

# --- Atualização e reinstalação ----------------------------------------------------------------------------------------
scenario='--atualizar para a versão do SSM: backup antes, o node.conf e o cofre como estão'
new_root
install_aws || fail "a instalação falhou: $(cat "$root/out")"
sed -i 's/^NODE_RELEASE=.*/NODE_RELEASE=node-v1.2.2/' "$root/etc/verax/images.env"
conf_before=$(cat "$root/etc/verax/node.conf")
# Uma mudança no SSM depois da instalação não entra na atualização (só numa reinstalação).
ssm_response 'map(if .Name | endswith("/config/plan-max-users") then .Value = "99" else . end)'
run_installer --atualizar || fail "o --atualizar falhou: $(cat "$root/out")"
common_checks
[[ $(grep -e '^backup$' -e '^install$' "$root/calls.log" | tail -n 2 | tr '\n' ' ') == 'backup install ' ]] ||
  fail "o backup não veio antes da instalação: $(cat "$root/calls.log")"
[[ $(tr '\n' ' ' <"$root/install.args") == "--version $commit --api-digest $api_digest --migrate-digest $migrate_digest --release $tag " ]] ||
  fail "argumentos do install.sh: $(tr '\n' ' ' <"$root/install.args")"
[[ $(cat "$root/etc/verax/node.conf") == "$conf_before" ]] || fail "a atualização mexeu no node.conf"
grep -q "Atualizado de node-v1.2.2 para $tag" "$root/out" || fail "sem a mensagem: $(cat "$root/out")"
grep -q -- "--path $prefix " "$root/aws.log" || fail "não leu o prefixo do node.conf: $(cat "$root/aws.log")"

scenario='--aws --atualizar na mesma versão: nada muda'
run_installer --aws "$prefix" --atualizar || fail "o --atualizar falhou: $(cat "$root/out")"
grep -q "A EC2 já está em $tag" "$root/out" || fail "sem a mensagem: $(cat "$root/out")"
[[ $(installs) == 2 ]] || fail "reinstalou na mesma versão"

scenario='--atualizar com a entrada única nova no SSM: só as linhas SSO_ mudam, e o nó reinicia'
# Uma chave pública no formato (43 caracteres em base64url), sem valor real.
sso_key=$(printf 'Ab0_%.0s' {1..10})Ab0
ssm_response ". + [{Name: \"$prefix/config/sso-issuer\", Type: \"String\", Value: \"https://admin.example.com\"}, {Name: \"$prefix/config/sso-public-key\", Type: \"String\", Value: \"$sso_key\"}]"
conf_before=$(cat "$root/etc/verax/node.conf")
: >"$root/systemctl.log"
run_installer --atualizar || fail "o --atualizar falhou: $(cat "$root/out")"
[[ $(cat "$root/etc/verax/node.conf") == "$conf_before
SSO_ISSUER=https://admin.example.com
SSO_CLIENT_ID=verax-siem
SSO_PUBLIC_KEY=$sso_key" ]] || fail "node.conf: $(cat "$root/etc/verax/node.conf")"
grep -q 'systemctl restart verax-node.service' "$root/systemctl.log" || fail "não reiniciou: $(cat "$root/systemctl.log")"
[[ $(installs) == 2 ]] || fail "reinstalou na mesma versão"
scenario='--atualizar sem a entrada única no SSM: as linhas SSO_ saem'
ssm_response
run_installer --atualizar || fail "o --atualizar falhou: $(cat "$root/out")"
[[ $(cat "$root/etc/verax/node.conf") == "$conf_before" ]] || fail "node.conf: $(cat "$root/etc/verax/node.conf")"

scenario='--atualizar com o SSM pedindo outra versão: recusado, nada muda'
sed -i 's/^NODE_RELEASE=.*/NODE_RELEASE=node-v1.2.2/' "$root/etc/verax/images.env"
ssm_response 'map(if .Name | endswith("/config/release") then .Value = "node-v1.2.2" else . end)'
if run_installer --atualizar; then fail "atualizou sem a versão no SSM"; fi
grep -q 'ERRO (release_mismatch)' "$root/out" || fail "sem o motivo: $(cat "$root/out")"
[[ $(installs) == 2 ]] || fail "rodou o install.sh"

scenario='--aws com outro prefixo num nó instalado: recusado'
ssm_response
for args in "--aws /verax/nodes/outro-cliente --atualizar" "--aws /verax/nodes/outro-cliente"; do
  # shellcheck disable=SC2086 # os argumentos do cenário, separados por espaço de propósito
  if run_installer $args; then fail "aceitou: $args"; fi
  grep -q 'ERRO (ssm_prefix_mismatch)' "$root/out" || fail "sem o motivo: $(cat "$root/out")"
done
[[ $(installs) == 2 ]] || fail "rodou o install.sh"

scenario='reinstalação com --aws: relê o SSM, sem gerar senha nova'
new_root
install_aws || fail "a primeira instalação falhou"
rm -f "$root"/var/lib/verax/enrollment/*.json
: >"$root/no-password"
ssm_response 'map(if .Name | endswith("/config/plan-max-users") then .Value = "20" else . end)'
install_aws || fail "a reinstalação falhou: $(cat "$root/out")"
common_checks
grep -qx 'PLAN_MAX_USERS=20' "$root/etc/verax/node.conf" || fail "a reinstalação não releu o SSM"
! grep -q 'Senha temporária' "$root/out" || fail "falou de senha que não existe"

# O nó da Verax (CUSTOMER_MODE=false) com a unidade do primeiro acesso desligada, mas ainda em `failed` de quando foi
# instalado como nó de cliente: a atualização não espera nem olha essa unidade.
scenario='--atualizar no nó da Verax com um primeiro acesso antigo em failed: atualiza'
new_root
install_aws || fail "a instalação falhou: $(cat "$root/out")"
sed -i 's/^NODE_RELEASE=.*/NODE_RELEASE=node-v1.2.2/' "$root/etc/verax/images.env"
sed -i 's/^CUSTOMER_MODE=.*/CUSTOMER_MODE=false/' "$root/etc/verax/node.conf"
echo failed >"$root/units/verax-customer-bootstrap.service"
run_installer --atualizar || fail "o --atualizar falhou: $(cat "$root/out")"
common_checks
grep -q "Atualizado de node-v1.2.2 para $tag" "$root/out" || fail "sem a mensagem: $(cat "$root/out")"

scenario='--atualizar no nó de cliente com o primeiro acesso em failed: recusado'
sed -i 's/^NODE_RELEASE=.*/NODE_RELEASE=node-v1.2.2/' "$root/etc/verax/images.env"
sed -i 's/^CUSTOMER_MODE=.*/CUSTOMER_MODE=true/' "$root/etc/verax/node.conf"
if run_installer --atualizar; then fail "atualizou com o primeiro acesso em failed"; fi
grep -q 'ERRO (customer_bootstrap_failed)' "$root/out" || fail "sem o motivo: $(cat "$root/out")"

scenario='a máquina já é outro nó (VM própria ou GCP): recusado, nada de rede'
for conf in 'NODE_PLATFORM=vm\nPLAN=profissional\n' 'VERAX_GCP_PROJECT=projeto-do-no\nPLAN=interno\n'; do
  new_root
  mkdir -p "$root/etc/verax"
  # shellcheck disable=SC2059 # o formato é o conteúdo do cenário
  printf "$conf" >"$root/etc/verax/node.conf"
  if install_aws; then fail "instalou por cima de outro nó"; fi
  grep -q 'ERRO (not_aws_install)' "$root/out" || fail "sem o motivo: $(cat "$root/out")"
  [[ ! -e $root/aws.log && $(installs) == 0 ]] || fail "seguiu"
done

scenario='--atualizar numa máquina sem o nó na AWS'
new_root
if run_installer --aws "$prefix" --atualizar; then fail "atualizou o nada"; fi
grep -q 'ERRO (not_aws_install)' "$root/out" || fail "sem o motivo: $(cat "$root/out")"

echo 'aws-install-test: todos os cenários passaram.'
