#!/bin/bash
# Partida e parada do nó (verax-node.service e, no standard, verax-wazuh.service) e a primeira configuração. Uso
# (root, na VM):
#   start.sh up          monta os arquivos de ambiente e sobe banco, papéis, migrations, API, worker e túnel
#   start.sh down        para tudo (os dados ficam em /var/lib/verax e nos volumes do Docker)
#   start.sh wazuh-up    perfil standard, depois do `up` (verax-wazuh.service): sobe o Wazuh (indexer e manager)
#   start.sh wazuh-down  para o indexer e o manager
#   start.sh bootstrap   primeiro admin, cliente e contas (variáveis BOOTSTRAP_*; ver docs/runbooks/no-verax.md)
#   start.sh customer-bootstrap
#                        modo cliente (CUSTOMER_MODE=true; verax-customer-bootstrap.service): o primeiro acesso do nó
#                        de cliente, com as entradas dos metadados da VM e as senhas gravadas no Secret Manager
#   start.sh tunnel      depois de um `up` sem o token do túnel: relê só o cofre do token e, com valor, sobe o
#                        cloudflared (sai com 3 enquanto o cofre não tem valor); a instalação sem operador o usa
#   start.sh tenant-bootstrap <id do cliente>
#                        célula (NODE_MODE=cell): o primeiro administrador de um cliente da célula, a partir do pedido
#                        que o worker deixou, com a senha gravada no cofre do cliente (`vxt-<subdomínio>-admin-bootstrap`)
#   start.sh tenant-bootstrap-pending
#                        célula: todos os pedidos pendentes (verax-tenant-bootstrap.service, pelo .path e pelo timer)
#   start.sh cell-adopt [<subdomínio>]
#                        o cliente do nó que vira célula (o SOC da Verax) ganha o endereço e o plano `interno`, se não
#                        tiver; idempotente. Na célula, o padrão é CELL_STAFF_SLUG (docs/runbooks/celula.md)
#   start.sh render      só monta os arquivos de ambiente (o que o up faz antes de subir; usado pelo teste do pacote)
#
# Os arquivos de ambiente ficam em /run/verax (memória, só root): somem ao desligar e são montados de novo a cada
# partida. Segredos de fora (senha do e-mail, token do túnel e chave secreta do Turnstile) vêm do Secret Manager com
# a identidade da própria VM; os de dentro (senhas do banco, chaves da sessão e do CSRF e, no standard, as do Wazuh)
# foram gerados pelo install.sh e ficam em /var/lib/verax/secrets (0600, só root). A chave do cofre de credenciais (nó
# de cliente) foi gerada pelo install.sh direto no Secret Manager; as versões ativas dela passam pela memória (um
# arquivo numa pasta de /run/verax montada só leitura no worker), nunca por variável de ambiente. Nenhum valor é
# impresso. Fora da GCP (NODE_PLATFORM=vm, a VM própria do cliente, e NODE_PLATFORM=aws, o nó da Verax numa EC2), os
# segredos de fora e a chave do cofre vêm de arquivos do cofre local, /etc/verax/vault (ver `vm` e `on_aws` abaixo).
set -euo pipefail
umask 077

# shellcheck source=/dev/null
source /etc/verax/node.conf

secrets=/var/lib/verax/secrets
run=/run/verax
# Memória dos contêineres por perfil do nó (NODE_PROFILE no node.conf; sem a linha, lean). O lean repete os valores de
# antes do perfil, que também são o padrão do compose.yaml (o CI confere); o standard é o nó de cliente, com 8 GB.
MEMORY_LEAN=(POSTGRES_MEM_LIMIT=256m POSTGRES_SHARED_BUFFERS=32MB API_MEM_LIMIT=320m API_HEAP_MB=192 WORKER_MEM_LIMIT=256m WORKER_HEAP_MB=160)
MEMORY_STANDARD=(POSTGRES_MEM_LIMIT=512m POSTGRES_SHARED_BUFFERS=128MB API_MEM_LIMIT=384m API_HEAP_MB=256 WORKER_MEM_LIMIT=512m WORKER_HEAP_MB=384)
# Wazuh só no perfil standard (PR-W1): o segundo arquivo do Compose e a cópia de infra/wazuh que o install.sh instala.
wazuh=/opt/verax/wazuh
standard() { [[ ${NODE_PROFILE:-lean} == standard ]]; }
# Agentes do Wazuh nas instâncias do cliente (WAZUH_AGENTS=true no node.conf; só no standard): o terceiro arquivo do
# Compose (as portas 1514 e 1515 do manager, a senha de registro para o gerador e a lista dos agentes para o worker) e o
# certificado do registro, emitido pelo install.sh. Sem a linha, nada muda: os arquivos de ambiente e o projeto do
# Compose são os de sempre.
agents() { [[ ${WAZUH_AGENTS:-false} == true ]]; }
agents_certs=/var/lib/verax/wazuh-agents
# Pasta das chaves privadas do cofre de credenciais, em /run/verax (memória): o compose.vault.yaml a monta só leitura
# no worker, em WORKER_VAULT_MOUNT, e o arquivo das chaves (WORKER_KEYS) fica dentro dela, no caminho WORKER_KEYS_MOUNT
# que o worker.env aponta (o CI confere que tudo bate). O volume é a pasta, e não o arquivo, porque a origem de um bind
# mount que não existe vira uma pasta criada pelo Docker ao subir o contêiner (um worker que o Docker reinicia depois
# de um reboot inesperado, antes desta partida, criaria uma pasta no lugar do arquivo e nunca mais leria chave), e
# porque um arquivo dentro de uma pasta montada pode ser trocado de uma vez (rename). Só o usuário do worker lê o
# arquivo (uid 1000, o `node` da imagem da API; scripts/test-api-image.sh confere na imagem).
WORKER_VAULT=$run/vault
WORKER_KEYS=$WORKER_VAULT/worker-keys
WORKER_VAULT_MOUNT=/run/vault
WORKER_KEYS_MOUNT=$WORKER_VAULT_MOUNT/worker-keys
WORKER_UID=1000
# Wazuh e AWS no standard (PR-V4'), em /run/verax (memória): a pasta dos profiles e do token do Google (montada só
# leitura no manager, em /root/.aws), a dos sinais sem segredo entre o host e o worker (montada com escrita só no
# worker, em WAZUH_SIGNAL_MOUNT, que o worker.env aponta) e a do estado do wazuh-apply.sh. O `down` apaga as três.
WAZUH_AWS=$run/wazuh-aws
WAZUH_SIGNAL=$run/wazuh-signal
WAZUH_SIGNAL_MOUNT=/run/wazuh-signal
# Sincronização com o plano de controle (nó dedicado de cliente, CUSTOMER_MODE=true; nunca na célula): o worker chama
# POST /v1/node-sync a cada 5 min (CONTROL_PLANE_SYNC=true e VERAX_NODE_COMMIT no worker.env). Nos nós da GCP, com o
# token do Google da conta de serviço do nó (exige o NODE_SA_UNIQUE_ID). No nó na AWS, com a assinatura do papel da
# instância, que o worker faz a cada chamada (nada a mais no node.conf). Na VM própria, com a chave do nó que o registro
# deixou no cofre local (vault_dir/node-key): ela vai para uma pasta própria de /run/verax (memória), montada só
# leitura no worker em CONTROL_PLANE_MOUNT (compose.yaml), nunca pela worker.env (o Docker grava o ambiente no disco) e
# nunca na pasta do cofre de credenciais (WORKER_VAULT), que o job aws-sessions também monta. A pasta existe sempre
# (vazia nos nós da GCP e no nó da Verax), para o Docker não criá-la no lugar.
CONTROL_PLANE_DIR=$run/cp
CONTROL_PLANE_KEY=$CONTROL_PLANE_DIR/node-key
CONTROL_PLANE_MOUNT=/run/cp
CONTROL_PLANE_KEY_MOUNT=$CONTROL_PLANE_MOUNT/node-key
# Modo cliente (fase 3, CP-10; CUSTOMER_MODE=true no node.conf; sem a linha, false): o nó de cliente que o plano de
# controle cria, sem SSH. O `customer-bootstrap` lê dos metadados da VM as entradas do primeiro acesso, roda o
# node-bootstrap no modo customer e grava cada senha nova como versão de um segredo do Secret Manager; o worker publica o
# estado do nó nos guest attributes (NODE_STATUS e VERAX_NODE_COMMIT no worker.env). O nó da Verax não liga: nada disso roda,
# e os arquivos de ambiente saem como antes.
customer() { [[ ${CUSTOMER_MODE:-false} == true ]]; }
# Entradas do primeiro acesso: a chave nos metadados da instância (gravada pelo Terraform do tenant) e a variável do
# node-bootstrap que ela vira. É o único lugar do host com esses nomes; as três são obrigatórias. Nenhuma é segredo.
CUSTOMER_BOOTSTRAP_INPUTS=(
  verax-tenant-name=BOOTSTRAP_TENANT_NAME
  verax-admin-email=BOOTSTRAP_ADMIN_EMAIL
  verax-support-email=BOOTSTRAP_SUPPORT_EMAIL
)
# As senhas novas: cada uma é um arquivo `<nome>.json` (o JSON do contrato com o plano de controle) que o node-bootstrap
# deixa na pasta do tmpfs montada no contêiner dele, e o nome é o sufixo do segredo `<prefixo>-<nome>`: `admin-bootstrap`
# (o plano de controle revela uma vez ao cliente). Desde 04/12/2026, a conta de suporte da Verax entra só pelo Admin
# master (a entrada única do console) e não tem senha: o node-bootstrap não escreve mais o `support-bootstrap`. O nome
# fica na lista só para entregar a sobra de uma versão anterior (uma senha que ainda não tinha chegado ao cofre); essa
# senha não abre mais o painel onde a entrada única existe. A pasta é `$run/customer-bootstrap`, do usuário do
# contêiner (o `node` da imagem da API, o mesmo do worker), dentro de /run/verax (0700, só root).
CUSTOMER_SECRETS=(admin-bootstrap support-bootstrap)
CUSTOMER_PAYLOADS_MOUNT=/run/verax-bootstrap
BOOTSTRAP_UID=$WORKER_UID
# Célula compartilhada (CE-04; NODE_MODE=cell no node.conf; sem a linha, dedicated): um nó para vários clientes da
# Plataforma. A API recebe o modo, o domínio e o subdomínio da equipe (CELL_DOMAIN e CELL_STAFF_SLUG) e amarra cada
# requisição ao cliente do endereço; o worker recebe o modo. Sem o PLAN do node.conf (o plano é de cada cliente, gravado
# pelo plano de controle), sem o primeiro acesso pelos metadados (CUSTOMER_MODE), sem os agentes do Wazuh (v1) e só no
# perfil standard. O nó dedicado não muda: sem a linha, os arquivos de ambiente saem como antes.
cell() { [[ ${NODE_MODE:-dedicated} == cell ]]; }
# O primeiro administrador de cada cliente da célula: o worker deixa um pedido sem segredo (`<id do cliente>`, com o
# subdomínio e o e-mail) na pasta de pedidos (montada com escrita só nele, em TENANT_BOOTSTRAP_DIR); o
# verax-tenant-bootstrap.path vê a pasta com arquivo e roda o `tenant-bootstrap-pending`. O host grava a senha no cofre
# do cliente e responde na pasta de estado (só leitura no worker, em TENANT_BOOTSTRAP_STATUS_DIR): `ok` ou `error`. As
# senhas passam só pela pasta das senhas de cada pedido, no tmpfs e só de root, montada no contêiner do bootstrap.
TENANT_REQUESTS=$run/tenant-bootstrap
TENANT_REQUESTS_MOUNT=/run/tenant-bootstrap
TENANT_STATUS=$run/tenant-bootstrap-status
TENANT_STATUS_MOUNT=/run/tenant-bootstrap-status
TENANT_PAYLOADS=$run/tenant-bootstrap-payloads
# O cofre da senha temporária de cada cliente da célula (envs/cell-tenant): `vxt-<subdomínio>-admin-bootstrap`.
TENANT_SECRET_PREFIX=vxt
# Formatos: o id do cliente (UUID em minúsculas), o subdomínio (a regra do `isTenantSlug` da API e do plano de controle)
# e o domínio da célula (a do `isCellDomain`).
re_tenant_id='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
re_tenant_slug='^[a-z][a-z0-9-]{1,14}[a-z0-9]$'
re_cell_domain='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
is_tenant_slug() { [[ $1 =~ $re_tenant_slug && ${1:2:2} != '--' ]]; }
# VM própria do cliente (NODE_PLATFORM=vm no node.conf; sem a linha, gcp): o nó fora da GCP, instalado pelo
# bin/verax-install.sh. Nada fala com o servidor de metadados do Google: os segredos de fora vêm de arquivos do cofre
# local (vault_dir, um arquivo por segredo, 0600 de root), a chave do cofre de credenciais também (gerada na própria VM
# pelo install.sh), as entradas do primeiro acesso vêm de arquivos que o instalador grava (customer_inputs) e a senha
# temporária do administrador fica num arquivo só de root (customer_output) até o instalador entregá-la ao plano de
# controle. A guarda do metadata é a da VM própria (vm-metadata-guard.sh: nenhum contêiner alcança o metadata da nuvem,
# nem o worker); sem token do Google e sem guest attributes. A AWS e a GCP são lidas com a chave de leitura que o admin
# cola no painel (no cofre de credenciais): a API e o worker recebem NODE_PLATFORM=vm, e o aws-token.sh, no lugar do
# token do Google, troca a chave da AWS de cada conta por uma sessão de 1 hora para o Wazuh. Os nós da GCP não mudam:
# sem a linha, tudo é como antes.
vm() { [[ ${NODE_PLATFORM:-gcp} == vm ]]; }
# Nó na AWS (NODE_PLATFORM=aws): a EC2 da Verax, instalada pelo bin/verax-install.sh --aws com a configuração do SSM
# Parameter Store (docs/runbooks/no-na-aws.md). É a VM própria em tudo (o cofre local, as entradas do primeiro acesso em
# arquivos, nada da GCP), menos a AWS, que é lida sem chave: o worker, o único contêiner que alcança o metadata da EC2
# (aws-metadata-guard.sh), entra no papel de leitura de cada conta com o papel da instância e o ExternalId do nó
# (AWS_READER_EXTERNAL_ID e AWS_NODE_ROLE_ARN no node.conf, que vão para a API e o worker), e o aws-token.sh pede de
# dentro do worker a sessão de 1 hora de cada conta para o Wazuh. A sincronização com o plano de controle usa o mesmo
# papel da instância (o worker assina um sts:GetCallerIdentity que o plano de controle confere na AWS); as duas senhas
# do primeiro acesso continuam em arquivos só de root (a EC2 é da Verax).
on_aws() { [[ ${NODE_PLATFORM:-gcp} == aws ]]; }
# Fora da GCP (vm ou aws): nada fala com o servidor de metadados do Google nem com o Secret Manager.
outside_gcp() { vm || on_aws; }
vault_dir=/etc/verax/vault
customer_inputs=/etc/verax/customer
customer_output=/var/lib/verax/enrollment
# Servidor de metadados da VM e API do Secret Manager (o teste do pacote troca pelos falsos), e a versão instalada.
metadata_url=http://metadata.google.internal/computeMetadata/v1
secretmanager_url=https://secretmanager.googleapis.com/v1
images_env=/etc/verax/images.env
# Espera base entre as tentativas de gravar no Secret Manager, em segundos (cresce a cada tentativa).
retry_pause=5
compose() { # [--base] <argumentos do compose...>; --base: sem o compose.wazuh.yaml (a pilha da aplicação)
  local files=(-f /opt/verax/compose.yaml) env_files=(--env-file /etc/verax/images.env)
  if [[ ${1:-} == --base ]]; then
    shift
  elif standard; then
    files+=(-f /opt/verax/compose.wazuh.yaml)
    if agents; then files+=(-f /opt/verax/compose.wazuh-agents.yaml); fi
  fi
  # Com o cofre, o worker ganha o arquivo das chaves (compose.vault.yaml), também com --base (o worker é da pilha da
  # aplicação). Sem ele (o nó da Verax), os serviços são os de antes do cofre: os do compose.yaml (e os do Wazuh, no
  # standard).
  if [[ ${CREDENTIALS_VAULT:-false} == true ]]; then files+=(-f /opt/verax/compose.vault.yaml); fi
  # Na célula, o worker ganha as pastas dos pedidos do primeiro acesso de cada cliente (compose.cell.yaml), também com
  # --base. O nó dedicado não muda.
  if cell; then files+=(-f /opt/verax/compose.cell.yaml); fi
  # Antes do render (no `down` depois de um reboot), o arquivo da memória ainda não existe; o `down` não precisa dele.
  if [[ -f $run/memory.env ]]; then env_files+=(--env-file "$run/memory.env"); fi
  docker compose --project-directory /opt/verax "${files[@]}" "${env_files[@]}" "$@"
}

internal_secret() { cat "$secrets/$1"; }

# Segredo do Secret Manager, sem quebra de linha no fim; recusa valor com quebra no meio (quebraria o arquivo de
# ambiente e poderia injetar outra variável). Sai com 3 quando o cofre ainda não tem valor (NOT_FOUND) e com 1 em
# qualquer outro erro (permissão, rede, valor inválido), mostrando o motivo que o gcloud deu.
external_secret() {
  if outside_gcp; then
    vault_secret "$1"
    return
  fi
  local value errors status=0
  errors=$(mktemp)
  value=$(gcloud secrets versions access latest --project "$VERAX_GCP_PROJECT" \
    --secret "$VERAX_SECRET_PREFIX-$1" 2>"$errors") || status=$?
  if ((status != 0)); then
    if grep -q 'NOT_FOUND' "$errors"; then
      echo "Segredo $VERAX_SECRET_PREFIX-$1 ainda sem valor no Secret Manager (ver docs/runbooks/no-verax.md)." >&2
      status=3
    else
      echo "Falha ao ler o segredo $VERAX_SECRET_PREFIX-$1 no Secret Manager:" >&2
      sed 's/^/  /' "$errors" >&2
      status=1
    fi
    rm -f "$errors"
    return "$status"
  fi
  rm -f "$errors"
  value=${value%$'\n'}
  if [[ -z $value || $value == *$'\n'* || $value == *$'\r'* ]]; then
    echo "Segredo $VERAX_SECRET_PREFIX-$1 vazio ou com quebra de linha." >&2
    return 1
  fi
  printf '%s' "$value"
}

# Fora da GCP: o segredo de fora num arquivo do cofre local (o instalador grava os que vêm do plano de controle, na VM
# própria, ou do SSM, no nó na AWS). As mesmas saídas do external_secret: 3 sem o arquivo, 1 com um arquivo que não é
# comum, aberto para outros (o modo tem de ser 0600 ou 0400) ou com o valor vazio ou com quebra de linha.
vault_secret() { # <nome>
  local file=$vault_dir/$1 value
  if [[ ! -e $file && ! -L $file ]]; then
    echo "Segredo $1 ainda sem valor no cofre local ($vault_dir)." >&2
    return 3
  fi
  if [[ -L $file || ! -f $file || ! $(stat -c %a "$file") =~ ^[46]00$ ]]; then
    echo "O segredo $file não é um arquivo comum só do dono (0600)." >&2
    return 1
  fi
  value=$(<"$file")
  if [[ -z $value || $value == *$'\n'* || $value == *$'\r'* ]]; then
    echo "Segredo $1 vazio ou com quebra de linha." >&2
    return 1
  fi
  printf '%s' "$value"
}

# Os bits de uma chave privada RSA em PEM (o conteúdo de uma versão do cofre, em base64), ou falha se o conteúdo não
# for isso. A mesma régua do worker (credential-keys.ts): o PEM começa na linha BEGIN (o openssl aceitaria texto antes
# dela; o worker, não) e a chave é RSA, não RSA-PSS (o openssl imprime um módulo para as duas, e o worker recusa a PSS;
# só ela leva "PSS parameter" no texto). O "RSA " antes de "Private-Key" é do OpenSSL 1.1. Tudo em pipes: nada vai para
# o disco.
vault_key_bits() { # <base64 do PEM>
  local begin='^[[:space:]]*-----BEGIN (RSA )?PRIVATE KEY-----[[:space:]]*$' bits='^(RSA )?Private-Key: \(([0-9]+) bit'
  local first text
  first=$(printf '%s' "$1" | base64 -d 2>/dev/null | sed -n '/[^[:space:]]/{p;q}') || return 1
  [[ $first =~ $begin ]] || return 1
  text=$(printf '%s' "$1" | base64 -d 2>/dev/null | openssl pkey -noout -text 2>/dev/null) || return 1
  [[ $text == *$'\nmodulus:'* && $text != *'PSS parameter'* && $text =~ $bits ]] || return 1
  echo "${BASH_REMATCH[2]}"
}

# Chave do cofre de credenciais (fase 2; só com CREDENTIALS_VAULT=true no node.conf). Cada versão do segredo
# `<prefixo>-credentials-key` é uma versão da chave, o par RSA que o install.sh gerou na VM. O Secret Manager numera as
# versões em sequência e nunca reaproveita um número: a leitura vai da 1 até a primeira que não existe (NOT_FOUND), com
# a permissão de ler o segredo e sem a de listar as versões (cada versão que existe, em qualquer estado, custa uma
# leitura na partida). Versão desativada ou destruída (FAILED_PRECONDITION) fica de fora; a mais alta que abre é a
# corrente. O PEM não passa pelo shell: o gcloud entrega o conteúdo em base64, que segue assim para o worker.
#
# Cada versão ativa é conferida aqui como o worker vai conferir (PEM de chave privada RSA de 3072 a 4096 bits): uma que
# ele recusasse derrubaria só o worker, em laço, depois de a partida ter dito que deu certo. Então a partida para aqui,
# dizendo qual versão desativar.
#
# Preenche `vault_api` (só a chave pública corrente, para a API, que cifra) e `vault_worker` (o caminho do arquivo das
# privadas e a corrente, para o worker, o único que decifra), declaradas no render, e escreve o arquivo das privadas em
# WORKER_KEYS (tmpfs), na pasta que o compose.vault.yaml monta só leitura no worker. As privadas nunca vão por variável
# de ambiente: o Docker grava o ambiente de cada contêiner na configuração dele, em /var/lib/docker, que está no disco
# e nos snapshots; o conteúdo de um arquivo montado não vai para lá. Sem nenhuma versão ativa, avisa, deixa as duas
# listas vazias e o arquivo vazio: a API e o worker sobem sem o cofre. Qualquer outro erro (permissão, rede, conteúdo
# que não é chave) para a partida, e nada do cofre fica na memória (nem o arquivo da partida anterior).
credentials_vault() {
  if outside_gcp; then
    vm_credentials_vault
    return
  fi
  local secret=$VERAX_SECRET_PREFIX-credentials-key version=1 data errors status bits keys=() current=''
  local disabled=() destroyed=()
  errors=$(mktemp)
  while :; do
    status=0
    data=$(gcloud secrets versions access "$version" --project "$VERAX_GCP_PROJECT" --secret "$secret" \
      --format='get(payload.data)' 2>"$errors") || status=$?
    if ((status == 0)); then
      # O base64 do gcloud usa o alfabeto da URL; o worker lê o comum. E, se o `=` do fim vier cortado, ele volta: o
      # `base64 -d` do nó (coreutils 9.1) recusa base64 sem o fim, e nenhuma versão passaria.
      data=${data//-/+}
      data=${data//_//}
      case $((${#data} % 4)) in
        2) data+='==' ;;
        3) data+='=' ;;
      esac
      if [[ ! $data =~ ^[A-Za-z0-9+/]+={0,2}$ ]]; then
        echo "Versão $version do segredo $secret fora do formato." >&2
        rm -f "$errors"
        discard_worker_keys
        return 1
      fi
      if ! bits=$(vault_key_bits "$data") || ((bits < 3072 || bits > 4096)); then
        echo "A versão $version do segredo $secret não é uma chave privada RSA de 3072 a 4096 bits em PEM, e o worker" \
          "não subiria com ela. Desative essa versão (gcloud secrets versions disable $version --secret $secret" \
          "--project $VERAX_GCP_PROJECT) e reinicie: sudo systemctl restart verax-node" >&2
        rm -f "$errors"
        discard_worker_keys
        return 1
      fi
      keys+=("$version:$data")
      current=$version
    elif grep -q 'NOT_FOUND' "$errors"; then
      break
    elif grep -q 'FAILED_PRECONDITION' "$errors"; then
      # Fora de uso. A mensagem do gcloud diz o estado ("is in DISABLED state" ou "is in DESTROYED state"): só a
      # desativada pode voltar, e o aviso sem versão ativa depende disso.
      if grep -q 'DISABLED' "$errors"; then disabled+=("$version"); else destroyed+=("$version"); fi
    else
      echo "Falha ao ler a versão $version do segredo $secret no Secret Manager:" >&2
      sed 's/^/  /' "$errors" >&2
      rm -f "$errors"
      discard_worker_keys
      return 1
    fi
    version=$((version + 1))
  done
  rm -f "$errors"
  if [[ -z $current ]]; then
    # Sem versão nenhuma (a 1 não existe), o install.sh gera a chave; com versões que existem, ele não mexe (a versão 1
    # decide), então o caminho é reativar a desativada mais recente ou, se só há destruídas, gravar uma versão nova.
    local remedy
    if ((version == 1)); then
      remedy="O segredo ainda não tem versão: rode o deploy de novo (o install.sh gera a chave na VM quando o cofre nunca teve uma)"
    elif ((${#disabled[@]})); then
      remedy="Toda versão que existe está desativada ou destruída: reative a desativada mais recente (gcloud secrets versions enable ${disabled[-1]} --secret $secret --project $VERAX_GCP_PROJECT)"
    else
      remedy="Toda versão que existe foi destruída (${destroyed[*]}): grave uma chave nova (docs/runbooks/no-verax.md; as credenciais precisam ser coladas de novo)"
    fi
    echo "AVISO: o cofre de credenciais ($secret) não tem nenhuma versão ativa: a API e o worker sobem sem ele, e o" \
      "token do Cloudflare não pode ser gravado nem lido. $remedy e reinicie:" \
      "sudo systemctl restart verax-node" >&2
    write_worker_keys
    return 0
  fi
  # A pública sai da privada corrente, num pipe (nada vai para o disco).
  local public
  public=$(printf '%s' "${keys[-1]#*:}" | base64 -d | openssl pkey -pubout 2>/dev/null | base64 -w0) || {
    echo "A versão $current do segredo $secret não é uma chave privada legível." >&2
    discard_worker_keys
    return 1
  }
  write_worker_keys "${keys[@]}"
  vault_api=("CREDENTIALS_PUBLIC_KEY=$public" "CREDENTIALS_KEY_VERSION=$current")
  vault_worker=("CREDENTIALS_PRIVATE_KEYS_FILE=$WORKER_KEYS_MOUNT" "CREDENTIALS_KEY_CURRENT=$current")
}

# Fora da GCP (vm e aws): a chave do cofre de credenciais é o arquivo `credentials-key` do cofre local (PEM, gerado na
# VM pelo install.sh), a versão 1 e única. A mesma conferência e as mesmas saídas do credentials_vault: sem o arquivo,
# avisa e sobe sem o cofre; um arquivo que não é chave RSA de 3072 a 4096 bits para a partida.
vm_credentials_vault() {
  local file=$vault_dir/credentials-key data bits public
  if [[ ! -e $file && ! -L $file ]]; then
    echo "AVISO: o cofre de credenciais ($file) não tem chave: a API e o worker sobem sem ele, e o token do" \
      "Cloudflare não pode ser gravado nem lido. Rode o instalador de novo (sudo bash verax-install.sh --atualizar)," \
      "que gera a chave, e reinicie: sudo systemctl restart verax-node" >&2
    write_worker_keys
    return 0
  fi
  if [[ -L $file || ! -f $file || ! $(stat -c %a "$file") =~ ^[46]00$ ]]; then
    echo "A chave do cofre $file não é um arquivo comum só do dono (0600)." >&2
    discard_worker_keys
    return 1
  fi
  data=$(base64 -w0 <"$file")
  if ! bits=$(vault_key_bits "$data") || ((bits < 3072 || bits > 4096)); then
    echo "A chave do cofre $file não é uma chave privada RSA de 3072 a 4096 bits em PEM, e o worker não subiria com ela." >&2
    discard_worker_keys
    return 1
  fi
  public=$(printf '%s' "$data" | base64 -d | openssl pkey -pubout 2>/dev/null | base64 -w0) || {
    echo "A chave do cofre $file não é uma chave privada legível." >&2
    discard_worker_keys
    return 1
  }
  write_worker_keys "1:$data"
  vault_api=("CREDENTIALS_PUBLIC_KEY=$public" CREDENTIALS_KEY_VERSION=1)
  vault_worker=("CREDENTIALS_PRIVATE_KEYS_FILE=$WORKER_KEYS_MOUNT" CREDENTIALS_KEY_CURRENT=1)
}

# O arquivo das chaves privadas do worker (WORKER_KEYS, na pasta WORKER_VAULT de /run/verax): uma linha
# `<versão>:<PEM em base64>` por versão ativa, 0400 e do usuário do worker, que é o único que o lê. Existe sempre que o
# cofre está ligado (vazio sem versão ativa). A pasta pode já existir: o Docker a cria (0755, de root) se o worker subir
# antes desta partida (reinício pelo Docker depois de um reboot inesperado), e o install acerta o modo e o dono dela
# (0750, de root e do grupo do worker, que só precisa atravessá-la). O arquivo nasce ao lado, 0600 de root pelo umask,
# e entra no lugar de uma vez (rename): um worker que o Docker esteja reiniciando nunca lê um arquivo pela metade. O
# `-T` recusa um destino que seja pasta, em vez de mover o arquivo para dentro dela.
write_worker_keys() { # [<versão>:<base64>...]
  local file
  install -d -m 0750 -o 0 -g "$WORKER_UID" "$WORKER_VAULT"
  rm -f "$WORKER_VAULT"/.worker-keys.*
  file=$(mktemp "$WORKER_VAULT/.worker-keys.XXXXXX")
  if (($#)); then printf '%s\n' "$@" >"$file"; fi
  chmod 0400 "$file"
  chown "$WORKER_UID:$WORKER_UID" "$file"
  mv -fT "$file" "$WORKER_KEYS"
}

# Nada do cofre fica na memória quando a leitura para no meio (nem o arquivo da partida anterior). A parada também o
# tira (`down`); um reboot, por ser tmpfs, idem.
discard_worker_keys() {
  rm -rf "$WORKER_VAULT"
}

# A pasta da chave do nó (CONTROL_PLANE_DIR), 0750 de root, criada em toda partida antes de o worker subir (o
# compose.yaml a monta nele). Sem a chave (nós da GCP, nó da Verax), fica vazia.
control_plane_dir() {
  install -d -m 0750 "$CONTROL_PLANE_DIR"
}

# Modo vm: a chave do nó do cofre local vai para CONTROL_PLANE_KEY, 0440 de root e do grupo do worker (o único que a
# lê), por troca atômica (rename), como o arquivo das chaves do worker. Sai com 1, sem copiar nada, quando o cofre não
# tem a chave, o arquivo não é comum só do dono (0600 ou 0400) ou o valor não é o da chave do registro (43 caracteres
# em base64url). O valor nunca vai para a tela.
write_node_key() {
  local source=$vault_dir/node-key value file
  if [[ -L $source || ! -f $source || ! $(stat -c %a "$source") =~ ^[46]00$ ]]; then return 1; fi
  value=$(<"$source")
  if [[ ! $value =~ ^[A-Za-z0-9_-]{43}$ ]]; then return 1; fi
  chown "0:$WORKER_UID" "$CONTROL_PLANE_DIR"
  file=$(mktemp "$CONTROL_PLANE_DIR/.node-key.XXXXXX")
  printf '%s' "$value" >"$file"
  chmod 0440 "$file"
  chown "0:$WORKER_UID" "$file"
  mv -fT "$file" "$CONTROL_PLANE_KEY"
}

# A pasta dos sinais do Wazuh (standard): root:<grupo do worker> 1770. O worker grava nela a `generation` dele (as contas
# AWS mudaram), e o bit t impede que ele troque ou apague os sinais do host (`aws-token` e `applied`), que ele só lê.
# O aws-token.sh e o wazuh-apply.sh a criam do mesmo jeito.
wazuh_signal_dir() {
  install -d -m 1770 -o 0 -g "$WORKER_UID" "$WAZUH_SIGNAL"
}

database_url() { # <papel> <senha>
  printf 'postgresql://%s:%s@postgres:5432/verax?sslmode=verify-full&sslrootcert=/etc/verax/tls/ca.crt' "$1" "$2"
}

# Cada linha vira CHAVE='valor': entre aspas simples, o Compose lê o valor literalmente, sem interpretar `$` (uma senha
# com `$TOKEN` no meio chegaria trocada). Valor com aspa simples ou quebra de linha não cabe nesse formato: recusa.
write_env() { # <arquivo> <CHAVE=valor...>
  local file=$run/$1 line key value
  : >"$file"
  chmod 0600 "$file"
  for line in "${@:2}"; do
    key=${line%%=*}
    value=${line#*=}
    if [[ $value == *"'"* || $value == *$'\n'* || $value == *$'\r'* ]]; then
      echo "Valor de $key com aspa simples ou quebra de linha: não cabe no arquivo de ambiente." >&2
      return 1
    fi
    printf "%s='%s'\n" "$key" "$value" >>"$file"
  done
}

# Standard: as cinco senhas do Wazuh (admin do indexer, wazuh_filebeat do manager, wazuh-wui da API do manager, o
# usuário só leitura verax_api_read do indexer e o verax_stats da API do manager, só com manager:read, para o medidor do
# worker), geradas pelo install.sh. Conferidas antes de qualquer arquivo ser escrito: num nó que passou a standard (ou
# que veio de uma versão sem a do verax_stats) sem rodar o install.sh de novo, a falta é dita com todas as letras, e
# nada sobe pela metade. Formato que todos os componentes aceitam e senhas diferentes entre si (scripts/lib-passwords.sh).
wazuh_passwords() {
  local name
  for name in wazuh-indexer-admin wazuh-indexer-filebeat wazuh-api wazuh-indexer-read wazuh-api-stats; do
    if [[ ! -s $secrets/$name ]]; then
      echo "Falta $secrets/$name: o perfil standard precisa das senhas do Wazuh, que o install.sh gera. Rode o" \
        "deploy.sh (ou o install.sh na VM) de novo antes de subir o nó." >&2
      return 1
    fi
  done
  # shellcheck source=SCRIPTDIR/../../wazuh/scripts/lib-passwords.sh
  source "$wazuh/scripts/lib-passwords.sh"
  INDEXER_ADMIN_PASSWORD=$(internal_secret wazuh-indexer-admin)
  INDEXER_FILEBEAT_PASSWORD=$(internal_secret wazuh-indexer-filebeat)
  WAZUH_API_PASSWORD=$(internal_secret wazuh-api)
  INDEXER_API_READ_PASSWORD=$(internal_secret wazuh-indexer-read)
  WAZUH_STATS_PASSWORD=$(internal_secret wazuh-api-stats)
  check_wazuh_passwords INDEXER_ADMIN_PASSWORD INDEXER_FILEBEAT_PASSWORD WAZUH_API_PASSWORD INDEXER_API_READ_PASSWORD \
    WAZUH_STATS_PASSWORD
}

# Agentes (WAZUH_AGENTS=true): o que o node.conf diz e o que o install.sh gerou, conferidos antes de qualquer arquivo
# ser escrito, nos mesmos formatos do install.sh. Preenche `agents_api` (para a API: o endereço, o cliente, as faixas
# liberadas, o limite, a CA do registro em base64 e a senha de registro, que só os administradores veem no painel) e
# `agents_worker` (o caminho da lista dos agentes e o cliente a quem eles pertencem), declaradas no render. A senha não
# vai para o worker nem para o manager por variável: o gerador a lê do arquivo, montado só leitura.
wazuh_agents() {
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])' ipv4 cidr file enrollment ca
  ipv4="$octet(\\.$octet){3}"
  cidr="$ipv4/(1[6-9]|2[0-9]|3[0-2])"
  if ! standard; then
    echo 'WAZUH_AGENTS=true só no perfil standard: o Wazuh só existe nele (NODE_PROFILE em /etc/verax/node.conf).' >&2
    return 1
  fi
  if [[ ! ${WAZUH_AGENTS_ADDRESS:-} =~ ^$ipv4$ ]]; then
    echo 'WAZUH_AGENTS_ADDRESS inválido em /etc/verax/node.conf: use o IP fixo dos agentes, sem máscara.' >&2
    return 1
  fi
  if [[ ! ${WAZUH_AGENTS_TENANT:-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
    echo 'WAZUH_AGENTS_TENANT inválido em /etc/verax/node.conf: use o id do cliente do nó.' >&2
    return 1
  fi
  if [[ -n ${WAZUH_AGENTS_SOURCES:-} && ! $WAZUH_AGENTS_SOURCES =~ ^$cidr(,$cidr)*$ ]]; then
    echo 'WAZUH_AGENTS_SOURCES inválido em /etc/verax/node.conf: IPv4 de /16 a /32, separados por vírgula.' >&2
    return 1
  fi
  if [[ -n ${WAZUH_AGENTS_MAX:-} ]] && { [[ ! $WAZUH_AGENTS_MAX =~ ^[1-9][0-9]{0,2}$ ]] || ((WAZUH_AGENTS_MAX > 500)); }; then
    echo 'WAZUH_AGENTS_MAX inválido em /etc/verax/node.conf: use um inteiro de 1 a 500.' >&2
    return 1
  fi
  for file in "$secrets/wazuh-agents-enrollment" "$agents_certs/ca.crt" "$agents_certs/manager.crt" \
    "$agents_certs/manager.key"; do
    if [[ ! -s $file ]]; then
      echo "Falta $file: com WAZUH_AGENTS=true, o install.sh gera a senha de registro e o certificado dos agentes." \
        "Rode o deploy.sh (ou o install.sh na VM) de novo antes de subir o nó." >&2
      return 1
    fi
  done
  enrollment=$(internal_secret wazuh-agents-enrollment)
  if [[ ! $enrollment =~ ^[A-Za-z0-9]{32,64}$ ]]; then
    echo "A senha de registro dos agentes ($secrets/wazuh-agents-enrollment) deve ter de 32 a 64 letras e dígitos." >&2
    return 1
  fi
  ca=$(base64 -w0 "$agents_certs/ca.crt")
  agents_api=(WAZUH_AGENTS=true "WAZUH_AGENTS_ADDRESS=$WAZUH_AGENTS_ADDRESS" "WAZUH_AGENTS_TENANT=$WAZUH_AGENTS_TENANT")
  if [[ -n ${WAZUH_AGENTS_SOURCES:-} ]]; then agents_api+=("WAZUH_AGENTS_SOURCES=$WAZUH_AGENTS_SOURCES"); fi
  if [[ -n ${WAZUH_AGENTS_MAX:-} ]]; then agents_api+=("WAZUH_AGENTS_MAX=$WAZUH_AGENTS_MAX"); fi
  agents_api+=("WAZUH_AGENTS_CA=$ca" "WAZUH_AGENTS_ENROLLMENT_PASSWORD=$enrollment")
  agents_worker=(WAZUH_AGENTS_FILE=/run/wazuh-agents/agents.json "WAZUH_AGENTS_TENANT=$WAZUH_AGENTS_TENANT")
}

# O modo do nó, conferido antes de qualquer arquivo ser escrito, nos mesmos formatos do install.sh e da API. Preenche
# `cell_api` (o modo, o domínio e o subdomínio da equipe) e `cell_worker` (o modo e as pastas dos pedidos), declaradas no
# render; no nó dedicado, as duas ficam vazias e nada muda. E `sso_api`, a entrada única pelo console (`staff_sso`).
node_mode() {
  local key
  case ${NODE_MODE:-dedicated} in
    dedicated)
      # A entrada única pelo console (SSO_ISSUER, SSO_CLIENT_ID e SSO_PUBLIC_KEY) vale em qualquer nó dedicado: no da
      # própria Verax (decisão de 16/11/2026) e, desde 02/12/2026, no de um cliente, onde o responsável entra como a
      # conta de suporte da Verax do nó (a API confere). O login só pela entrada única e a visão de cliente da equipe
      # continuam só no nó da Verax (PLAN=interno, sem o CUSTOMER_MODE): num nó de cliente, a partida para.
      for key in STAFF_PASSWORD_LOGIN_DISABLED STAFF_CUSTOMER_VIEW; do
        if [[ -n ${!key:-} ]] && [[ ${PLAN:-} != interno || ${CUSTOMER_MODE:-false} == true ]]; then
          echo "$key só existe com NODE_MODE=cell ou no nó dedicado da Verax (PLAN=interno, sem CUSTOMER_MODE). Tire a linha de /etc/verax/node.conf." >&2
          return 1
        fi
      done
      staff_sso || return 1
      return 0
      ;;
    cell) ;;
    *)
      echo 'NODE_MODE inválido em /etc/verax/node.conf: use dedicated ou cell.' >&2
      return 1
      ;;
  esac
  if ! standard; then
    echo 'NODE_MODE=cell só no perfil standard (NODE_PROFILE em /etc/verax/node.conf).' >&2
    return 1
  fi
  if [[ ${CUSTOMER_MODE:-false} == true ]]; then
    echo 'NODE_MODE=cell não usa o CUSTOMER_MODE: o primeiro acesso de cada cliente vem do plano de controle (start.sh tenant-bootstrap).' >&2
    return 1
  fi
  if [[ ${WAZUH_AGENTS:-false} == true ]]; then
    echo 'NODE_MODE=cell não tem os agentes do Wazuh (v1): tire WAZUH_AGENTS de /etc/verax/node.conf.' >&2
    return 1
  fi
  for key in PLAN PLAN_MAX_CLOUD_ACCOUNTS PLAN_MAX_USERS PLAN_MONTHLY_GIB PLAN_HISTORY_DAYS; do
    if [[ -n ${!key:-} ]]; then
      echo "NODE_MODE=cell não aceita $key: o plano é de cada cliente, gravado pelo plano de controle. Tire a linha de /etc/verax/node.conf." >&2
      return 1
    fi
  done
  if [[ -n ${STAFF_CUSTOMER_VIEW:-} ]]; then
    echo 'NODE_MODE=cell não aceita STAFF_CUSTOMER_VIEW: a visão de cliente da equipe é só do nó dedicado da Verax (PLAN=interno), com um cliente só. Tire a linha de /etc/verax/node.conf.' >&2
    return 1
  fi
  local domain=${CELL_DOMAIN:-}
  if ((${#domain} > 200)) || [[ ! $domain =~ $re_cell_domain ]]; then
    echo 'CELL_DOMAIN inválido em /etc/verax/node.conf: o domínio dos endereços, em minúsculas, sem ponto no fim (ex.: exemplo.com.br).' >&2
    return 1
  fi
  if ! is_tenant_slug "${CELL_STAFF_SLUG:-}"; then
    echo 'CELL_STAFF_SLUG inválido em /etc/verax/node.conf: o subdomínio da equipe da Verax (3 a 16 caracteres: minúsculas, números e hífen).' >&2
    return 1
  fi
  cell_api=(NODE_MODE=cell "CELL_DOMAIN=$CELL_DOMAIN" "CELL_STAFF_SLUG=$CELL_STAFF_SLUG")
  cell_worker=(NODE_MODE=cell "TENANT_BOOTSTRAP_DIR=$TENANT_REQUESTS_MOUNT"
    "TENANT_BOOTSTRAP_STATUS_DIR=$TENANT_STATUS_MOUNT")
  staff_sso || return 1
}

# Entrada única no SIEM pelo console do responsável (opcional; docs/runbooks/console-do-responsavel.md, seção 9): na
# célula, no endereço da equipe; no nó dedicado, só no nó da Verax (PLAN=interno, conferido em `node_mode`). A origem do
# console, o cliente e a chave PÚBLICA do console (o `x` do JWKS), fixada aqui e nunca baixada. As três juntas, nos
# formatos da API; nenhuma é segredo, e nada é lido de cofre (a chave de assinatura nunca chega ao nó). Sem nenhuma, nada
# muda. STAFF_PASSWORD_LOGIN_DISABLED=true (padrão false) tira o login com senha da equipe: só com a entrada única
# configurada, senão a equipe ficaria do lado de fora. STAFF_CUSTOMER_VIEW=true (padrão false; só no nó dedicado da
# Verax, conferido em `node_mode`) faz a equipe ver o painel como o cliente do nó: também só com a entrada única. Tudo
# vai para `sso_api`, só da API (o worker não recebe nada).
staff_sso() {
  local key present=0
  for key in SSO_ISSUER SSO_CLIENT_ID SSO_PUBLIC_KEY; do
    if [[ -n ${!key:-} ]]; then present=$((present + 1)); fi
  done
  if ((present > 0 && present < 3)); then
    echo 'SSO_ISSUER, SSO_CLIENT_ID e SSO_PUBLIC_KEY andam juntas em /etc/verax/node.conf (a entrada única pelo console): as três ou nenhuma.' >&2
    return 1
  fi
  if ((present == 3)); then
    if ((${#SSO_ISSUER} > 200)) || [[ ! $SSO_ISSUER =~ ^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
      echo 'SSO_ISSUER inválido em /etc/verax/node.conf: só a origem https do console, sem caminho (ex.: https://admin.exemplo.com.br).' >&2
      return 1
    fi
    if [[ $SSO_CLIENT_ID != verax-siem ]]; then
      echo 'SSO_CLIENT_ID inválido em /etc/verax/node.conf: use verax-siem.' >&2
      return 1
    fi
    if [[ ! $SSO_PUBLIC_KEY =~ ^[A-Za-z0-9_-]{43}$ ]]; then
      echo 'SSO_PUBLIC_KEY inválida em /etc/verax/node.conf: a chave PÚBLICA do console, o x do JWKS (43 caracteres em base64url).' >&2
      return 1
    fi
    sso_api+=("SSO_ISSUER=$SSO_ISSUER" "SSO_CLIENT_ID=$SSO_CLIENT_ID" "SSO_PUBLIC_KEY=$SSO_PUBLIC_KEY")
  fi
  case ${STAFF_PASSWORD_LOGIN_DISABLED:-false} in
    false) ;;
    true)
      if ((present != 3)); then
        echo 'STAFF_PASSWORD_LOGIN_DISABLED=true exige a entrada única (SSO_ISSUER, SSO_CLIENT_ID e SSO_PUBLIC_KEY em /etc/verax/node.conf).' >&2
        return 1
      fi
      sso_api+=(STAFF_PASSWORD_LOGIN_DISABLED=true)
      ;;
    *)
      echo 'STAFF_PASSWORD_LOGIN_DISABLED inválido em /etc/verax/node.conf: use true ou false.' >&2
      return 1
      ;;
  esac
  case ${STAFF_CUSTOMER_VIEW:-false} in
    false) ;;
    true)
      if ((present != 3)); then
        echo 'STAFF_CUSTOMER_VIEW=true exige a entrada única (SSO_ISSUER, SSO_CLIENT_ID e SSO_PUBLIC_KEY em /etc/verax/node.conf).' >&2
        return 1
      fi
      sso_api+=(STAFF_CUSTOMER_VIEW=true)
      ;;
    *)
      echo 'STAFF_CUSTOMER_VIEW inválido em /etc/verax/node.conf: use true ou false.' >&2
      return 1
      ;;
  esac
}

# As pastas do primeiro acesso dos clientes da célula: a dos pedidos (root:<grupo do worker> 1770: o worker grava, o
# bit t impede que ele troque o que não é dele, e o host apaga o pedido atendido), a das respostas (0755 de root: o
# worker só lê) e a das senhas (0700 de root; uma pasta por pedido, do usuário do contêiner do bootstrap). Ficam no
# tmpfs e sobrevivem à parada (um pedido pendente é atendido na partida seguinte).
tenant_bootstrap_dirs() {
  install -d -m 1770 -o 0 -g "$WORKER_UID" "$TENANT_REQUESTS"
  install -d -m 0755 -o 0 -g 0 "$TENANT_STATUS"
  install -d -m 0700 -o 0 -g 0 "$TENANT_PAYLOADS"
}

# Nó na AWS: os dois valores da confiança do papel de leitura de cada cliente, conferidos antes de qualquer arquivo ser
# escrito, nos formatos da API e do install.sh (packages/shared/src/aws-reader.ts): o ExternalId do nó e o papel da
# instância. Nenhum é segredo. Vão para `platform`, declarada no render: a API os mostra para a pilha, e o worker entra no
# papel com eles. Sem eles, o worker não entraria no papel de conta nenhuma: a partida para.
aws_reader_role() {
  if [[ ! ${AWS_READER_EXTERNAL_ID:-} =~ ^[A-Za-z0-9][A-Za-z0-9-]{15,63}$ ]]; then
    echo 'AWS_READER_EXTERNAL_ID ausente ou inválido em /etc/verax/node.conf: o ExternalId do nó, de 16 a 64 letras, números e hífen.' >&2
    return 1
  fi
  if [[ ! ${AWS_NODE_ROLE_ARN:-} =~ ^arn:aws:iam::[0-9]{12}:role/verax/nodes/verax-node-[a-z0-9-]{1,40}$ ]]; then
    echo 'AWS_NODE_ROLE_ARN ausente ou inválido em /etc/verax/node.conf: o papel da instância, arn:aws:iam::<conta>:role/verax/nodes/verax-node-<nome>.' >&2
    return 1
  fi
  platform+=("AWS_READER_EXTERNAL_ID=$AWS_READER_EXTERNAL_ID" "AWS_NODE_ROLE_ARN=$AWS_NODE_ROLE_ARN")
}

render() {
  case ${NODE_PROFILE:-lean} in
    lean | standard) ;;
    *)
      echo 'NODE_PROFILE inválido em /etc/verax/node.conf: use lean ou standard.' >&2
      return 1
      ;;
  esac
  # Fora da GCP (vm e aws): só o que não depende da GCP. A célula (canal pelo Pub/Sub, cofres no Secret Manager) e os
  # agentes (portas de entrada; a VM só tem saída) ficam de fora. A fonte `gcp` vale: o worker lê o Pub/Sub com a chave
  # da conta de serviço de leitura de cada conta, do cofre de credenciais (que ela exige).
  local platform=()
  case ${NODE_PLATFORM:-gcp} in
    gcp) ;;
    vm | aws)
      if cell || agents; then
        echo "NODE_PLATFORM=$NODE_PLATFORM não aceita NODE_MODE=cell nem WAZUH_AGENTS=true (/etc/verax/node.conf)." >&2
        return 1
      fi
      if [[ ,${SYNC_SOURCES:-}, == *,gcp,* && ${CREDENTIALS_VAULT:-false} != true ]]; then
        echo "NODE_PLATFORM=$NODE_PLATFORM: a fonte gcp em SYNC_SOURCES lê a chave do cofre e exige CREDENTIALS_VAULT=true (/etc/verax/node.conf)." >&2
        return 1
      fi
      # A API só aceita as chaves de leitura com ela (as da AWS e da GCP na VM própria; a da GCP no nó na AWS); o worker
      # lê as nuvens com elas e, no nó na AWS, a AWS pelo papel da instância.
      platform=("NODE_PLATFORM=$NODE_PLATFORM")
      if on_aws; then aws_reader_role || return 1; fi
      ;;
    *)
      echo 'NODE_PLATFORM inválido em /etc/verax/node.conf: use gcp, vm ou aws.' >&2
      return 1
      ;;
  esac
  if standard; then wazuh_passwords; fi
  local cell_api=() cell_worker=() sso_api=()
  node_mode || return 1
  local agents_api=() agents_worker=()
  case ${WAZUH_AGENTS:-false} in
    # O `|| return` deixa a parada explícita também quando o render roda num contexto sem `set -e` (o teste).
    true) wazuh_agents || return 1 ;;
    false) ;;
    *)
      echo 'WAZUH_AGENTS inválido em /etc/verax/node.conf: use true ou false.' >&2
      return 1
      ;;
  esac
  # Modo cliente: o worker publica o estado do nó nos guest attributes, com a versão instalada (o commit que o
  # install.sh grava em /etc/verax/images.env). Conferido antes de qualquer arquivo ser escrito. Sem a linha, nada muda.
  # Fora da GCP (vm e aws) não há guest attributes: o worker não publica nada.
  local node_status=() version
  case ${CUSTOMER_MODE:-false} in
    true)
      version=$(sed -n 's/^NODE_VERSION=//p' "$images_env" 2>/dev/null | tail -n 1) || version=''
      if [[ ! $version =~ ^[0-9a-f]{40}$ ]]; then
        echo "NODE_VERSION ausente ou fora do formato em $images_env: rode o deploy.sh (ou o install.sh na VM) de novo." >&2
        return 1
      fi
      # A versão vai também fora da GCP: na VM própria, o worker a informa ao plano de controle na sincronização.
      if outside_gcp; then
        node_status=("VERAX_NODE_COMMIT=$version")
      else
        node_status=(NODE_STATUS=true "VERAX_NODE_COMMIT=$version")
      fi
      ;;
    false) ;;
    *)
      echo 'CUSTOMER_MODE inválido em /etc/verax/node.conf: use true ou false.' >&2
      return 1
      ;;
  esac
  mkdir -p "$run"
  chmod 0700 "$run"
  if standard; then
    write_env memory.env "${MEMORY_STANDARD[@]}"
  else
    write_env memory.env "${MEMORY_LEAN[@]}"
  fi
  # O bootstrap.env existe sempre, vazio: o serviço `bootstrap` (perfil setup) o exige, e o `config --images` do
  # pull_images lê o projeto inteiro com esse perfil (sem o arquivo, o Compose recusa o projeto e nada é baixado). O
  # `start.sh bootstrap` o preenche só durante a execução.
  write_env bootstrap.env
  # Cada segredo numa atribuição própria. Lido direto num argumento (`write_env x "K=$(...)"`), uma falha passaria pelo
  # `set -e` sem parar nada, e o arquivo sairia com o valor vazio.
  local master migrator app session_key csrf_key
  master=$(internal_secret postgres-master)
  migrator=$(internal_secret postgres-migrator)
  app=$(internal_secret postgres-app)
  session_key=$(internal_secret better-auth-secret)
  csrf_key=$(internal_secret csrf-secret)
  # Standard: cada contêiner do Wazuh recebe só as senhas que usa (o security-init, as três que ele transforma em hash;
  # o manager, a do filebeat e a da API dele). A senha do admin do indexer não chega a nenhum contêiner que fica no
  # ar. A API e o worker leem o indexer do próprio nó com o usuário só leitura e a CA do volume público dos
  # certificados. O worker recebe também a pasta dos sinais do Wazuh (a tarefa wazuh-config, PR-V4') e a API do manager
  # com o usuário verax_stats, só manager:read, e a mesma CA (a tarefa wazuh-usage, PR-V6). A senha do verax_stats não
  # vai para o manager: o init-api-users.sh a entrega pela API dele, no wazuh-up.
  local indexer=() wazuh_worker=()
  if standard; then
    write_env wazuh-security.env "INDEXER_ADMIN_PASSWORD=$INDEXER_ADMIN_PASSWORD" \
      "INDEXER_FILEBEAT_PASSWORD=$INDEXER_FILEBEAT_PASSWORD" "INDEXER_API_READ_PASSWORD=$INDEXER_API_READ_PASSWORD"
    write_env wazuh-manager.env "INDEXER_PASSWORD=$INDEXER_FILEBEAT_PASSWORD" "API_PASSWORD=$WAZUH_API_PASSWORD"
    indexer=(INDEXER_URL=https://wazuh.indexer:9200 INDEXER_AUTH=node INDEXER_USERNAME=verax_api_read
      "INDEXER_PASSWORD=$INDEXER_API_READ_PASSWORD" INDEXER_CA_FILE=/etc/verax/wazuh/root-ca.pem)
    wazuh_worker=("WAZUH_SIGNAL_DIR=$WAZUH_SIGNAL_MOUNT" WAZUH_API_URL=https://wazuh.manager:55000
      WAZUH_API_CA_FILE=/etc/verax/wazuh/root-ca.pem "WAZUH_STATS_PASSWORD=$WAZUH_STATS_PASSWORD")
  fi

  write_env postgres.env POSTGRES_USER=verax "POSTGRES_PASSWORD=$master" POSTGRES_DB=verax
  write_env db-bootstrap.env \
    DB_MASTER_USERNAME=verax "DB_MASTER_PASSWORD=$master" \
    "MIGRATOR_DATABASE_URL=$(database_url verax_migrator "$migrator")" \
    "DATABASE_URL=$(database_url verax_app "$app")"
  write_env migrate.env NODE_ENV=production "DATABASE_URL=$(database_url verax_migrator "$migrator")"
  # E-mail opcional: contas novas nascem com senha temporária. Só com MAIL_TRANSPORT=smtp a senha da caixa de envio
  # é lida do cofre (e passa a ser obrigatória).
  local mail=(MAIL_TRANSPORT=none "MAIL_FROM=$MAIL_FROM") smtp_password
  if [[ ${MAIL_TRANSPORT:-none} == smtp ]]; then
    smtp_password=$(external_secret smtp-password)
    mail=(MAIL_TRANSPORT=smtp "MAIL_FROM=$MAIL_FROM" "SMTP_HOST=$SMTP_HOST" "SMTP_PORT=$SMTP_PORT"
      "SMTP_USER=$SMTP_USER" "SMTP_PASSWORD=$smtp_password")
  fi
  # Avisos por e-mail (PR-16): com o e-mail ligado, o worker recebe o mesmo bloco e a origem do painel (o link dos
  # avisos). Sem ele, nada entra no worker.env, que sai como antes, e o worker deixa os avisos como `skipped`.
  local mail_worker=()
  if [[ ${MAIL_TRANSPORT:-none} == smtp ]]; then mail_worker=("${mail[@]}" "WEB_ORIGIN=$WEB_ORIGIN"); fi
  # Plano do nó, o mesmo na API e no worker. Os ajustes só entram quando definidos no node.conf; a API e o worker
  # conferem a combinação na partida (no enterprise, os quatro são obrigatórios).
  # Na célula, nada do plano: no lugar dele, o modo da célula (`cell_api` e `cell_worker`).
  local plan=() key
  if cell; then
    plan=("${cell_api[@]}")
  else
    plan=("PLAN=${PLAN:?defina PLAN em /etc/verax/node.conf}")
    for key in PLAN_MAX_CLOUD_ACCOUNTS PLAN_MAX_USERS PLAN_MONTHLY_GIB PLAN_HISTORY_DAYS; do
      if [[ -n ${!key:-} ]]; then plan+=("$key=${!key}"); fi
    done
  fi
  local plan_worker=("${plan[@]}")
  if cell; then plan_worker=("${cell_worker[@]}"); fi
  # Tópico do nó para o sink de um projeto GCP de cliente: Contas cloud monta o comando do sink com ele. É o nome que
  # o módulo do Terraform dá ao tópico de cada projeto (`<prefixo>-security-<projeto>`, no projeto do nó; o prefixo é
  # o mesmo dos cofres), sem o projeto no fim. Não é segredo. Um teste da API confere que os dois continuam iguais.
  # A API só aceita a variável no formato do módulo (as mesmas regras de project_id e name_prefix, que o install.sh
  # já confere): com um node.conf editado depois fora delas, a variável fica de fora e a API sobe mesmo assim, com
  # Contas cloud mostrando o comando com o tópico a preencher.
  # Na célula, o tópico é de cada conta (`vxc-<célula>-gcp-<UUID da conta>`, envs/cell-tenant), nunca o do nome do
  # projeto (que voltaria depois da exclusão de um cliente): a API sobe sem o prefixo. Fora da GCP (vm e aws) não há
  # projeto do nó (o cliente cria o tópico e a assinatura no projeto dele e cola a chave de leitura): também sem o
  # prefixo, e sem aviso.
  local sink_topic=()
  if cell || outside_gcp; then
    :
  elif [[ $VERAX_GCP_PROJECT =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ && $VERAX_SECRET_PREFIX =~ ^[a-z][a-z0-9-]{3,18}$ ]]; then
    sink_topic=("GCP_SINK_TOPIC_PREFIX=projects/$VERAX_GCP_PROJECT/topics/$VERAX_SECRET_PREFIX-security-")
  else
    echo "AVISO: VERAX_GCP_PROJECT ou VERAX_SECRET_PREFIX fora do formato em /etc/verax/node.conf: a API sobe sem o" \
      "tópico do sink de projeto de cliente (Contas cloud mostra o comando com o tópico a preencher)." >&2
  fi
  # IP de saída do nó (o IP fixo do NAT, no perfil standard): Contas cloud o mostra como o `NodeEgressIps` da pilha do
  # papel de leitura da AWS e o filtro de IP recomendado para o token do Cloudflare. Não é segredo. Vai só no formato que o install.sh confere (IPv4 com /32, separados por
  # vírgula), o mesmo que a API aceita: com um node.conf editado depois fora dele, a variável fica de fora, com o aviso,
  # e a API sobe mesmo assim (a tela recomenda o filtro sem mostrar o IP).
  local egress=()
  if [[ -n ${NODE_EGRESS_IPS:-} ]]; then
    local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    local egress_ip="$octet(\\.$octet){3}/32"
    if [[ $NODE_EGRESS_IPS =~ ^$egress_ip(,$egress_ip)*$ ]]; then
      egress=("NODE_EGRESS_IPS=$NODE_EGRESS_IPS")
    else
      echo "AVISO: NODE_EGRESS_IPS fora do formato em /etc/verax/node.conf: a API sobe sem o IP de saída do nó" \
        "(Contas cloud recomenda o filtro de IP do token do Cloudflare sem mostrar o IP)." >&2
    fi
  fi
  # Papel de leitura sem chave da AWS (PR-V3'): o ID único da conta de serviço do nó no Google e o audience do token,
  # os valores que Contas cloud mostra para a pilha do cliente (com o IP de saída acima). Nenhum é segredo. Cada um vai
  # só quando o node.conf tem a linha, e só no formato que o install.sh, a API e o template aceitam (21 dígitos; https,
  # host em minúsculas e caminho sem curinga): fora dele, a variável fica de fora, com o aviso, e a API sobe mesmo
  # assim (sem o ID, a tela o pede à Verax; sem o audience, vale o padrão do template). Sem nenhum dos dois, o api.env
  # sai como antes.
  local aws_reader=()
  # Na célula, a conta de serviço da VM é de todos os clientes: mostrada como o `NodeServiceAccountId` da pilha, deixaria
  # um cliente cadastrar a conta AWS de outro (o confused deputy). A identidade é de cada cliente (CE-11); até lá, a
  # variável fica de fora, com o aviso.
  if cell && [[ -n ${NODE_SA_UNIQUE_ID:-} ]]; then
    echo "AVISO: NODE_SA_UNIQUE_ID não vale na célula (a conta de serviço da VM é de todos os clientes): a API e o" \
      "worker sobem sem ela, e a conexão da AWS espera a identidade de cada cliente." >&2
  elif outside_gcp && [[ -n ${NODE_SA_UNIQUE_ID:-} ]]; then
    # Fora da GCP não há conta de serviço da VM: com a variável, o worker pediria o token ao metadata do Google.
    echo "AVISO: NODE_SA_UNIQUE_ID não vale no modo $NODE_PLATFORM (não há conta de serviço do Google na VM): a API e o" \
      "worker sobem sem ela." >&2
  elif [[ -n ${NODE_SA_UNIQUE_ID:-} ]]; then
    if [[ $NODE_SA_UNIQUE_ID =~ ^[0-9]{21}$ ]]; then
      aws_reader+=("NODE_SA_UNIQUE_ID=$NODE_SA_UNIQUE_ID")
    else
      echo "AVISO: NODE_SA_UNIQUE_ID fora do formato em /etc/verax/node.conf: a API sobe sem o ID da conta de serviço" \
        "do nó (Contas cloud não o mostra para a pilha da AWS)." >&2
    fi
  fi
  if [[ -n ${AWS_WEB_IDENTITY_AUDIENCE:-} ]]; then
    local audience_pattern='^https://[a-z0-9.-]+(/[A-Za-z0-9._-]+)*$'
    if ((${#AWS_WEB_IDENTITY_AUDIENCE} <= 256)) && [[ $AWS_WEB_IDENTITY_AUDIENCE =~ $audience_pattern ]]; then
      aws_reader+=("AWS_WEB_IDENTITY_AUDIENCE=$AWS_WEB_IDENTITY_AUDIENCE")
    else
      echo "AVISO: AWS_WEB_IDENTITY_AUDIENCE fora do formato em /etc/verax/node.conf: a API sobe com o audience" \
        "padrão do template." >&2
    fi
  fi
  # Ataques web pelos logs do ALB (AWS_WEB_LOGS_ENABLED): a linha do node.conf é a escolha deste nó, o mesmo valor na API
  # e no worker. Sem ela, nada entra nos arquivos, que saem como antes, e vale o padrão da versão instalada. Fora do
  # formato (a linha vazia também), desliga, com o aviso: quem mexeu na linha queria mudar alguma coisa, e o lado seguro é
  # não ler log nenhum. Na célula, a API e o worker não os ligam com valor nenhum.
  local web_logs=()
  case ${AWS_WEB_LOGS_ENABLED-sem linha} in
    'sem linha') ;;
    true | false) web_logs=("AWS_WEB_LOGS_ENABLED=$AWS_WEB_LOGS_ENABLED") ;;
    *)
      echo "AVISO: AWS_WEB_LOGS_ENABLED fora do formato em /etc/verax/node.conf (true ou false): o nó sobe com os" \
        "ataques web pelos logs do ALB desligados." >&2
      web_logs=(AWS_WEB_LOGS_ENABLED=false)
      ;;
  esac
  # Bloqueio de IP no WAF com aprovação (WAF_BLOCKING): nasce desligado. A linha do node.conf é a escolha deste nó, o
  # mesmo valor na API e no worker; fora do formato, desliga, com o aviso. O teto (WAF_BLOCK_MAX_ENTRIES, só dígitos) e a
  # lista do que nunca é bloqueado (WAF_BLOCK_NEVER, faixas CIDR separadas por vírgula) só entram com o formato certo; a
  # API e o worker conferem cada faixa de novo na partida.
  local waf_blocking=()
  case ${WAF_BLOCKING-sem linha} in
    'sem linha') ;;
    true | false) waf_blocking=("WAF_BLOCKING=$WAF_BLOCKING") ;;
    *)
      echo "AVISO: WAF_BLOCKING fora do formato em /etc/verax/node.conf (true ou false): o nó sobe com o bloqueio no" \
        "WAF desligado." >&2
      waf_blocking=(WAF_BLOCKING=false)
      ;;
  esac
  if [[ -n ${WAF_BLOCK_MAX_ENTRIES-} ]]; then
    if [[ $WAF_BLOCK_MAX_ENTRIES =~ ^[1-9][0-9]{0,3}$ ]]; then
      waf_blocking+=("WAF_BLOCK_MAX_ENTRIES=$WAF_BLOCK_MAX_ENTRIES")
    else
      echo "AVISO: WAF_BLOCK_MAX_ENTRIES fora do formato em /etc/verax/node.conf (de 1 a 5000): vale o padrão." >&2
    fi
  fi
  if [[ -n ${WAF_BLOCK_NEVER-} ]]; then
    if [[ $WAF_BLOCK_NEVER =~ ^[0-9a-fA-F.:/,]{1,4000}$ ]]; then
      waf_blocking+=("WAF_BLOCK_NEVER=$WAF_BLOCK_NEVER")
    else
      echo "AVISO: WAF_BLOCK_NEVER fora do formato em /etc/verax/node.conf (faixas CIDR separadas por vírgula): a" \
        "lista fica vazia." >&2
    fi
  fi
  # Casos: o agrupamento dos alertas e a triagem em massa (CASES_MODE): a linha do node.conf é a escolha deste nó, o mesmo
  # valor na API e no worker. Sem ela, nada entra nos arquivos, e vale o padrão da versão instalada. Fora do formato (a linha
  # vazia também), desliga, com o aviso.
  local cases=()
  case ${CASES_MODE-sem linha} in
    'sem linha') ;;
    off | shadow | on) cases=("CASES_MODE=$CASES_MODE") ;;
    *)
      echo "AVISO: CASES_MODE fora do formato em /etc/verax/node.conf (off, shadow ou on): o nó sobe com os casos" \
        "desligados." >&2
      cases=(CASES_MODE=off)
      ;;
  esac
  # Sincronização com o plano de controle: no modo cliente, nos nós da GCP, na VM própria e no nó na AWS, nunca na
  # célula (que tem o canal dela). A origem vem do node.conf só no formato (a origem https, sem caminho); fora dele ou
  # sem a linha, o worker usa a de produção. Sem a identidade, o nó sobe sem a sincronização, com o aviso: nos nós da
  # GCP, o NODE_SA_UNIQUE_ID (o plano de controle confere o `sub` do token); na VM própria, a chave do nó do cofre
  # local. No nó na AWS, a identidade é o papel da instância, que o worker já alcança. Nenhum valor vai para a tela.
  local control_plane=()
  if customer && ! cell; then
    # A chave da partida anterior sai antes de tudo: só a do cofre de agora entra.
    control_plane_dir
    rm -f "$CONTROL_PLANE_DIR"/.node-key.* "$CONTROL_PLANE_KEY"
    control_plane=(CONTROL_PLANE_SYNC=true)
    if [[ -n ${CONTROL_PLANE_ORIGIN:-} ]]; then
      if ((${#CONTROL_PLANE_ORIGIN} <= 200)) && [[ $CONTROL_PLANE_ORIGIN =~ ^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
        control_plane+=("CONTROL_PLANE_ORIGIN=$CONTROL_PLANE_ORIGIN")
      else
        echo "AVISO: CONTROL_PLANE_ORIGIN fora do formato em /etc/verax/node.conf (só a origem https, sem caminho):" \
          "o worker usa a origem padrão do plano de controle." >&2
      fi
    fi
    # Usuários pedidos pela Verax no console: ligados por padrão; CONTROL_PLANE_USERS=false no node.conf é o interruptor
    # do cliente (o worker recusa cada pedido com users_disabled). Outro valor desliga também, com o aviso: quem mexeu
    # na linha queria mudar alguma coisa, e o lado seguro é não criar contas.
    # Sem a linha, ligados; a linha vazia (`CONTROL_PLANE_USERS=`) é um valor fora do formato e desliga, com o aviso.
    case ${CONTROL_PLANE_USERS-true} in
      true) ;;
      false) control_plane+=(CONTROL_PLANE_USERS=false) ;;
      *)
        echo "AVISO: CONTROL_PLANE_USERS fora do formato em /etc/verax/node.conf (true ou false): o nó recusa os" \
          "usuários pedidos pela Verax no console até a linha ser corrigida." >&2
        control_plane+=(CONTROL_PLANE_USERS=false)
        ;;
    esac
    if vm; then
      if write_node_key; then
        control_plane+=("CONTROL_PLANE_NODE_KEY_FILE=$CONTROL_PLANE_KEY_MOUNT")
      else
        echo "AVISO: o cofre local não tem a chave do nó ($vault_dir/node-key, 0600, do registro): o nó sobe sem a" \
          "sincronização com o plano de controle. Rode o instalador de novo (sudo bash verax-install.sh --atualizar)." >&2
        control_plane=()
      fi
    elif on_aws; then
      : # O papel da instância (o metadata da EC2, só no worker) é a identidade: nada a ler aqui.
    elif [[ " ${aws_reader[*]} " != *' NODE_SA_UNIQUE_ID='* ]]; then
      echo "AVISO: sem o NODE_SA_UNIQUE_ID no formato em /etc/verax/node.conf, o nó sobe sem a sincronização com o" \
        "plano de controle (o token do nó não teria como ser conferido)." >&2
      control_plane=()
    fi
  fi
  # Turnstile (desafio no login e no "esqueci minha senha" do painel): a chave do site no node.conf é o interruptor.
  # Sem a linha, nada é lido e o api.env sai como sempre (o nó da Verax, enquanto não ligar). Com ela, a chave secreta
  # vem do cofre como o token do túnel: cofre ainda sem valor, o nó sobe sem o desafio e avisa; qualquer outro erro
  # para a partida. As duas chaves só entram juntas: a API recusa uma sem a outra.
  local turnstile=() turnstile_secret status=0
  if [[ -n ${TURNSTILE_SITE_KEY:-} ]]; then
    turnstile_secret=$(external_secret turnstile-secret-key) || status=$?
    if ((status == 3)); then
      echo "AVISO: TURNSTILE_SITE_KEY definida no node.conf, mas o cofre da chave secreta ainda não tem valor: o" \
        "login sobe sem o desafio do Turnstile. Grave a chave (docs/runbooks/no-verax.md) e reinicie:" \
        "sudo systemctl restart verax-node" >&2
    elif ((status != 0)); then
      return "$status"
    else
      turnstile=("TURNSTILE_SITE_KEY=$TURNSTILE_SITE_KEY" "TURNSTILE_SECRET_KEY=$turnstile_secret")
    fi
  fi
  # Cofre de credenciais: só no nó que tem o segredo `credentials-key` (CREDENTIALS_VAULT=true; sem a linha, false). O
  # nó da Verax não liga: nada é lido, e os arquivos de ambiente saem como antes. Vem depois do e-mail e do Turnstile:
  # uma falha na leitura deles para a partida antes de as chaves do worker irem para a memória.
  local vault_api=() vault_worker=()
  case ${CREDENTIALS_VAULT:-false} in
    true) credentials_vault ;;
    false) ;;
    *)
      echo 'CREDENTIALS_VAULT inválido em /etc/verax/node.conf: use true ou false.' >&2
      return 1
      ;;
  esac
  # TRUST_PROXY_HOPS=1: um proxy confiável na frente da API, o Cloudflare (o cloudflared só repassa).
  write_env api.env \
    NODE_ENV=production LOG_LEVEL=info PORT=3000 \
    "WEB_ORIGIN=$WEB_ORIGIN" "API_ORIGIN=$API_ORIGIN" \
    TRUST_PROXY_HOPS=1 \
    "BETTER_AUTH_SECRET=$session_key" \
    "CSRF_SECRET=$csrf_key" \
    "${mail[@]}" \
    "${plan[@]}" \
    "${sso_api[@]}" \
    "${indexer[@]}" \
    "${sink_topic[@]}" \
    "${egress[@]}" \
    "${aws_reader[@]}" \
    "${web_logs[@]}" \
    "${waf_blocking[@]}" \
    "${cases[@]}" \
    "${turnstile[@]}" \
    "${agents_api[@]}" \
    "${vault_api[@]}" \
    "${platform[@]}" \
    "DATABASE_URL=$(database_url verax_app "$app")"
  # O worker recebe os mesmos valores do papel de leitura da AWS, já conferidos acima (PR-V5'): com o ID da conta de
  # serviço, a conferência real da conexão (o token do Google com o audience, o STS e os buckets) e a do `sub` do token
  # na partida; com o IP de saída, a simulação da permissão demais. Sem as linhas no node.conf, o worker.env sai como
  # antes, e o "Verificar" responde que o nó não confere a conexão.
  write_env worker.env \
    NODE_ENV=production LOG_LEVEL=info \
    "SYNC_SOURCES=$SYNC_SOURCES" SYNC_INTERVAL_SECONDS=60 \
    "${mail_worker[@]}" \
    "${plan_worker[@]}" \
    "${indexer[@]}" \
    "${egress[@]}" \
    "${aws_reader[@]}" \
    "${web_logs[@]}" \
    "${waf_blocking[@]}" \
    "${cases[@]}" \
    "${wazuh_worker[@]}" \
    "${agents_worker[@]}" \
    "${vault_worker[@]}" \
    "${node_status[@]}" \
    "${control_plane[@]}" \
    "${platform[@]}" \
    "DATABASE_URL=$(database_url verax_app "$app")"
  # Túnel: com o cofre ainda sem valor, o nó sobe sem o cloudflared (banco, API e coleta já rodam) e avisa; gravado o
  # token, `sudo systemctl restart verax-node` liga o túnel. Qualquer outro erro na leitura (permissão, rede, valor
  # inválido) para a partida, como nos outros segredos. O arquivo existe sempre (vazio sem o token): o Compose o exige.
  local tunnel
  status=0
  tunnel=$(external_secret cloudflare-tunnel-token) || status=$?
  if ((status == 3)); then
    write_env cloudflared.env
    echo "AVISO: sem o token do túnel, o nó sobe sem o cloudflared e o painel não alcança a API. Grave o token" \
      "(docs/runbooks/no-verax.md) e reinicie: sudo systemctl restart verax-node" >&2
  elif ((status != 0)); then
    return "$status"
  else
    write_env cloudflared.env "TUNNEL_TOKEN=$tunnel"
  fi
}

# Toda imagem do nó é fixada pelo digest (`imagem@sha256:...`): a que já está no disco é a definitiva, e só o que
# falta é baixado. Um `compose pull` a cada partida iria ao registro de cada imagem toda vez (as do Wazuh, no Docker
# Hub, anônimo e com limite por IP) e, com o registro fora do ar num reboot, pararia a partida antes de o banco subir.
pull_images() { # [--base]
  local images image
  # A lista primeiro, numa atribuição própria: um erro do Compose (um arquivo de ambiente que falte) para a partida com
  # o motivo no journal. Numa substituição de processo (`done < <(...)`), ele passaria em silêncio e nada seria baixado.
  images=$(compose "$@" --profile setup config --images) || return 1
  while read -r image; do
    [[ -n $image ]] || continue
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image"
  done <<<"$images"
}

# Wazuh do perfil standard (verax-wazuh.service), depois da pilha da aplicação (o painel fica no ar antes; a tarefa
# `wazuh` do worker só registra o erro até o indexer subir). Mesma sequência do infra/wazuh/scripts/ci-test.sh:
# certificados (só na primeira vez), usuários do indexer com o hash das senhas, indexer, configuração de segurança,
# retenção e snapshot, configuração do manager (com ele parado), manager (num contêiner novo), a conferência do que ele
# lê e o teste de fumaça. Os scripts do pacote chamam o Compose deste mesmo projeto pelas variáveis COMPOSE_*. Os
# arquivos de ambiente são os do `up` (o serviço exige o verax-node).
wazuh_up() {
  if ! standard; then
    echo 'O Wazuh só existe no perfil standard (NODE_PROFILE em /etc/verax/node.conf).' >&2
    return 2
  fi
  wazuh_passwords
  if [[ ! -f $run/memory.env || ! -f $run/wazuh-manager.env ]]; then
    echo "Arquivos de ambiente ausentes: o 'start.sh up' (verax-node.service) vem antes." >&2
    return 1
  fi
  # Os mesmos arquivos do compose(), com o dos agentes e o do cofre quando ligados: o projeto é um só.
  COMPOSE_FILE=/opt/verax/compose.yaml:/opt/verax/compose.wazuh.yaml
  if agents; then COMPOSE_FILE+=:/opt/verax/compose.wazuh-agents.yaml; fi
  if [[ ${CREDENTIALS_VAULT:-false} == true ]]; then COMPOSE_FILE+=:/opt/verax/compose.vault.yaml; fi
  if cell; then COMPOSE_FILE+=:/opt/verax/compose.cell.yaml; fi
  export COMPOSE_FILE
  export COMPOSE_ENV_FILES=/etc/verax/images.env,$run/memory.env
  install -d -m 0700 "$WAZUH_AWS"
  wazuh_signal_dir
  pull_images
  compose --profile setup run --rm certs-init
  compose --profile setup run --rm security-init
  compose up --detach --wait --wait-timeout 600 wazuh.indexer
  bash "$wazuh/scripts/security-admin.sh"
  bash "$wazuh/scripts/configure-indexer.sh"
  # O token do Google antes do manager (o módulo da AWS roda ao subir). Uma falha não para o Wazuh: o timer tenta de
  # novo em 10 min, o token anterior vale até 1 hora, e o worker avisa se ele envelhecer. No modo vm, no lugar do token,
  # as sessões de 1 hora da chave de leitura de cada conta AWS (o mesmo script e o mesmo timer).
  /opt/verax/bin/aws-token.sh ||
    echo 'AVISO: a credencial do Wazuh para a AWS não foi renovada agora; o verax-aws-token.timer tenta de novo.' >&2
  # O manager parado antes da configuração: o wazuh-apply.sh só a deixa pronta para a partida dele, sem sinal, e a única
  # partida é a de baixo, conferida depois. Ele pode estar no ar aqui: depois de uma queda do nó (sem o wazuh-down), o
  # Docker o religa sozinho (restart: unless-stopped). Aí o script o subiria num contêiner novo e o conferiria, a linha
  # de baixo seria uma segunda partida, e uma falha daquela conferência pararia o wazuh-up (set -e).
  compose stop wazuh.manager
  /opt/verax/bin/wazuh-apply.sh
  # O manager sempre num contêiner novo: o init da imagem só copia a configuração gerada para /var/ossec/etc quando roda
  # inteiro, e no reinício do mesmo contêiner (o parado pelo wazuh-down, ou o de antes do reboot) ele para antes da
  # cópia num nó sem grupos de agentes (infra/node/compose.wazuh.yaml). O indexer já está no ar e fica como está.
  compose up --detach --wait --wait-timeout 900 --force-recreate --no-deps wazuh.manager
  # A conferência do que ele lê (o wazuh-apply.sh de novo, agora com ele no ar), que grava o sinal para o worker (a
  # chamada de cima, com ele parado, só deixa a configuração pronta): ok com a gerada; diferente, ele aplica de novo e,
  # sem conseguir, grava o erro. Uma falha não para a partida: o resto (o usuário do medidor, o smoke test e a guarda do
  # metadata) roda do mesmo jeito.
  /opt/verax/bin/wazuh-apply.sh ||
    echo 'AVISO: o manager subiu, mas a configuração dele não foi conferida (veja acima); o timer tenta de novo.' >&2
  # O usuário verax_stats da API do manager (só manager:read), que o worker usa no medidor (PR-V6): criado ou acertado
  # pela API, com o wazuh-wui; idempotente. Uma falha para a partida, como o smoke test.
  WAZUH_API_PASSWORD=$WAZUH_API_PASSWORD WAZUH_STATS_PASSWORD=$WAZUH_STATS_PASSWORD \
    bash "$wazuh/scripts/init-api-users.sh"
  # Com os agentes, o smoke test espera só a 1514 e a 1515 publicadas no manager e confere o registro (certificado do IP
  # dos agentes e senha errada recusada); sem eles, nenhuma porta.
  local agents_address=''
  if agents; then agents_address=$WAZUH_AGENTS_ADDRESS; fi
  INDEXER_ADMIN_PASSWORD=$INDEXER_ADMIN_PASSWORD INDEXER_FILEBEAT_PASSWORD=$INDEXER_FILEBEAT_PASSWORD \
    WAZUH_API_PASSWORD=$WAZUH_API_PASSWORD INDEXER_API_READ_PASSWORD=$INDEXER_API_READ_PASSWORD \
    WAZUH_STATS_PASSWORD=$WAZUH_STATS_PASSWORD WAZUH_AGENTS_ADDRESS=$agents_address bash "$wazuh/scripts/smoke-test.sh"
  # A guarda do metadata vale para o Wazuh (no molde do teste do EC2, infra/wazuh/scripts/bootstrap-host.sh): sem
  # resposta (000) no manager e no indexer. Se algum alcançar, os dois param e a partida falha.
  local service status
  for service in wazuh.manager wazuh.indexer; do
    status=$(compose exec -T "$service" curl -s -m 3 -o /dev/null -w '%{http_code}' -H 'Metadata-Flavor: Google' \
      http://169.254.169.254/computeMetadata/v1/instance/id || true)
    if [[ $status != 000 ]]; then
      echo "ERRO: $service alcança o servidor de metadados da VM (HTTP $status). O Wazuh foi parado." >&2
      compose stop wazuh.manager wazuh.indexer
      return 1
    fi
  done
  echo 'Wazuh no ar: manager e indexer sem acesso ao servidor de metadados.'
}

wazuh_down() {
  if standard; then compose stop wazuh.manager wazuh.indexer; fi
}

up() {
  # A guarda do metadata já está valendo desde antes do Docker (verax-metadata-guard.service); aqui ela é só
  # reafirmada, para uma partida sem reboot logo depois de uma atualização do script. No modo vm, a guarda é a da VM
  # própria (verax-vm-metadata-guard.service: todos os contêineres sem o metadata da nuvem); no nó na AWS, a da EC2
  # (verax-aws-metadata-guard.service: só o worker alcança o metadata, pela credencial do papel da instância).
  case ${NODE_PLATFORM:-gcp} in
    vm) /opt/verax/bin/vm-metadata-guard.sh ;;
    aws) /opt/verax/bin/aws-metadata-guard.sh ;;
    *) /opt/verax/bin/metadata-guard.sh ;;
  esac
  render
  # Standard: a pasta dos sinais do Wazuh antes de o worker subir (o compose.wazuh.yaml a monta nele, com escrita). Sem
  # ela, o Docker a criaria só para o root, e a tarefa wazuh-config do worker falharia até o wazuh-up.
  if standard; then wazuh_signal_dir; fi
  # Célula: as pastas dos pedidos do primeiro acesso antes de o worker subir (o compose.cell.yaml as monta nele). Sem
  # elas, o Docker criaria a dos pedidos só para o root, e o worker não gravaria.
  if cell; then tenant_bootstrap_dirs; fi
  # A pasta da chave do nó antes de o worker subir (o compose.yaml a monta nele), vazia fora da VM própria. Sem ela, o
  # Docker a criaria no lugar.
  control_plane_dir
  # Só as imagens da aplicação: as do Wazuh ficam para o `wazuh-up`, e o painel não espera por elas.
  pull_images --base
  compose up --detach --wait postgres
  # Sequência do deploy, a mesma do teste da imagem no CI.
  compose --profile setup run --rm db-bootstrap
  compose --profile setup run --rm migrate
  compose --profile setup run --rm db-bootstrap
  compose up --detach --wait api
  compose up --detach worker
  if [[ -s $run/cloudflared.env ]]; then
    compose up --detach cloudflared
  else
    compose rm --stop --force cloudflared >/dev/null 2>&1 || true
  fi
}

# Só o túnel, depois de um `up` que subiu sem ele (o cofre do token ainda vazio): no nó de cliente, o plano de controle
# grava o token minutos depois de a VM nascer, e a instalação sem operador (boot-install.sh, PR-N7) chama este comando a
# cada 60 s até ele subir. Relê o cofre como o render e, com valor, reescreve o cloudflared.env e sobe só o cloudflared
# (`--no-deps`: a API, o worker e o Wazuh ficam como estão; o `restart` do verax-node pararia tudo, o Wazuh junto). Sai
# com 3 enquanto o cofre não tem valor e com 1 em qualquer outro erro, como o external_secret.
tunnel() {
  if [[ ! -f $run/memory.env || ! -f $run/api.env ]]; then
    echo "Arquivos de ambiente ausentes: o 'start.sh up' (verax-node.service) vem antes." >&2
    return 1
  fi
  local token status=0
  token=$(external_secret cloudflare-tunnel-token) || status=$?
  if ((status != 0)); then return "$status"; fi
  write_env cloudflared.env "TUNNEL_TOKEN=$token"
  compose up --detach --no-deps cloudflared
}

# A parada tira as chaves do cofre e a chave do nó da memória junto com os contêineres, mesmo que o Compose falhe, e
# também o token do Google, os profiles da AWS e os sinais do Wazuh: sem a pasta dos profiles, o aws-token.sh e o
# wazuh-apply.sh não fazem nada até o próximo wazuh-up. O resto de /run/verax, os arquivos de ambiente, fica e é
# reescrito na próxima partida, como sempre foi.
down() {
  local status=0
  compose down || status=$?
  discard_worker_keys
  rm -f "$CONTROL_PLANE_KEY"
  rm -rf "$WAZUH_AWS" "$WAZUH_SIGNAL" "$run/wazuh-apply"
  return "$status"
}

bootstrap() {
  : "${BOOTSTRAP_ADMIN_EMAIL:?defina BOOTSTRAP_ADMIN_EMAIL}"
  render
  write_env bootstrap.env \
    "BOOTSTRAP_ADMIN_EMAIL=$BOOTSTRAP_ADMIN_EMAIL" \
    "BOOTSTRAP_ADMIN_NAME=${BOOTSTRAP_ADMIN_NAME:-Administrador Verax}" \
    "BOOTSTRAP_TENANT_NAME=${BOOTSTRAP_TENANT_NAME:-}" \
    "BOOTSTRAP_GCP_ACCOUNTS=${BOOTSTRAP_GCP_ACCOUNTS:-}" \
    "BOOTSTRAP_RENEW_ADMIN_PASSWORD=${BOOTSTRAP_RENEW_ADMIN_PASSWORD:-false}"
  # A senha temporária do admin sai em duas linhas marcadas da saída: elas vão para um arquivo só de root, e o resto
  # aparece na tela. Quem instala lê o arquivo pelo SSH e apaga (docs/runbooks/no-verax.md). Mesmo se o bootstrap
  # falhar depois de gerar a senha, as linhas marcadas nunca vão para a tela.
  local output status=0 secret_file=/root/verax-senha-temporaria
  output=$(compose --profile setup run --rm -T bootstrap) || status=$?
  # Vazio de novo, e não apagado: os dados do bootstrap saem da memória, e o arquivo continua existindo para o Compose
  # (o `wazuh-up` e o próximo `up` leem o projeto inteiro).
  write_env bootstrap.env
  grep -v '^VERAX_SENHA_TEMPORARIA' <<<"$output" || true
  if grep -q '^VERAX_SENHA_TEMPORARIA=' <<<"$output"; then
    (
      umask 077
      grep '^VERAX_SENHA_TEMPORARIA' <<<"$output" | sed 's/^VERAX_SENHA_TEMPORARIA=/Senha temporária: /; s/^VERAX_SENHA_TEMPORARIA_VALE_ATE=/Vale até (UTC): /' >"$secret_file"
    )
    echo "Senha temporária do administrador gravada em $secret_file (só root). Leia com: sudo cat $secret_file e depois apague com: sudo rm $secret_file"
  fi
  return "$status"
}

# Um atributo dos metadados da instância (o servidor de metadados é local: três tentativas). Sai com 3 quando a chave
# não existe (404) e com 1 em qualquer outro erro. Valor vazio, com quebra de linha ou maior que 254 caracteres é
# recusado. Nada aqui é segredo, mas o valor (um e-mail, o nome do cliente) não vai para a tela.
metadata_attribute() { # <chave>
  local response='' status attempt value
  for attempt in 1 2 3; do
    if response=$(curl -sS --max-time 5 -H 'Metadata-Flavor: Google' -w '\n%{http_code}' \
      "$metadata_url/instance/attributes/$1" 2>/dev/null); then
      break
    fi
    response=''
    if ((attempt < 3)); then sleep "$retry_pause"; fi
  done
  status=${response##*$'\n'}
  case $status in
    200) ;;
    404) return 3 ;;
    *)
      echo "Falha ao ler o metadado $1 da VM (HTTP ${status:-sem resposta})." >&2
      return 1
      ;;
  esac
  value=${response%$'\n'*}
  if [[ -z $value || $value == *$'\n'* || $value == *$'\r'* ]] || ((${#value} > 254)); then
    echo "Metadado $1 da VM vazio, com quebra de linha ou longo demais." >&2
    return 1
  fi
  printf '%s' "$value"
}

# O cabeçalho Authorization com o token da conta de serviço da VM (servidor de metadados), num arquivo da pasta dada
# (0600 pelo umask, no tmpfs): o token nunca passa por argumento de comando.
vm_token_header() { # <pasta>
  local token
  curl -sS --max-time 10 -o "$1/token.json" -H 'Metadata-Flavor: Google' \
    "$metadata_url/instance/service-accounts/default/token" 2>/dev/null || return 1
  token=$(sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1/token.json")
  rm -f "$1/token.json"
  if [[ ! $token =~ ^[A-Za-z0-9._~+/=-]+$ ]] || ((${#token} < 16 || ${#token} > 4096)); then return 1; fi
  printf 'Authorization: Bearer %s\n' "$token" >"$1/auth"
}

# Grava o conteúdo como versão nova do segredo `<prefixo>-<nome>`, pela API REST do Secret Manager, com a identidade da
# VM. A VM só tem `secretVersionAdder` nesses segredos: grava e não lê de volta. O conteúdo vai para o corpo do pedido
# por um arquivo 0600 numa pasta de /run/verax (tmpfs, só root), nunca por argumento de comando (a lista de processos),
# variável de ambiente ou tela; o token, idem. Tenta de novo, até 5 vezes e com espera crescente, a falha de rede, o
# 429 e o 5xx (o pedido repetido depois de uma resposta perdida grava o mesmo conteúdo outra vez: a `latest` não muda);
# qualquer outro erro (permissão, segredo que não existe) para na hora. Do erro, só o código e o status do Google
# (`PERMISSION_DENIED`, `NOT_FOUND`), nunca o corpo.
secret_add_version() { # <nome> <conteúdo>
  secret_add_version_to "$VERAX_SECRET_PREFIX-$1" "$2"
}

# O mesmo, com o nome inteiro do segredo (na célula, o cofre de cada cliente: `vxt-<subdomínio>-admin-bootstrap`).
secret_add_version_to() { # <segredo> <conteúdo>
  local secret=$1 work code reason attempt
  work=$(mktemp -d "$run/.secret-add.XXXXXX")
  { printf '{"payload":{"data":"'; printf '%s' "$2" | base64 -w0; printf '"}}'; } >"$work/body"
  for attempt in 1 2 3 4 5; do
    code=000
    if vm_token_header "$work"; then
      code=$(curl -sS --max-time 30 -o "$work/response" -w '%{http_code}' -X POST -H @"$work/auth" \
        -H 'Content-Type: application/json' --data-binary @"$work/body" \
        "$secretmanager_url/projects/$VERAX_GCP_PROJECT/secrets/$secret:addVersion" 2>/dev/null) || code=000
    fi
    case $code in
      200)
        rm -rf "$work"
        return 0
        ;;
      000 | 429 | 5??) ;;
      *) break ;;
    esac
    if ((attempt < 5)); then sleep $((retry_pause * attempt)); fi
  done
  reason=$(sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([A-Z_]*\)".*/\1/p' "$work/response" 2>/dev/null |
    head -n 1) || reason=''
  rm -rf "$work"
  echo "Falha ao gravar a versão do segredo $secret no Secret Manager (HTTP $code${reason:+, $reason})." >&2
  return 1
}

# As senhas que o node-bootstrap deixou na pasta, cada uma para o seu segredo; o arquivo sai só depois de o Secret
# Manager confirmar (numa falha, fica no tmpfs para a próxima execução). A pasta é do usuário do contêiner: um arquivo
# que não seja regular (um link para outro arquivo do host, por exemplo) ou fora do formato do contrato é recusado sem
# ser enviado. Fora da GCP (vm e aws) não há prefixo (nem Secret Manager): o keep_payload guarda a senha na VM.
push_customer_secrets() { # <pasta>
  push_payloads "$1" "${VERAX_SECRET_PREFIX:-}" "${CUSTOMER_SECRETS[@]}"
}

# O mesmo, para os nomes dados, cada um no segredo `<prefixo>-<nome>`.
push_payloads() { # <pasta> <prefixo do segredo> <nome...>
  local dir=$1 prefix=$2 name file content
  local shape='^\{"email":"[^"]{3,254}","password":"[^"]{16,}","expiresAt":"[^"]{20,40}"\}$'
  for name in "${@:3}"; do
    file=$dir/$name.json
    [[ -e $file || -L $file ]] || continue
    if [[ -L $file || ! -f $file ]]; then
      echo "$file não é um arquivo comum: nada foi gravado no Secret Manager. Apague-o e rode de novo." >&2
      return 1
    fi
    content=$(<"$file")
    if [[ ! $content =~ $shape ]] || ((${#content} > 1024)); then
      echo "$file fora do formato do contrato: nada foi gravado no Secret Manager." >&2
      return 1
    fi
    if outside_gcp; then
      keep_payload "$name" "$content" "$file"
      continue
    fi
    secret_add_version_to "$prefix-$name" "$content" || return 1
    rm -f "$file"
    echo "Senha nova gravada no Secret Manager ($prefix-$name)."
  done
}

# Fora da GCP (sem Secret Manager): a senha do administrador do cliente vai para um arquivo só de root
# (customer_output/admin-bootstrap.json, 0600, troca de uma vez). Na VM própria, o instalador a entrega ao plano de
# controle e a apaga; a da conta de suporte da Verax não fica na VM nem sai dela (a Verax não tem acesso à VM): é
# descartada. No nó na AWS, a EC2 é da Verax e não há plano de controle para receber as senhas: elas ficam, cada uma
# no seu arquivo, e quem opera a EC2 as entrega e apaga (docs/runbooks/no-na-aws.md). Desde 04/12/2026 só a do
# administrador é gerada: a conta de suporte entra só pelo Admin master, e o `support-bootstrap.json` aparece só como a
# sobra de uma versão anterior. Nenhuma senha vai para a tela.
keep_payload() { # <nome> <conteúdo> <arquivo da pasta montada>
  local file
  if [[ $1 == admin-bootstrap ]] || on_aws; then
    install -d -m 0700 "$customer_output"
    file=$(mktemp "$customer_output/.$1.XXXXXX")
    printf '%s' "$2" >"$file"
    mv -fT "$file" "$customer_output/$1.json"
    if on_aws; then
      echo "Senha temporária nova ($1) guardada em $customer_output/$1.json (só root)."
    else
      echo "Senha temporária do administrador guardada para o instalador ($customer_output, só root)."
    fi
  else
    echo 'Senha da conta de suporte descartada: no modo vm ela não fica na VM nem sai dela.'
  fi
  rm -f "$3"
}

# Fora da GCP: uma entrada do primeiro acesso, do arquivo que o instalador gravou (com o nome da chave dos metadados),
# com as mesmas regras do metadata_attribute. Sai com 3 sem o arquivo e com 1 com um arquivo fora das regras.
local_attribute() { # <chave>
  local file=$customer_inputs/$1 value
  [[ -e $file || -L $file ]] || return 3
  if [[ -L $file || ! -f $file ]]; then
    echo "$file não é um arquivo comum." >&2
    return 1
  fi
  value=$(<"$file")
  if [[ -z $value || $value == *$'\n'* || $value == *$'\r'* ]] || ((${#value} > 254)); then
    echo "$file vazio, com quebra de linha ou longo demais." >&2
    return 1
  fi
  printf '%s' "$value"
}

# Modo cliente: o primeiro acesso do nó (verax-customer-bootstrap.service, depois do verax-node). Lê dos metadados da VM
# o nome do cliente, o e-mail do administrador do cliente e o da conta de suporte, roda o node-bootstrap no modo
# customer (as entradas vão por variável de ambiente do `compose run`, nunca pelo bootstrap.env, que não aceita aspas
# simples num nome, nem por argumento) e grava cada senha nova no Secret Manager. Idempotente: depois da primeira vez,
# nenhuma senha sai, a não ser a pedido (BOOTSTRAP_RENEW_ADMIN_PASSWORD=true no ambiente de quem roda). A conta de suporte
# da Verax não tem senha (entra só pelo Admin master): o BOOTSTRAP_RENEW_SUPPORT_PASSWORD=true continua indo ao
# contêiner, que o recusa dizendo por onde ela entra. Uma senha que não chegou ao cofre vai antes de qualquer outra: sem
# isso, o bootstrap não roda.
customer_bootstrap() {
  if ! customer; then
    echo 'O customer-bootstrap só existe no modo cliente (CUSTOMER_MODE=true em /etc/verax/node.conf).' >&2
    return 2
  fi
  if [[ ! -f $run/api.env || ! -f $run/bootstrap.env ]]; then
    echo "Arquivos de ambiente ausentes: o 'start.sh up' (verax-node.service) vem antes." >&2
    return 1
  fi
  local dir=$run/customer-bootstrap pair key variable value status inputs=() lock
  # Uma execução por vez: o serviço e quem roda à mão (o pedido de senha nova) não geram senha ao mesmo tempo.
  exec {lock}>"$run/.customer-bootstrap.lock"
  if ! flock -w 600 "$lock"; then
    echo 'Outro customer-bootstrap está rodando há mais de 10 minutos: tente de novo depois.' >&2
    return 1
  fi
  install -d -m 0700 -o "$BOOTSTRAP_UID" -g "$BOOTSTRAP_UID" "$dir"
  rm -f "$dir"/.*.tmp
  push_customer_secrets "$dir" || return 1
  for pair in "${CUSTOMER_BOOTSTRAP_INPUTS[@]}"; do
    key=${pair%%=*}
    variable=${pair#*=}
    status=0
    if outside_gcp; then
      value=$(local_attribute "$key") || status=$?
      if ((status == 3)); then
        echo "Falta $customer_inputs/$key: o instalador (verax-install.sh) o grava a partir do registro (no nó na AWS, do SSM)." >&2
        return 1
      fi
    else
      value=$(metadata_attribute "$key") || status=$?
    fi
    if ((status == 3)); then
      echo "Falta o metadado $key na VM: o Terraform do nó de cliente o grava." >&2
      return 1
    elif ((status != 0)); then
      return 1
    fi
    local -x "$variable=$value"
    inputs+=(-e "$variable")
  done
  local -x BOOTSTRAP_MODE=customer
  local -x BOOTSTRAP_RENEW_ADMIN_PASSWORD=${BOOTSTRAP_RENEW_ADMIN_PASSWORD:-false}
  local -x BOOTSTRAP_RENEW_SUPPORT_PASSWORD=${BOOTSTRAP_RENEW_SUPPORT_PASSWORD:-false}
  status=0
  compose --profile setup run --rm -T -v "$dir:$CUSTOMER_PAYLOADS_MOUNT" -e BOOTSTRAP_MODE \
    -e BOOTSTRAP_RENEW_ADMIN_PASSWORD -e BOOTSTRAP_RENEW_SUPPORT_PASSWORD "${inputs[@]}" bootstrap || status=$?
  # O que foi gerado vai para o cofre mesmo se o bootstrap falhou depois.
  push_customer_secrets "$dir" || return 1
  return "$status"
}

# O pedido do worker para um cliente: `<pasta de pedidos>/<id>`, com exatamente duas linhas, `slug=<subdomínio>` e
# `email=<e-mail do administrador>`. O conteúdo vem do worker: só um arquivo comum (nunca um link), até 512 bytes, e cada
# valor no formato, ou o pedido é recusado. Nenhum valor vai para a tela. Preenche `request_slug` e `request_email`.
read_tenant_request() { # <id>
  local file=$TENANT_REQUESTS/$1 line key value
  request_slug='' request_email=''
  if [[ -L $file || ! -f $file ]]; then
    echo "O pedido do cliente $1 não é um arquivo comum: nada foi feito." >&2
    return 1
  fi
  if (($(wc -c <"$file") > 512)); then
    echo "O pedido do cliente $1 passa de 512 bytes: nada foi feito." >&2
    return 1
  fi
  while IFS= read -r line || [[ -n $line ]]; do
    key=${line%%=*}
    value=${line#*=}
    case $key in
      slug) if [[ -z $request_slug ]]; then request_slug=$value; else request_slug='!'; fi ;;
      email) if [[ -z $request_email ]]; then request_email=$value; else request_email='!'; fi ;;
      *) request_slug='!' ;;
    esac
  done <"$file"
  if ! is_tenant_slug "$request_slug"; then
    echo "O pedido do cliente $1 não traz um subdomínio válido (uma linha slug=...): nada foi feito." >&2
    return 1
  fi
  # Uma régua larga (sem espaço, sem controle, um @ só e um ponto no domínio): o contêiner confere de novo, com a regra
  # do painel. O valor vai ao contêiner por variável de ambiente, nunca interpretado pelo shell.
  local re_email='^[^[:space:][:cntrl:]@]+@[^[:space:][:cntrl:]@]+\.[^[:space:][:cntrl:]@]+$'
  if ((${#request_email} > 254)) || [[ ! $request_email =~ $re_email ]]; then
    echo "O pedido do cliente $1 não traz um e-mail válido (uma linha email=...): nada foi feito." >&2
    return 1
  fi
}

# A resposta ao worker, na pasta de estado: `ok` ou `error`, numa troca de uma vez (rename).
tenant_status() { # <id> <ok|error>
  local file
  file=$(mktemp "$TENANT_STATUS/.$1.XXXXXX")
  printf '%s\n' "$2" >"$file"
  chmod 0644 "$file"
  mv -fT "$file" "$TENANT_STATUS/$1"
}

# Célula: o primeiro administrador de um cliente (o pedido que o worker deixou). Roda o node-bootstrap no modo
# cell-tenant (as entradas vão por variável de ambiente do `compose run`, nunca por argumento) e grava a senha no cofre
# do cliente, `vxt-<subdomínio>-admin-bootstrap`; o contêiner confere no banco que o cliente existe, está ativo e tem
# esse subdomínio. Uma senha que não chegou ao cofre (o subdomínio dela fica num arquivo do host, fora da pasta montada)
# vai antes de tudo. Atendido, o pedido sai da pasta e a resposta é `ok`; numa falha, o pedido fica para a próxima
# tentativa, e a resposta é `error`.
tenant_bootstrap() { # <id do cliente>
  local id=${1:-} dir slug_file status lock request_slug request_email
  if ! cell; then
    echo 'O tenant-bootstrap só existe na célula (NODE_MODE=cell em /etc/verax/node.conf).' >&2
    return 2
  fi
  if [[ ! $id =~ $re_tenant_id ]]; then
    echo 'Informe o id do cliente (UUID em minúsculas).' >&2
    return 2
  fi
  if [[ ! -f $run/api.env || ! -f $run/bootstrap.env ]]; then
    echo "Arquivos de ambiente ausentes: o 'start.sh up' (verax-node.service) vem antes." >&2
    return 1
  fi
  exec {lock}>"$run/.tenant-bootstrap.lock"
  if ! flock -w 600 "$lock"; then
    echo 'Outro tenant-bootstrap está rodando há mais de 10 minutos: tente de novo depois.' >&2
    return 1
  fi
  tenant_bootstrap_dirs
  dir=$TENANT_PAYLOADS/$id
  slug_file=$TENANT_PAYLOADS/$id.slug
  install -d -m 0700 -o "$BOOTSTRAP_UID" -g "$BOOTSTRAP_UID" "$dir"
  rm -f "$dir"/.*.tmp
  # Nada além da senha do administrador sai do contêiner na célula.
  if [[ -e $dir/support-bootstrap.json || -L $dir/support-bootstrap.json ]]; then
    echo "$dir/support-bootstrap.json não existe na célula: nada foi gravado no Secret Manager. Apague-o e rode de novo." >&2
    tenant_status "$id" error
    return 1
  fi
  if [[ -e $dir/admin-bootstrap.json || -L $dir/admin-bootstrap.json ]]; then
    if [[ ! -f $slug_file ]] || ! is_tenant_slug "$(<"$slug_file")"; then
      echo "Há senha pendente do cliente $id sem o subdomínio dela: nada foi gravado. Apague $dir e rode de novo." >&2
      tenant_status "$id" error
      return 1
    fi
    if ! push_payloads "$dir" "$TENANT_SECRET_PREFIX-$(<"$slug_file")" admin-bootstrap; then
      tenant_status "$id" error
      return 1
    fi
  fi
  if [[ ! -e $TENANT_REQUESTS/$id && ! -L $TENANT_REQUESTS/$id ]]; then
    echo "Nenhum pedido do cliente $id: nada a fazer."
    return 0
  fi
  if ! read_tenant_request "$id"; then
    tenant_status "$id" error
    return 1
  fi
  printf '%s\n' "$request_slug" >"$slug_file"
  local -x BOOTSTRAP_MODE=cell-tenant BOOTSTRAP_TENANT_ID=$id BOOTSTRAP_TENANT_SLUG=$request_slug
  local -x BOOTSTRAP_ADMIN_EMAIL=$request_email
  local -x BOOTSTRAP_RENEW_ADMIN_PASSWORD=${BOOTSTRAP_RENEW_ADMIN_PASSWORD:-false}
  status=0
  compose --profile setup run --rm -T -v "$dir:$CUSTOMER_PAYLOADS_MOUNT" -e BOOTSTRAP_MODE -e BOOTSTRAP_TENANT_ID \
    -e BOOTSTRAP_TENANT_SLUG -e BOOTSTRAP_ADMIN_EMAIL -e BOOTSTRAP_RENEW_ADMIN_PASSWORD bootstrap || status=$?
  # O que foi gerado vai para o cofre mesmo se o bootstrap falhou depois.
  if [[ -e $dir/support-bootstrap.json || -L $dir/support-bootstrap.json ]]; then
    echo "$dir/support-bootstrap.json não existe na célula: nada foi gravado no Secret Manager." >&2
    tenant_status "$id" error
    return 1
  fi
  if ! push_payloads "$dir" "$TENANT_SECRET_PREFIX-$request_slug" admin-bootstrap; then
    tenant_status "$id" error
    return 1
  fi
  if ((status != 0)); then
    tenant_status "$id" error
    return "$status"
  fi
  rm -f "$TENANT_REQUESTS/$id" "$slug_file"
  rmdir "$dir" 2>/dev/null || true
  tenant_status "$id" ok
}

# Todos os pedidos da pasta, um por vez, cada um num processo à parte (a falha de um não para os outros). Só os nomes no
# formato de id contam: o arquivo temporário do worker (antes do rename) fica de fora. Sai com 1 se algum falhou.
tenant_bootstrap_pending() {
  local file id failed=0
  if ! cell; then
    echo 'O tenant-bootstrap só existe na célula (NODE_MODE=cell em /etc/verax/node.conf).' >&2
    return 2
  fi
  [[ -d $TENANT_REQUESTS ]] || return 0
  for file in "$TENANT_REQUESTS"/*; do
    id=${file##*/}
    [[ $id =~ $re_tenant_id ]] || continue
    (tenant_bootstrap "$id") || failed=1
  done
  return "$failed"
}

# O cliente do nó que vira célula (o SOC da Verax): o node-bootstrap no modo cell-adopt grava o endereço e, se faltar, o
# plano `interno`, pelos escritores do sistema. Roda antes da troca do NODE_MODE (o nó ainda dedicado, com
# PLAN=interno: a célula já sobe com o endereço gravado) ou depois; idempotente.
cell_adopt() { # [<subdomínio>]
  local slug=${1:-}
  if [[ -z $slug ]] && cell; then slug=${CELL_STAFF_SLUG:-}; fi
  if ! is_tenant_slug "$slug"; then
    echo 'Informe o subdomínio do cliente (no nó dedicado, obrigatório; na célula, o padrão é CELL_STAFF_SLUG).' >&2
    return 2
  fi
  if [[ ! -f $run/api.env || ! -f $run/bootstrap.env ]]; then
    echo "Arquivos de ambiente ausentes: o 'start.sh up' (verax-node.service) vem antes." >&2
    return 1
  fi
  local -x BOOTSTRAP_MODE=cell-adopt BOOTSTRAP_TENANT_SLUG=$slug
  compose --profile setup run --rm -T -e BOOTSTRAP_MODE -e BOOTSTRAP_TENANT_SLUG bootstrap
}

case ${1:-} in
  up) up ;;
  down) down ;;
  wazuh-up) wazuh_up ;;
  wazuh-down) wazuh_down ;;
  bootstrap) bootstrap ;;
  customer-bootstrap) customer_bootstrap ;;
  tunnel) tunnel ;;
  render) render ;;
  tenant-bootstrap) tenant_bootstrap "${2:-}" ;;
  tenant-bootstrap-pending) tenant_bootstrap_pending ;;
  cell-adopt) cell_adopt "${2:-}" ;;
  *)
    echo "Uso: start.sh up|down|wazuh-up|wazuh-down|bootstrap|customer-bootstrap|tunnel|render|tenant-bootstrap <id>|tenant-bootstrap-pending|cell-adopt [<subdomínio>]" >&2
    exit 2
    ;;
esac
