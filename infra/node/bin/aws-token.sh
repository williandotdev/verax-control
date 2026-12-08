#!/bin/bash
# Renova o token do Google que o manager do Wazuh troca, no STS da AWS de cada cliente, pela sessão do papel de leitura
# (fase 2, PR-V4'; docs/ARQUITETURA.md, "Por que papel sem chave"). Roda no host, como root: pelo
# verax-aws-token.timer (30 s depois do boot e a cada 10 min) e pelo `start.sh wazuh-up`, antes de o manager subir. Só
# no perfil standard. Sem a pasta /run/verax/wazuh-aws (o Wazuh ainda não subiu, ou o nó parou), não faz nada.
#
# O host pede o token ao servidor de metadados com a identidade da VM: a guarda do metadata só filtra o tráfego dos
# contêineres, e nenhum contêiner do Wazuh alcança o metadata. O token vale até 1 hora e vai para
# /run/verax/wazuh-aws/google-id-token (memória, 0600, root), a pasta que o manager monta só leitura em /root/.aws: o
# profile de cada conta (render-manager-config.py) aponta para ele, e o botocore relê o arquivo a cada troca no STS. A
# troca é atômica (rename na mesma pasta): o manager nunca lê um token pela metade. Renovar a cada 10 min deixa ao menos
# 50 min de folga (cinco falhas seguidas) antes de a coleta parar; uma falha mantém o token anterior até ele vencer.
# Nada é impresso além do erro, e nunca o token: ele não passa por argumento nem por arquivo fora da pasta.
#
# Depois, o sinal sem segredo para o worker: /run/verax/wazuh-signal/aws-token, só com a hora ({"tokenAt": ...}). Com o
# token parado há mais de 40 min, o worker marca as contas AWS conectadas com `aws_token_stale` (tarefa wazuh-config).
#
# Na VM própria do cliente (NODE_PLATFORM=vm), não há identidade do Google: no lugar do token, o job `aws-sessions`
# (imagem da API, ambiente do worker, o banco, o cofre de credenciais e o STS; compose.wazuh.yaml) troca a chave de
# leitura de cada conta AWS que o manager lê (a que o admin colou no painel) por uma sessão de 1 hora (GetSessionToken)
# e imprime o arquivo das sessões: um bloco por conta, com o nome do profile dela no `config` e a validade da sessão. A
# chave de longo prazo nunca sai do job: só a sessão chega à pasta do manager, conferida linha a linha e trocada de uma
# vez (0600). O mesmo timer, a mesma folga e o mesmo sinal para o worker.
#
# No nó na AWS (NODE_PLATFORM=aws), não há chave nem token do Google: a sessão de 1 hora de cada conta sai do papel de
# leitura dela, assumido com o papel da instância e o ExternalId do nó, pelo CLI `aws-sessions --assume-role`, que roda
# dentro do worker (`docker compose exec`): ele é o único contêiner que alcança o metadata da EC2
# (aws-metadata-guard.sh), e o host não guarda credencial de cliente. O CLI divide a memória do contêiner com o worker:
# roda com o heap limitado (SESSIONS_HEAP_MB). O mesmo arquivo das sessões, a mesma conferência linha a linha, a mesma
# troca atômica, o mesmo timer e o mesmo sinal para o worker.
#
# O arquivo das sessões é o `sessions` da pasta do manager, e não o `credentials` do botocore: a credencial que o
# botocore lê pronta do `credentials` vale para a execução inteira do módulo aws-s3, e uma leitura atrasada que passa de
# 1 hora morria com a sessão vencida, sem gravar marcador nenhum (o módulo só os grava no fim), e recomeçava do zero. O
# profile de cada conta pede a sessão ao /verax/aws-session.py (infra/wazuh/scripts, montado só leitura no manager), que
# lê este arquivo e a devolve com a validade: o botocore volta a pedir quando faltam menos de 15 min para ela vencer, e
# a essa altura a sessão seguinte já está aqui. O manager continua só com a sessão de 1 hora de cada conta.
set -euo pipefail
umask 077

# shellcheck source=/dev/null
source /etc/verax/node.conf
if [[ ${NODE_PROFILE:-lean} != standard ]]; then
  echo 'O Wazuh só existe no perfil standard (NODE_PROFILE em /etc/verax/node.conf).' >&2
  exit 2
fi

run=/run/verax
dir=$run/wazuh-aws
signal=$run/wazuh-signal
# O usuário do worker (o `node` da imagem da API), o mesmo WORKER_UID do start.sh: ele lê o sinal pelo grupo.
WORKER_UID=1000
# O padrão do parâmetro Audience da pilha (AWS_READER_AUDIENCE em packages/shared): sem a linha no node.conf, vale ele.
DEFAULT_AUDIENCE=https://control.veraxsistemas.com.br/aws-reader
IDENTITY_URL=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity
# Um ID token do Google tem pouco mais de 1 KB; o teto só recusa uma resposta absurda.
MAX_TOKEN_BYTES=8192
# O heap do CLI aws-sessions dentro do worker (nó na AWS), em MB: a memória do contêiner é a do worker.
SESSIONS_HEAP_MB=128
# A sessão de cada conta vale 1 hora (WAZUH_SESSION_SECONDS no CLI aws-sessions; é também o máximo de uma sessão de
# papel encadeado). A folga é a diferença de relógio que o S3 aceita numa requisição assinada: além dela, nada
# funcionaria. O aws-session.py confere a validade com os mesmos números.
SESSION_SECONDS=3600
CLOCK_SKEW_SECONDS=900

if [[ ! -d $dir ]]; then
  echo "Sem $dir (o Wazuh não está no ar): nada a renovar."
  exit 0
fi

# O sinal para o worker, sem segredo. A pasta é root:<grupo do worker> 1770: o worker grava nela o dele (`generation`),
# e o bit t impede que ele troque ou apague os do host.
signal_renewed() {
  local file
  install -d -m 1770 -o 0 -g "$WORKER_UID" "$signal"
  file=$(mktemp "$signal/.aws-token.XXXXXX")
  printf '{"tokenAt":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$file"
  chmod 0440 "$file"
  chown "0:$WORKER_UID" "$file"
  mv -fT "$file" "$signal/aws-token"
}

# As sessões (o que o CLI aws-sessions imprimiu, na VM própria ou no nó na AWS) na pasta do manager, no arquivo
# `sessions`, que só o /verax/aws-session.py lê. O que entra é conferido linha a linha, e nada mais passa: um bloco por
# conta, uma vez só, com as cinco linhas nesta ordem (o nome do profile, o do config; a chave temporária, ASIA; o
# segredo; o token da sessão; a validade), e uma linha em branco entre dois blocos. A validade tem de estar no futuro e
# a no máximo 1 hora daqui (mais a folga de relógio): só a sessão de 1 hora chega ao manager. Com um teto para 100
# contas, e o arquivo trocado de uma vez. <origem> só entra nas mensagens; nenhuma traz o conteúdo.
write_sessions() { # <conteúdo> <origem>
  local sessions=$1 origin=$2 line file now expires step=0 valid=true
  local -A seen=()
  if ((${#sessions} > 1048576)); then
    echo "$origin devolveu um arquivo grande demais: as sessões anteriores ficam até vencer." >&2
    return 1
  fi
  now=$(date -u +%s)
  # step é a linha esperada: 0, o nome do profile (ou a linha em branco entre dois blocos); de 1 a 4, as da sessão.
  while IFS= read -r line; do
    valid=false
    case $step in
      0)
        if [[ -z $line ]]; then
          valid=true
          continue
        fi
        # O profile de uma conta que ainda não apareceu neste arquivo.
        [[ $line =~ ^\[verax-([0-9]{12})\]$ && -z ${seen[${BASH_REMATCH[1]}]:-} ]] || break
        seen[${BASH_REMATCH[1]}]=1
        ;;
      1) [[ $line =~ ^aws_access_key_id\ =\ ASIA[A-Z0-9]{16}$ ]] || break ;;
      2) [[ $line =~ ^aws_secret_access_key\ =\ [A-Za-z0-9/+]{40}$ ]] || break ;;
      3) [[ $line =~ ^aws_session_token\ =\ [A-Za-z0-9/+=]{16,4096}$ ]] || break ;;
      4)
        [[ $line =~ ^expiration\ =\ ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)$ ]] || break
        # Uma data que não existe (mês 13) para aqui, como qualquer linha fora do formato.
        expires=$(date -u -d "${BASH_REMATCH[1]}" +%s 2>/dev/null) || break
        if ((expires <= now || expires > now + SESSION_SECONDS + CLOCK_SKEW_SECONDS)); then
          echo "$origin devolveu uma sessão vencida ou com mais de 1 hora de validade: as anteriores ficam até vencer." >&2
          return 1
        fi
        ;;
    esac
    valid=true
    step=$(((step + 1) % 5))
  done <<<"$sessions"
  # A última linha lida fora do formato, ou o último bloco pela metade.
  if ! $valid || ((step != 0)); then
    echo "$origin devolveu uma linha fora do formato: as sessões anteriores ficam até vencer." >&2
    return 1
  fi
  chmod 0700 "$dir"
  file=$(mktemp "$dir/.sessions.XXXXXX")
  if [[ -n $sessions ]]; then printf '%s\n' "$sessions" >"$file"; fi
  # 0600 pelo umask; o rename troca o arquivo de uma vez (o manager monta a pasta, e não o arquivo).
  mv -fT "$file" "$dir/sessions"
}

if [[ ${NODE_PLATFORM:-gcp} == vm ]]; then
  # O job aws-sessions é do compose.vault.yaml: a chave de leitura está no cofre de credenciais. O mesmo projeto do
  # Compose do start.sh e do wazuh-apply.sh.
  if [[ ${CREDENTIALS_VAULT:-false} != true ]]; then
    echo 'NODE_PLATFORM=vm: as sessões da AWS saem da chave do cofre e exigem CREDENTIALS_VAULT=true (/etc/verax/node.conf).' >&2
    exit 2
  fi
  files=(-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml -f /opt/verax/compose.vault.yaml)
  env_files=(--env-file /etc/verax/images.env)
  if [[ -f $run/memory.env ]]; then env_files+=(--env-file "$run/memory.env"); fi
  # Numa variável, antes de tocar no arquivo: um erro do job (o banco ou o STS fora) mantém as sessões anteriores.
  sessions=$(docker compose --project-directory /opt/verax "${files[@]}" "${env_files[@]}" \
    --profile setup run --rm -T aws-sessions </dev/null) || {
    echo 'As sessões da AWS não vieram do job aws-sessions: as anteriores ficam até vencer (1 hora).' >&2
    exit 1
  }
  write_sessions "$sessions" 'O job aws-sessions' || exit 1
  signal_renewed
  exit 0
fi

if [[ ${NODE_PLATFORM:-gcp} == aws ]]; then
  # O CLI dentro do worker que está no ar (o único com o metadata da EC2), no mesmo projeto do Compose do start.sh: com
  # o cofre, o compose.vault.yaml também (só muda o worker). A chave nenhuma: o CLI não lê o cofre.
  files=(-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml)
  if [[ ${CREDENTIALS_VAULT:-false} == true ]]; then files+=(-f /opt/verax/compose.vault.yaml); fi
  env_files=(--env-file /etc/verax/images.env)
  if [[ -f $run/memory.env ]]; then env_files+=(--env-file "$run/memory.env"); fi
  # Numa variável, antes de tocar no arquivo: um erro (o worker parado, o banco ou o STS fora) mantém as anteriores.
  sessions=$(docker compose --project-directory /opt/verax "${files[@]}" "${env_files[@]}" \
    exec -T -e "NODE_OPTIONS=--max-old-space-size=$SESSIONS_HEAP_MB" worker \
    node dist/cli/aws-sessions.js --assume-role </dev/null) || {
    echo 'As sessões da AWS não vieram do worker (aws-sessions --assume-role): as anteriores ficam até vencer (1 hora).' >&2
    exit 1
  }
  write_sessions "$sessions" 'O worker (aws-sessions --assume-role)' || exit 1
  signal_renewed
  exit 0
fi

audience=${AWS_WEB_IDENTITY_AUDIENCE:-$DEFAULT_AUDIENCE}
# O formato do install.sh, do start.sh, da API e do template (o AllowedPattern do Audience).
if ((${#audience} > 256)) || [[ ! $audience =~ ^https://[a-z0-9.-]+(/[A-Za-z0-9._-]+)*$ ]]; then
  echo 'AWS_WEB_IDENTITY_AUDIENCE inválido em /etc/verax/node.conf: use https://<host>[/<caminho>], sem curinga.' >&2
  exit 2
fi

# format=standard: o token não leva o projeto nem o nome da VM (a AWS não tem condição para esses campos).
token=$(curl -sS --fail --max-time 5 --retry 2 -H 'Metadata-Flavor: Google' -G \
  --data-urlencode "audience=$audience" --data-urlencode format=standard "$IDENTITY_URL") || {
  echo 'O servidor de metadados não entregou o token do Google: o anterior fica até vencer (1 hora).' >&2
  exit 1
}
if ((${#token} > MAX_TOKEN_BYTES)) || [[ ! $token =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; then
  echo 'O servidor de metadados devolveu um token fora do formato: o anterior fica até vencer.' >&2
  exit 1
fi

# A pasta pode ter sido criada pelo Docker (0755) ao restaurar o manager depois de um reboot: fechada de novo.
chmod 0700 "$dir"
file=$(mktemp "$dir/.google-id-token.XXXXXX")
printf '%s' "$token" >"$file"
# 0600 pelo umask; o rename troca o arquivo de uma vez (o manager monta a pasta, e não o arquivo).
mv -fT "$file" "$dir/google-id-token"

signal_renewed
