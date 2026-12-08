#!/bin/bash
# Testa o bin/aws-token.sh e o bin/wazuh-apply.sh (fase 2, PR-V4': a AWS sem chave no Wazuh do nó), sem root, sem
# Docker e sem a GCP. No CI: `bash infra/node/tests/wazuh-apply-test.sh`.
#
# Os dois scripts rodam como o systemd os roda (num processo à parte e num ambiente limpo), numa pasta temporária que faz
# o papel de /etc/verax e /run/verax. Os comandos que mexem na máquina ou na nuvem são simulados e anotam cada chamada:
# o curl faz o papel do servidor de metadados (responde o token do arquivo do cenário, ou falha); o docker, o do
# Compose (o CLI wazuh-sources imprime a lista do cenário, o gerador lê a entrada e imprime o hash do cenário, o manager
# está ou não no ar e fica ou não saudável depois de cada partida, e o que ele lê só muda como nas imagens 4.14.9 e
# 4.14.11, que têm o mesmo init: num contêiner novo, ou pela cópia de dentro dele, e nunca no reinício do mesmo
# contêiner); o chown só anota; o install
# tira o dono (-o/-g), que pede root; o sleep espera um décimo de segundo. O resto (sha256sum, mktemp, mv, flock, date)
# é o de verdade.
#
# aws-token.sh: o token do metadata vai para a pasta do manager por troca atômica, 0600, nunca para a saída; o sinal
# sem segredo para o worker só com a hora; o audience do node.conf (ou o padrão da pilha); sem a pasta, nada; com o
# metadata fora do ar ou um token fora do formato, o token anterior e o sinal ficam como estavam. Fora da GCP (a VM
# própria, NODE_PLATFORM=vm, e o nó na AWS, NODE_PLATFORM=aws), as sessões do CLI aws-sessions vão para o arquivo
# `sessions` da mesma pasta (e não para o `credentials` do botocore: o profile as pede ao ajudante aws-session.py, e o
# botocore renova a sessão no meio de uma leitura longa), conferidas linha a linha: um bloco por conta, com a validade
# no futuro e a no máximo 1 hora; uma linha fora do formato, um bloco pela metade, a validade fora disso ou o CLI com
# erro mantêm as anteriores. Sem chamar o metadata.
#
# wazuh-apply.sh: a lista do CLI vai inteira para o gerador, com o IP de saída do node.conf; a geração é o SHA-256
# dela; o manager só sobe de novo quando o hash muda e está no ar, e sempre num contêiner novo; sem o healthcheck, a
# configuração anterior volta e o manager sobe com ela, e a mesma configuração não é tentada outra vez; um erro do CLI
# nunca vira "nenhuma conta"; o sinal `applied` diz ok ou error com a geração. Ok só com a conferência e com o manager
# saudável: o que o manager lê é o que o gerador escreveu (com ele parado, a configuração fica pronta e o sinal fica como
# estava). A configuração nova depois da primeira partida (o defeito de 04/12/2026: o reinício do mesmo contêiner, com o
# multigroups vazio, deixava o manager com a configuração da instalação e o sinal ok), o manager que sobe de novo por
# fora com o volume de antes, o init que não copia nem no contêiner novo (a recuperação, e sem ela o erro, sem reiniciar
# em laço), o manager que lê a gerada sem estar saudável e a conferência que não roda. Nos cenários com o gerador de verdade (python3), a conferência também é a de verdade, e o
# manager lê os arquivos byte a byte; a volta traz os profiles da AWS junto com a configuração, e o token do Google fica
# como o host o deixou.
#
# O número de sequência do sinal `applied` (seq): começa na hora do host, fica no disco do nó (fora do /run), só cresce
# e conta cada troca da configuração do manager (o contêiner novo com a nova, o da volta à anterior, o reinício da
# recuperação, a deixada para a próxima partida dele e a que a conferência acha feita por fora), antes de trocá-la. Sem
# troca (a mesma configuração, o CLI ou o gerador com erro, a que já derrubou o manager), o número fica; depois de um
# reboot (o /run vazio), ele continua de onde estava.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)

failures=0
expect() { # <descrição> <esperado (regex)> <obtido>
  if [[ $3 =~ ^($2)$ ]]; then
    printf 'ok     %s\n' "$1"
  else
    printf 'FALHA  %s (esperado %s, obtido %s)\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

# Como root, um caminho esquecido na troca escreveria na máquina de verdade; como usuário comum, ele falha.
if [[ $(id -u) == 0 ]]; then
  echo 'Rode como usuário comum.' >&2
  exit 2
fi
real_install=$(command -v install)
real_sleep=$(command -v sleep)

work=$(readlink -f "$(mktemp -d)")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

stub() {
  {
    # shellcheck disable=SC2016 # o simulado lê a variável quando roda, não quando é escrito
    printf '#!/bin/bash\nset -euo pipefail\nstate=$VERAX_TEST_STATE\n'
    cat
  } >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}

# O servidor de metadados: o token do cenário ($state/metadata), ou a falha do curl (sem o arquivo).
stub curl <<'EOF'
printf '%s\n' "$*" >>"$state/curl.log"
[[ -f $state/metadata ]] || { echo 'curl: (7) Failed to connect to metadata.google.internal' >&2; exit 7; }
cat "$state/metadata"
EOF
# O Compose e o Docker do nó. O que o manager lê (o /var/ossec/etc dele) é simulado como as imagens 4.14.9 e 4.14.11
# se comportam (o init é o mesmo): ele só copia a configuração gerada (/wazuh-config-mount) quando roda inteiro, num contêiner novo; no reinício do
# mesmo contêiner, num nó sem grupos de agentes, ele para antes da cópia (o defeito de 04/12/2026). Com o hash do
# cenário, o que o manager lê é $state/effective; com o gerador de verdade, a pasta $state/manager/etc.
stub docker <<'EOF'
printf '%s\n' "$*" >>"$state/docker.log"
# A cópia do init (ou a da recuperação, de dentro do manager): `cp -r /wazuh-config-mount/etc /var/ossec/`.
copy_config() {
  if [[ -x $state/generator ]]; then
    mkdir -p "$state/manager"
    cp -R "$state/volume/etc" "$state/manager/"
  else
    cp "$state/volume.hash" "$state/effective"
  fi
}
# A saúde depois de cada partida: a próxima linha de $state/health.seq.
started() {
  head -n 1 "$state/health.seq" >"$state/health"
  sed -i 1d "$state/health.seq"
}
case " $* " in
  # As sessões da chave de leitura (VM própria): o arquivo do cenário, ou o erro do job.
  *' run --rm -T aws-sessions '*)
    [[ -f $state/sessions ]] || { echo 'Error: P1001 (simulado)' >&2; exit 1; }
    cat "$state/sessions" ;;
  # As sessões do papel de leitura (nó na AWS), pelo CLI dentro do worker no ar: o arquivo do cenário, ou o erro (o
  # worker parado).
  *' exec -T '*' worker node dist/cli/aws-sessions.js --assume-role ')
    [[ -f $state/sessions ]] || { echo 'service "worker" is not running (simulado)' >&2; exit 1; }
    cat "$state/sessions" ;;
  *' run --rm -T wazuh-sources '*)
    [[ ! -f $state/sources.fail ]] || { echo 'Error: P1001 (simulado)' >&2; exit 1; }
    cat "$state/sources" ;;
  # O gerador: o hash do cenário, ou o gerador de verdade ($state/generator, com o volume numa pasta do cenário e a
  # pasta dos profiles do nó simulado).
  *' VERAX_MANAGER_CONFIG_ROLLBACK=1 manager-config '*)
    echo rollback >>"$state/events"
    if [[ -x $state/generator ]]; then
      VERAX_MANAGER_CONFIG_ROLLBACK=1 "$state/generator" </dev/null
    elif [[ -f $state/previous ]]; then
      cp "$state/previous" "$state/volume.hash"
      cat "$state/previous"
    fi ;;
  *' run --rm -T -e VERAX_NODE_EGRESS_IPS='*' manager-config '*)
    cat >"$state/render.in"
    printf '%s\n' "$*" | grep -oE 'VERAX_NODE_EGRESS_IPS=[^ ]*' >"$state/render.egress"
    printf '%s\n' "$*" | grep -oE 'VERAX_NODE_PREVIOUS_EGRESS_IPS=[^ ]*' >"$state/render.previous"
    [[ ! -f $state/render.fail ]] || { echo 'ERRO: lista de contas AWS (simulado)' >&2; exit 1; }
    if [[ -x $state/generator ]]; then
      # O gerador de verdade recebe as duas variáveis que o wazuh-apply.sh passa ao job.
      VERAX_NODE_EGRESS_IPS=$(cut -d= -f2- "$state/render.egress") \
        VERAX_AWS_STATIC_KEYS=$(printf '%s\n' "$*" | grep -oE 'VERAX_AWS_STATIC_KEYS=[01]' | cut -d= -f2) \
        "$state/generator" <"$state/render.in"
    else
      cp "$state/hash" "$state/volume.hash"
      cat "$state/hash"
    fi ;;
  # A conferência (job manager-config-check): o hash do que o manager lê, ou o erro do job.
  *' run --rm -T manager-config-check '*)
    echo check >>"$state/checks"
    [[ ! -f $state/check.fail ]] || { echo 'Error (simulado)' >&2; exit 1; }
    if [[ -x $state/generator ]]; then
      "$state/checker"
    else
      cat "$state/effective" 2>/dev/null || printf '%064d\n' 0
    fi ;;
  *' ps --status running --quiet wazuh.manager '*)
    if [[ -f $state/running ]]; then echo manager-id; fi ;;
  *' ps --quiet wazuh.manager '*)
    echo manager-id ;;
  # Um contêiner novo do manager: o init roda do começo e copia a configuração (menos no cenário do init quebrado). O
  # Docker que recusa ($state/docker.fail) é o cenário do script que para no meio da troca.
  *' up --detach --force-recreate --no-deps wazuh.manager '*)
    [[ ! -f $state/docker.fail ]] || { echo 'Error response from daemon (simulado)' >&2; exit 1; }
    echo recreate >>"$state/events"
    touch "$state/running"
    [[ -f $state/init.broken ]] || copy_config
    started ;;
  # O reinício do mesmo contêiner: o init para antes da cópia, e o manager segue com o /var/ossec/etc que tinha.
  *' restart wazuh.manager '*)
    [[ ! -f $state/docker.fail ]] || { echo 'Error response from daemon (simulado)' >&2; exit 1; }
    echo restart >>"$state/events"
    started ;;
  # A recuperação: a cópia do init, de dentro do manager no ar (menos no cenário em que nem ela chega).
  *' exec -T wazuh.manager cp -r /wazuh-config-mount/etc /var/ossec/ '*)
    echo copy >>"$state/events"
    [[ -f $state/copy.broken ]] || copy_config ;;
  ' inspect '*)
    cat "$state/health" 2>/dev/null || true ;;
  *) echo "docker simulado: chamada inesperada: $*" >&2; exit 64 ;;
esac
EOF
stub chown <<'EOF'
printf 'chown %s\n' "$*" >>"$state/chown.log"
EOF
stub sleep <<EOF
exec "$real_sleep" 0.1
EOF
stub install <<EOF
args=()
while ((\$#)); do
  case \$1 in
    -o | -g) printf 'install %s %s\n' "\$1" "\$2" >>"\$state/install.log"; shift 2 ;;
    *) args+=("\$1"); shift ;;
  esac
done
exec "$real_install" "\${args[@]}"
EOF

# Uma raiz nova por cenário: o node.conf de exemplo (sem comentários) com as linhas do cenário, e os dois scripts com
# /etc/verax/node.conf, /run/verax e a pasta do contador (/var/lib/verax/wazuh-apply) trocados. HEALTH_TIMEOUT de 1 s:
# o laço do healthcheck termina logo.
root='' state='' run='' seq_dir=''
new_root() { # <CHAVE=valor...>
  root=$work/root-$RANDOM$RANDOM
  state=$root.state
  run=$root/run/verax
  seq_dir=$root/var/lib/verax/wazuh-apply
  mkdir -p "$root/etc/verax" "$state" "$run" "$root/var/lib/verax"
  grep -v -e '^#' -e '^$' "$here/node.conf.example" >"$root/etc/verax/node.conf"
  local line
  for line in "$@"; do
    sed -i "/^${line%%=*}=/d" "$root/etc/verax/node.conf"
    echo "$line" >>"$root/etc/verax/node.conf"
  done
  for script in aws-token wazuh-apply; do
    sed -e "s#/etc/verax/node.conf#$root/etc/verax/node.conf#g" -e "s#^run=/run/verax\$#run=$run#" \
      -e "s#^seq_dir=/var/lib/verax/wazuh-apply\$#seq_dir=$seq_dir#" \
      -e 's#^HEALTH_TIMEOUT=180$#HEALTH_TIMEOUT=1#' -e "s#/opt/verax/bin/aws-token.sh#$root/aws-token.sh#" \
      "$here/bin/$script.sh" >"$root/$script.sh"
    # O wazuh-apply.sh chama o aws-token.sh direto (na VM própria), como no nó.
    chmod +x "$root/$script.sh"
  done
  : >"$state/events"
}

# Roda um dos scripts; a saída (stdout e stderr) vai para $state/out, e o código de saída é devolvido.
run_script() { # <aws-token|wazuh-apply>
  local status=0
  env -i PATH="$work/bin:$PATH" VERAX_TEST_STATE="$state" "$BASH" "$root/$1.sh" >"$state/out" 2>&1 || status=$?
  return "$status"
}
code_of() { local status=0; run_script "$1" || status=$?; echo "$status"; }
same() { if [[ $1 == "$2" ]]; then echo igual; else echo "diferente: $2"; fi; } # texto literal, sem regex
listing() { find "$1" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort | paste -sd' ' -; }
mode() { stat -c %a "$1"; }
applied() { cat "$run/wazuh-signal/applied" 2>/dev/null || echo ausente; }
events() { tr '\n' ' ' <"$state/events" | sed 's/ $//'; }
# O número de sequência: o do sinal `applied` e o do contador no disco (vazio sem o arquivo ou sem o campo).
applied_seq() { applied | grep -oE '"seq":[0-9]+' | cut -d: -f2 || true; }
counter() { cat "$seq_dir/seq" 2>/dev/null || true; }
# Quanto o número de sequência do sinal andou desde <antes>; e o do contador (com o manager parado, não há sinal).
seq_step() { echo $(($(applied_seq) - $1)); }
counter_step() { echo $(($(counter) - $1)); }

# Um token no formato do Google (três partes em base64 da URL), montado aqui: nenhum token fica no repositório.
segment() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '+/' '-_'; }
TOKEN=$(segment '{"alg":"RS256"}').$(segment '{"sub":"123456789012345678901"}').$(segment 'assinatura')
OTHER_TOKEN=$(segment '{"alg":"RS256"}').$(segment '{"sub":"outro"}').$(segment 'outra')
ISO='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'

echo "== aws-token.sh"
new_root NODE_PROFILE=lean
expect "no lean, recusa sem chamar o metadata" '2 ausente' \
  "$(code_of aws-token) $([[ -f $state/curl.log ]] && echo chamado || echo ausente)"

new_root NODE_PROFILE=standard
printf '%s' "$TOKEN" >"$state/metadata"
expect "sem a pasta dos profiles (o Wazuh fora do ar): nada a renovar, sem erro" '0' "$(code_of aws-token)"
expect "  e sem chamar o metadata nem criar a pasta" 'ausente ausente' \
  "$([[ -f $state/curl.log ]] && echo chamado || echo ausente) $([[ -e $run/wazuh-aws ]] && echo criada || echo ausente)"

# A pasta como o Docker a cria ao restaurar o manager depois de um reboot (0755).
mkdir -m 0755 "$run/wazuh-aws"
expect "renovado" 0 "$(code_of aws-token)"
expect "o token na pasta que o manager monta, igual ao do metadata" "$TOKEN" "$(cat "$run/wazuh-aws/google-id-token")"
expect "token 0600 e pasta fechada de novo (0700)" '600 700' "$(mode "$run/wazuh-aws/google-id-token") $(mode "$run/wazuh-aws")"
expect "nenhum arquivo temporário na pasta" 'google-id-token' "$(listing "$run/wazuh-aws")"
expect "o token nunca sai na saída" 0 "$(grep -c "$TOKEN" "$state/out" || true)"
expect "o audience padrão da pilha e o formato standard, com o cabeçalho do metadata" 1 \
  "$(grep -c -- '-H Metadata-Flavor: Google -G --data-urlencode audience=https://control.veraxsistemas.com.br/aws-reader --data-urlencode format=standard http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity' "$state/curl.log")"
expect "o sinal para o worker, só com a hora" "\\{\"tokenAt\":\"$ISO\"\\}" "$(cat "$run/wazuh-signal/aws-token")"
expect "sinal 0440, do grupo do worker, na pasta 1770 dele" '440 1770' \
  "$(mode "$run/wazuh-signal/aws-token") $(mode "$run/wazuh-signal")"
expect "o sinal passa ao root e ao grupo do worker" 1 "$(grep -c '^chown 0:1000 ' "$state/chown.log")"
expect "a pasta dos sinais do root e do grupo do worker" '1 1' \
  "$(grep -c '^install -o 0$' "$state/install.log") $(grep -c '^install -g 1000$' "$state/install.log")"

echo "== aws-token.sh: o metadata fora do ar ou um token fora do formato não estragam o que está lá"
signal_before=$(cat "$run/wazuh-signal/aws-token")
rm -f "$state/metadata"
expect "metadata fora do ar: erro" 1 "$(code_of aws-token)"
expect "  o token anterior fica" "$TOKEN" "$(cat "$run/wazuh-aws/google-id-token")"
expect "  o sinal fica (o worker vê o token envelhecer)" igual \
  "$(same "$signal_before" "$(cat "$run/wazuh-signal/aws-token")")"
for bad in '<html>erro</html>' 'duas.partes' "$TOKEN.quarta" "$(printf 'a%.0s' {1..9000}).b.c"; do
  printf '%s' "$bad" >"$state/metadata"
  expect "token fora do formato (${bad:0:12}…): recusado, o anterior fica" "1 $TOKEN" \
    "$(code_of aws-token) $(cat "$run/wazuh-aws/google-id-token")"
done
expect "nenhum arquivo temporário depois das falhas" 'google-id-token' "$(listing "$run/wazuh-aws")"

echo "== aws-token.sh: o audience do node.conf"
new_root NODE_PROFILE=standard AWS_WEB_IDENTITY_AUDIENCE=https://aws.verax.example/reader
mkdir -p "$run/wazuh-aws"
printf '%s' "$OTHER_TOKEN" >"$state/metadata"
expect "renovado com o audience do nó" '0 1' \
  "$(code_of aws-token) $(grep -c -- '--data-urlencode audience=https://aws.verax.example/reader ' "$state/curl.log")"
for audience in 'http://aws.verax.example' 'https://AWS.verax.example' 'https://aws.verax.example/*' \
  "https://aws.verax.example/$(printf 'x%.0s' {1..250})"; do
  new_root NODE_PROFILE=standard "AWS_WEB_IDENTITY_AUDIENCE=$audience"
  mkdir -p "$run/wazuh-aws"
  printf '%s' "$TOKEN" >"$state/metadata"
  expect "audience fora do formato (${audience:0:30}): recusado sem chamar o metadata" '2 ausente' \
    "$(code_of aws-token) $([[ -f $state/curl.log ]] && echo chamado || echo ausente)"
done

echo "== aws-token.sh na VM própria: as sessões da chave de leitura no arquivo das sessões (sessions)"
# Sessões no formato da AWS, montadas aqui (valores fictícios): nenhuma credencial fica no repositório. Duas contas, cada
# uma com a validade que o STS devolve para uma sessão de 1 hora emitida agora (e uma emitida há 10 min).
SESSION_SECRET=$(printf 'S%.0s' {1..40})
SESSION_TOKEN=$(printf 'T%.0s' {1..300})
expires_in() { date -u -d "@$(($(date -u +%s) + $1))" +%Y-%m-%dT%H:%M:%SZ; } # <segundos a partir de agora>
session_block() { # <conta> <validade>
  printf '[verax-%s]\naws_access_key_id = ASIAEXEMPLO000000000\naws_secret_access_key = %s\naws_session_token = %s\nexpiration = %s' \
    "$1" "$SESSION_SECRET" "$SESSION_TOKEN" "$2"
}
SESSION_A=$(session_block 111111111111 "$(expires_in 3600)")
SESSIONS=$(printf '%s\n\n%s' "$SESSION_A" "$(session_block 222222222222 "$(expires_in 3000)")")
sessions_file() { cat "$run/wazuh-aws/sessions"; }
# Uma saída do CLI que o host recusa: nada dela chega à pasta do manager, e as sessões anteriores ficam.
refuse() { # <cenário> <saída do CLI>
  printf '%s\n' "$2" >"$state/sessions"
  expect "$1: recusada, as sessões anteriores ficam" '1 igual' \
    "$(code_of aws-token) $(same "$SESSIONS" "$(sessions_file)")"
}
refused_sessions() {
  local NL=$'\n' seconds
  refuse 'linha a mais (chave de longo prazo)' "$SESSIONS${NL}aws_access_key_id = AKIAEXEMPLO000000000"
  refuse 'linha a mais (credential_process)' "$SESSIONS${NL}credential_process = /bin/sh"
  refuse 'linha a mais (papel)' "$SESSIONS${NL}role_arn = arn:aws:iam::111111111111:role/x"
  refuse 'seção que não é de uma conta' "$SESSIONS$NL${NL}[default]"
  refuse 'segredo com algo a mais' "${SESSIONS/$SESSION_SECRET/$SESSION_SECRET x}"
  refuse 'chave de longo prazo no lugar da temporária' "${SESSIONS/ASIAEXEMPLO/AKIAEXEMPLO}"
  refuse 'sem a validade (a saída de um CLI de versão anterior)' "${SESSION_A%"$NL"expiration = *}"
  refuse 'bloco pela metade' "$SESSIONS$NL${NL}[verax-333333333333]${NL}aws_access_key_id = ASIAEXEMPLO000000000"
  refuse 'linha em branco no meio do bloco' "${SESSIONS/aws_secret_access_key/${NL}aws_secret_access_key}"
  refuse 'a mesma conta duas vezes' "$SESSIONS$NL$NL$SESSION_A"
  refuse 'validade que não existe' "$(session_block 111111111111 2026-13-45T25:61:61Z)"
  refuse 'validade com fração de segundo' "$(session_block 111111111111 "$(expires_in 3600 | sed 's/Z$/.000Z/')")"
  # A validade: só a sessão que ainda vale e que vence em até 1 hora (mais 15 min de folga de relógio) chega ao manager.
  for seconds in -3600 -1 4560 43200; do
    refuse "validade a $seconds s de agora" "$(session_block 111111111111 "$(expires_in "$seconds")")"
    expect "  com o motivo no journal" 1 "$(grep -c 'vencida ou com mais de 1 hora' "$state/out")"
  done
}

new_root NODE_PROFILE=standard NODE_PLATFORM=vm CREDENTIALS_VAULT=true
mkdir -m 0755 "$run/wazuh-aws"
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "renovadas, sem chamar o metadata" '0 ausente' \
  "$(code_of aws-token) $([[ -f $state/curl.log ]] && echo chamado || echo ausente)"
expect "o arquivo das sessões é o que o job imprimiu" igual "$(same "$SESSIONS" "$(sessions_file)")"
expect "sessions 0600, pasta 0700, sem temporário e sem o credentials do botocore" '600 700 sessions' \
  "$(mode "$run/wazuh-aws/sessions") $(mode "$run/wazuh-aws") $(listing "$run/wazuh-aws")"
expect "o segredo nunca sai na saída" 0 "$(grep -c "$SESSION_SECRET" "$state/out" || true)"
expect "o job com o projeto do start.sh e o cofre" 1 \
  "$(grep -c -- '-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml -f /opt/verax/compose.vault.yaml .*run --rm -T aws-sessions' "$state/docker.log")"
expect "o sinal para o worker, só com a hora" "\\{\"tokenAt\":\"$ISO\"\\}" "$(cat "$run/wazuh-signal/aws-token")"
refused_sessions
expect "nenhum arquivo temporário depois das recusas" 'sessions' "$(listing "$run/wazuh-aws")"
# No limite da folga de relógio (1 h 15 min), a sessão entra: o relógio do nó pode estar atrás do da AWS.
session_block 111111111111 "$(expires_in 4440)" >"$state/sessions"
expect "validade a 1 h 14 min de agora (o relógio do nó atrasado): aceita" '0 igual' \
  "$(code_of aws-token) $(same "$(cat "$state/sessions")" "$(sessions_file)")"
printf '%s\n' "$SESSIONS" >"$state/sessions"
code_of aws-token >/dev/null
rm -f "$state/sessions"
expect "o job com erro: as sessões anteriores ficam" '1 igual' "$(code_of aws-token) $(same "$SESSIONS" "$(sessions_file)")"
: >"$state/sessions"
expect "nenhuma conta: o arquivo fica vazio" '0 0' "$(code_of aws-token) $(wc -c <"$run/wazuh-aws/sessions")"

new_root NODE_PROFILE=standard NODE_PLATFORM=vm CREDENTIALS_VAULT=false
mkdir -p "$run/wazuh-aws"
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "sem o cofre de credenciais: recusa sem chamar o job" '2 ausente' \
  "$(code_of aws-token) $([[ -f $state/docker.log ]] && echo chamado || echo ausente)"

echo "== aws-token.sh no nó na AWS: as sessões do papel de leitura, pelo CLI dentro do worker"
new_root NODE_PROFILE=standard NODE_PLATFORM=aws CREDENTIALS_VAULT=true
mkdir -m 0755 "$run/wazuh-aws"
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "renovadas, sem chamar o metadata do Google" '0 ausente' \
  "$(code_of aws-token) $([[ -f $state/curl.log ]] && echo chamado || echo ausente)"
expect "o arquivo das sessões é o que o CLI imprimiu" igual "$(same "$SESSIONS" "$(sessions_file)")"
expect "sessions 0600, pasta 0700, sem temporário e sem o credentials do botocore" '600 700 sessions' \
  "$(mode "$run/wazuh-aws/sessions") $(mode "$run/wazuh-aws") $(listing "$run/wazuh-aws")"
expect "o segredo nunca sai na saída" 0 "$(grep -c "$SESSION_SECRET" "$state/out" || true)"
expect "dentro do worker que está no ar (exec, nunca um contêiner novo), com o heap limitado e o projeto do start.sh" 1 \
  "$(grep -c -- '^compose --project-directory /opt/verax -f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml -f /opt/verax/compose.vault.yaml --env-file /etc/verax/images.env exec -T -e NODE_OPTIONS=--max-old-space-size=128 worker node dist/cli/aws-sessions.js --assume-role$' "$state/docker.log")"
expect "nem o job da VM própria" 0 "$(grep -c 'run --rm' "$state/docker.log" || true)"
expect "o sinal para o worker, só com a hora" "\\{\"tokenAt\":\"$ISO\"\\}" "$(cat "$run/wazuh-signal/aws-token")"
refused_sessions
# A renovação seguinte (o timer, 10 min depois): outra sessão, com 1 hora inteira pela frente, entra no lugar de uma vez.
renewed=$(session_block 111111111111 "$(expires_in 4200)")
printf '%s\n' "$renewed" >"$state/sessions"
signal_before=$(cat "$run/wazuh-signal/aws-token")
"$real_sleep" 1
expect "a renovação seguinte troca o arquivo pela sessão nova e anda o sinal" '0 igual diferente' \
  "$(code_of aws-token) $(same "$renewed" "$(sessions_file)") $(
    [[ $(cat "$run/wazuh-signal/aws-token") == "$signal_before" ]] && echo igual || echo diferente)"
printf '%s\n' "$SESSIONS" >"$state/sessions"
code_of aws-token >/dev/null
rm -f "$state/sessions"
expect "o worker parado: as sessões anteriores ficam" '1 igual' "$(code_of aws-token) $(same "$SESSIONS" "$(sessions_file)")"
# O credentials que uma versão anterior deste script gravou não é mais renovado nem apagado aqui: quem o tira é o
# gerador, junto com os profiles que o usavam (o cenário com o gerador de verdade, mais abaixo).
printf '[verax-111111111111]\n' >"$run/wazuh-aws/credentials"
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "o credentials de uma versão anterior fica como estava" '0 \[verax-111111111111\]' \
  "$(code_of aws-token) $(cat "$run/wazuh-aws/credentials")"
new_root NODE_PROFILE=standard NODE_PLATFORM=aws CREDENTIALS_VAULT=false
mkdir -p "$run/wazuh-aws"
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "sem o cofre (a AWS não passa por ele): renovadas, com o projeto sem o compose.vault.yaml" '0 0' \
  "$(code_of aws-token) $(grep -c compose.vault.yaml "$state/docker.log" || true)"

echo "== wazuh-apply.sh"
SOURCES='[{"accountId":"111122223333","region":"sa-east-1","onlyLogsAfter":"2026-NOV-01","cloudtrailBucket":"trilha-111122223333"}]'
GENERATION=$(printf '%s' "$SOURCES" | sha256sum | cut -c1-64)
HASH_A=$(printf 'a%.0s' {1..64})
HASH_B=$(printf 'b%.0s' {1..64})
scenario() { # <CHAVE=valor...>: o nó com o Wazuh no ar desde o wazuh-up (a pasta dos profiles existe)
  new_root NODE_PROFILE=standard NODE_EGRESS_IPS=203.0.113.10/32 "$@"
  mkdir -p "$run/wazuh-aws"
  printf '%s\n' "$SOURCES" >"$state/sources"
  printf '%s\n' "$HASH_A" >"$state/hash"
  # A configuração que está no volume (a de uma execução anterior do gerador).
  printf '%s\n' "$HASH_A" >"$state/volume.hash"
  : >"$state/health.seq"
}
# O manager no ar num contêiner novo, como o `start.sh wazuh-up` o sobe (o `compose up --wait`): lê a configuração que
# está no volume e está saudável.
manager_up() {
  touch "$state/running"
  echo healthy >"$state/health"
  if [[ -x $state/generator ]]; then
    mkdir -p "$state/manager"
    cp -R "$state/volume/etc" "$state/manager/"
  else
    cp "$state/volume.hash" "$state/effective"
  fi
}
status_of_applied() { applied | grep -oE '"status":"[a-z]+"' | cut -d'"' -f4; }
checks() { if [[ -f $state/checks ]]; then wc -l <"$state/checks" | tr -d ' '; else echo 0; fi; }
present() { [[ -e $1 ]] && echo presente || echo ausente; }

new_root NODE_PROFILE=lean
expect "no lean, recusa" 2 "$(code_of wazuh-apply)"
new_root NODE_PROFILE=standard
expect "sem a pasta dos profiles (o Wazuh fora do ar): nada a aplicar, sem chamar o Compose" '0 ausente' \
  "$(code_of wazuh-apply) $([[ -f $state/docker.log ]] && echo chamado || echo ausente)"

scenario
expect "manager parado: aplicada para a próxima partida dele, sem reiniciar nada" '0 ' "$(code_of wazuh-apply) $(events)"
expect "a lista inteira do CLI na entrada do gerador" igual "$(same "$SOURCES" "$(cat "$state/render.in")")"
expect "o IP de saída do node.conf para as regras do papel" 'VERAX_NODE_EGRESS_IPS=203.0.113.10/32' \
  "$(cat "$state/render.egress")"
expect "o hash fica como o da configuração do manager" "$HASH_A" "$(cat "$run/wazuh-apply/running")"
expect "  sem sinal e sem conferência: ok só com o manager no ar, lendo a gerada" 'ausente 0' "$(applied) $(checks)"

manager_up
expect "manager no ar com a mesma configuração: nada reinicia" '0 ' "$(code_of wazuh-apply) $(events)"
expect "  e a conferência (o job só leitura) confirma que ele lê a gerada" '1 1' \
  "$(checks) $(grep -c ' --profile setup run --rm -T manager-config-check$' "$state/docker.log")"
expect "applied: ok com a geração (o SHA-256 da lista), a hora e o número de sequência" \
  "\\{\"generation\":\"$GENERATION\",\"status\":\"ok\",\"at\":\"$ISO\",\"seq\":[1-9][0-9]{9,14}\\}" "$(applied)"
expect "applied 0440 na pasta 1770; o estado do host 0700" '440 1770 700' \
  "$(mode "$run/wazuh-signal/applied") $(mode "$run/wazuh-signal") $(mode "$run/wazuh-apply")"
expect "nenhum arquivo temporário na pasta dos sinais" 'applied' "$(listing "$run/wazuh-signal")"

printf '%s\n' "$HASH_B" >"$state/hash"
echo healthy >"$state/health.seq"
expect "configuração nova: só o manager sobe de novo, num contêiner novo, e fica saudável" '0 recreate' \
  "$(code_of wazuh-apply) $(events)"
expect "o hash novo vira o da configuração do manager, que lê a nova; applied ok" "$HASH_B $HASH_B ok" \
  "$(cat "$run/wazuh-apply/running") $(cat "$state/effective") $(status_of_applied)"
expect "um contêiner novo só do manager (o indexer fica), e nunca o reinício do mesmo contêiner" '1 0' \
  "$(grep -c ' up --detach --force-recreate --no-deps wazuh.manager$' "$state/docker.log") $(
    grep -c ' restart wazuh.manager$' "$state/docker.log" || true)"
expect "  conferida depois da partida" 2 "$(checks)"

echo "== wazuh-apply.sh: o manager não fica saudável com a configuração nova"
scenario
manager_up
mkdir -p "$run/wazuh-apply"
printf '%s\n' "$HASH_A" >"$run/wazuh-apply/running"
printf '%s\n' "$HASH_B" >"$state/hash"
printf '%s\n' "$HASH_A" >"$state/previous"
printf 'unhealthy\nhealthy\n' >"$state/health.seq"
expect "erro: a anterior volta ao lugar e o manager sobe com ela, num contêiner novo" '1 recreate rollback recreate' \
  "$(code_of wazuh-apply) $(events)"
expect "  e ele lê a anterior (conferida)" "$HASH_A" "$(cat "$state/effective")"
expect "a configuração que derrubou o manager fica marcada; a que roda é a anterior" "$HASH_B $HASH_A" \
  "$(cat "$run/wazuh-apply/failed") $(cat "$run/wazuh-apply/running")"
expect "applied: error com a geração" \
  "\\{\"generation\":\"$GENERATION\",\"status\":\"error\",\"at\":\"$ISO\",\"seq\":[1-9][0-9]{9,14}\\}" "$(applied)"
: >"$state/events"
expect "a mesma configuração de novo: a anterior volta, sem reiniciar" '1 rollback' "$(code_of wazuh-apply) $(events)"
expect "  e o applied continua error" error "$(applied | grep -oE '"status":"[a-z]+"' | cut -d'"' -f4)"
printf '%s\n' "$(printf 'c%.0s' {1..64})" >"$state/hash"
echo healthy >"$state/health.seq"
: >"$state/events"
expect "uma configuração diferente é tentada, e a marca da que falhou sai" '0 recreate ausente' \
  "$(code_of wazuh-apply) $(events) $([[ -f $run/wazuh-apply/failed ]] && echo marcada || echo ausente)"

echo "== wazuh-apply.sh: o número de sequência do sinal applied conta cada troca da configuração do manager"
scenario
before=$(date -u +%s)
expect "a primeira execução (manager parado, configuração para a próxima partida): pronta, sem sinal" '0 ausente' \
  "$(code_of wazuh-apply) $(applied)"
first=$(counter)
expect "  o contador nasce da hora do host e já conta essa troca" sim \
  "$( ((first > before && first <= $(date -u +%s) + 1)) && echo sim || echo "não: $first")"
expect "  guardado no disco do nó, fora do /run" sim \
  "$([[ $seq_dir != "$run"/* && -f $seq_dir/seq ]] && echo sim || echo não)"
expect "  contador 0600 numa pasta 0700, sem arquivo temporário" '600 700 seq' \
  "$(mode "$seq_dir/seq") $(mode "$seq_dir") $(listing "$seq_dir")"
expect "manager parado e a mesma configuração: nenhuma troca" '0 0' "$(code_of wazuh-apply) $(counter_step "$first")"
manager_up
expect "manager no ar com a mesma configuração: nenhuma troca, e o primeiro sinal leva o número do contador" \
  "0 0 $first" "$(code_of wazuh-apply) $(seq_step "$first") $(counter)"
printf '%s\n' "$HASH_B" >"$state/hash"
echo healthy >"$state/health.seq"
expect "configuração nova, manager saudável: uma troca" '0 1' "$(code_of wazuh-apply) $(seq_step "$first")"
printf '%s\n' "$(printf 'c%.0s' {1..64})" >"$state/hash"
printf '%s\n' "$HASH_B" >"$state/previous"
printf 'unhealthy\nhealthy\n' >"$state/health.seq"
expect "configuração nova que derruba o manager: a ida e a volta são duas trocas" '1 3 error' \
  "$(code_of wazuh-apply) $(seq_step "$first") $(status_of_applied)"
expect "a mesma que já derrubou o manager (não é tentada de novo): nenhuma troca" '1 3' \
  "$(code_of wazuh-apply) $(seq_step "$first")"
touch "$state/sources.fail"
expect "o CLI sem o banco: nenhuma troca, e o sinal de erro leva o número" '1 3' \
  "$(code_of wazuh-apply) $(seq_step "$first")"
rm -f "$state/sources.fail"
touch "$state/render.fail"
expect "o gerador recusa a lista: nenhuma troca" '1 3' "$(code_of wazuh-apply) $(seq_step "$first")"
rm -f "$state/render.fail"
expect "o contador no disco acompanha o sinal" "$(applied_seq)" "$(counter)"

# O reboot (ou o `start.sh down`) apaga o /run: o estado do script e o sinal somem, e o contador fica.
rm -rf "$run/wazuh-apply" "$run/wazuh-signal"
rm -f "$state/running"
printf '%s\n' "$HASH_B" >"$state/hash"
expect "depois do reboot (o /run vazio): o contador continua de onde estava, e a partida conta uma troca" '0 4 ausente' \
  "$(code_of wazuh-apply) $(counter_step "$first") $(applied)"

# A troca que para no meio (o Docker recusa o contêiner novo): o número já andou no disco, o sinal diz error com ele, e
# a execução seguinte não confia no que o manager roda: troca de novo e conta outra troca.
manager_up
printf '%s\n' "$HASH_A" >"$state/hash"
touch "$state/docker.fail"
expect "o Docker recusa o contêiner novo: erro, e o sinal de erro já leva a troca contada" '1 error 5' \
  "$(code_of wazuh-apply) $(status_of_applied) $(seq_step "$first")"
expect "  o contador já contou a troca, e o hash do que o manager rodava foi esquecido" "$((first + 5)) ausente" \
  "$(counter) $(present "$run/wazuh-apply/running")"
expect "  sem marcar a configuração como a que derruba o manager" ausente "$(present "$run/wazuh-apply/failed")"
rm -f "$state/docker.fail"
echo healthy >"$state/health.seq"
: >"$state/events"
expect "a execução seguinte troca de novo e conta outra troca: o worker vê um salto de dois" '0 recreate 6' \
  "$(code_of wazuh-apply) $(events) $(seq_step "$first")"

# O contador perdido ou estragado recomeça da hora do host. No nó, as trocas são muito menos que uma por segundo: a hora
# fica sempre acima do que já foi contado (aqui, um contador que nasceu ontem e já contou algumas trocas).
counted=$(($(date -u +%s) - 86400 + 7))
printf '%s\n' "$counted" >"$seq_dir/seq"
expect "um contador no formato é mantido como está" "0 $counted" "$(code_of wazuh-apply) $(applied_seq)"
for bad in '' 'abc' '007' '-3' '12 34' "$(printf '9%.0s' {1..20})"; do
  printf '%s\n' "$bad" >"$seq_dir/seq"
  clock=$(date -u +%s)
  code_of wazuh-apply >/dev/null
  reseeded=$(applied_seq)
  expect "contador fora do formato (${bad:-vazio}): recomeça da hora do host, acima do que já foi contado" sim \
    "$( ((reseeded >= clock && reseeded > counted)) && [[ $(counter) == "$reseeded" ]] && echo sim || echo "não: $reseeded")"
done
rm -f "$seq_dir/seq"
clock=$(date -u +%s)
code_of wazuh-apply >/dev/null
expect "contador apagado: recomeça da hora do host" sim \
  "$( (($(applied_seq) >= clock)) && echo sim || echo "não: $(applied_seq)")"

echo "== wazuh-apply.sh com o gerador de verdade: a volta traz os profiles da AWS junto com a configuração"
# A e B com o mesmo bucket do GuardDuty (lido pelo profile da A); a lista nova só com a B, e o manager não fica
# saudável. A configuração anterior volta com os profiles dela (o bucket precisa do profile da A), nos dois caminhos da
# volta: depois do reinício e na mesma configuração tentada de novo (sem reiniciar: o manager que roda a anterior relê
# os profiles a cada execução do módulo). O token do Google, renovado pelo host no meio, nunca é tocado.
command -v python3 >/dev/null || { echo 'falta python3 (o gerador de verdade)' >&2; exit 2; }
SHARED='"guarddutyBucket":"guardduty-da-organizacao"'
SOURCES_A='{"accountId":"111122223333","region":"sa-east-1","onlyLogsAfter":"2026-NOV-01",'$SHARED'}'
SOURCES_B='{"accountId":"444455556666","region":"us-east-1","onlyLogsAfter":"2026-OCT-15",'$SHARED'}'
# O gerador e a conferência de verdade: o volume da configuração em $state/volume e o /var/ossec/etc do manager em
# $state/manager/etc.
real_generator() {
  cat >"$state/generator" <<EOF
#!/bin/bash
exec python3 "$here/../wazuh/scripts/render-manager-config.py" "$here/../wazuh/config/manager/ossec.conf" \\
  "$state/volume" "$run/wazuh-aws" "$here/../wazuh/config/manager/rules"
EOF
  cat >"$state/checker" <<EOF
#!/bin/bash
exec python3 "$here/../wazuh/scripts/render-manager-config.py" --effective "$state/volume" "$state/manager"
EOF
  chmod +x "$state/generator" "$state/checker"
}
# O que o manager lê é, byte a byte, o que o gerador escreveu (o ossec.conf e as regras)?
reads_generated() { diff -r "$state/volume/etc" "$state/manager/etc" >/dev/null 2>&1 && echo igual || echo diferente; }
scenario
real_generator
touch "$state/running"
printf '[%s,%s]\n' "$SOURCES_A" "$SOURCES_B" >"$state/sources"
echo healthy >"$state/health.seq"
expect "A e B: aplicada com o gerador de verdade" '0 recreate' "$(code_of wazuh-apply) $(events)"
expect "  e o manager lê o que o gerador escreveu" igual "$(reads_generated)"
profiles_ab=$(cat "$run/wazuh-aws/config")
running_ab=$(cat "$run/wazuh-apply/running")
expect "  os profiles da A e da B" '2' "$(grep -c '^\[profile verax-' "$run/wazuh-aws/config")"
printf 'token.de.teste\n' >"$run/wazuh-aws/google-id-token"
printf '[%s]\n' "$SOURCES_B" >"$state/sources"
printf 'unhealthy\nhealthy\n' >"$state/health.seq"
: >"$state/events"
printf 'token.renovado\n' >"$run/wazuh-aws/google-id-token"
expect "só a B, e o manager não fica saudável: a anterior volta" '1 recreate rollback recreate' \
  "$(code_of wazuh-apply) $(events)"
expect "  com os profiles dela (os da A e da B), e o hash dela roda" 'igual igual' \
  "$(same "$profiles_ab" "$(cat "$run/wazuh-aws/config")") $(same "$running_ab" "$(cat "$run/wazuh-apply/running")")"
expect "  e o manager lê de novo a anterior (conferida)" igual "$(reads_generated)"
expect "  o bucket compartilhado volta ao profile da A, que existe" 'verax-111122223333 1' \
  "$(grep -oE '<aws_profile>verax-111122223333</aws_profile>' "$state/volume/etc/ossec.conf" | sed 's/<[^>]*>//g') $(
    grep -c '^\[profile verax-111122223333\]$' "$run/wazuh-aws/config")"
expect "  o token que o host renovou fica" 'token.renovado' "$(cat "$run/wazuh-aws/google-id-token")"
: >"$state/events"
expect "a mesma lista de novo: a anterior volta sem reiniciar, de novo com os profiles dela" '1 rollback igual' \
  "$(code_of wazuh-apply) $(events) $(same "$profiles_ab" "$(cat "$run/wazuh-aws/config")")"
expect "  e o token segue o do host" 'token.renovado' "$(cat "$run/wazuh-aws/google-id-token")"

echo "== wazuh-apply.sh: configuração nova depois da primeira partida, com o multigroups vazio (o defeito de 04/12/2026)"
# O nó sem agentes, como em produção: a instalação (o manager parado, a configuração pronta, e o wazuh-up o sobe num
# contêiner novo), e depois uma fonte autorizada no painel. Antes desta correção, o script reiniciava o mesmo contêiner:
# o init da imagem parava antes da cópia, o manager seguia com a configuração da instalação e o sinal dizia ok. O
# simulado do Docker faz o mesmo no reinício, então o script antigo falha aqui.
scenario
real_generator
printf '[%s]\n' "$SOURCES_A" >"$state/sources"
expect "a instalação: com o manager parado, a configuração fica pronta para a partida dele, sem sinal" '0  ausente' \
  "$(code_of wazuh-apply) $(events) $(applied)"
manager_up
expect "o wazuh-up confere com o manager no ar: ele lê a da instalação, e nada reinicia" '0  ok' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"
installed=$(cat "$run/wazuh-apply/running")
SOURCES_NEW='{"accountId":"222222222222","region":"us-east-1","onlyLogsAfter":"2026-DEC-04","cloudtrailBucket":"trilha-222222222222"}'
printf '[%s,%s]\n' "$SOURCES_A" "$SOURCES_NEW" >"$state/sources"
echo healthy >"$state/health.seq"
before=$(applied_seq)
expect "a fonte nova depois da instalação: o manager sobe num contêiner novo (nenhum reinício do mesmo)" '0 recreate 0' \
  "$(code_of wazuh-apply) $(events) $(grep -c ' restart wazuh.manager$' "$state/docker.log" || true)"
expect "  o ossec.conf e as regras que o manager lê são os gerados, byte a byte" igual "$(reads_generated)"
expect "  com a trilha da conta nova no ossec.conf que ele lê" 1 \
  "$(grep -c '<aws_profile>verax-222222222222</aws_profile>' "$state/manager/etc/ossec.conf")"
expect "  applied ok com a configuração nova, numa troca só" "ok diferente 1" \
  "$(status_of_applied) $(same "$installed" "$(cat "$run/wazuh-apply/running")" | cut -d: -f1) $(seq_step "$before")"

echo "== wazuh-apply.sh: o manager que sobe de novo por fora com o volume de antes"
# A lista muda com o manager parado (a configuração fica pronta para a partida dele), e ele volta pelo reinício do mesmo
# contêiner (um `docker start`, ou o wazuh-up de antes desta versão): o init para antes da cópia, e ele lê a de antes.
rm -f "$state/running"
printf '[%s]\n' "$SOURCES_NEW" >"$state/sources"
: >"$state/events"
signal_before=$(applied)
expect "manager parado: a configuração pronta para a próxima partida dele" '0 ' "$(code_of wazuh-apply) $(events)"
expect "  o sinal fica como estava: nenhum ok sem a conferência" igual "$(same "$signal_before" "$(applied)")"
touch "$state/running"
expect "  ele volta no mesmo contêiner, lendo a de antes" diferente "$(reads_generated)"
echo healthy >"$state/health.seq"
before=$(counter)
expect "a conferência vê que ele não lê a gerada e aplica de novo, num contêiner novo" '0 recreate ok' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"
expect "  agora ele lê a gerada" igual "$(reads_generated)"
expect "  a troca que ninguém contou e a de agora: um salto de dois (a prova do dono dos alertas recomeça)" 2 \
  "$(seq_step "$before")"

echo "== wazuh-apply.sh: o init não copia nem no contêiner novo (a recuperação, e sem ela o erro, sem reiniciar em laço)"
HASH_C=$(printf 'c%.0s' {1..64})
scenario
manager_up
mkdir -p "$run/wazuh-apply"
printf '%s\n' "$HASH_A" >"$run/wazuh-apply/running"
expect "a conferência de sempre: ele lê a que roda" '0  ok' "$(code_of wazuh-apply) $(events) $(status_of_applied)"
before=$(applied_seq)
touch "$state/init.broken"
printf '%s\n' "$HASH_B" >"$state/hash"
printf 'healthy\nhealthy\n' >"$state/health.seq"
expect "saudável sem a configuração nova: a cópia de dentro do manager e o reinício" '0 recreate copy restart' \
  "$(code_of wazuh-apply) $(events)"
expect "  ele lê a nova, applied ok, e o hash dela roda" "$HASH_B ok $HASH_B" \
  "$(cat "$state/effective") $(status_of_applied) $(cat "$run/wazuh-apply/running")"
expect "  o contêiner novo e o reinício da recuperação: duas trocas" 2 "$(seq_step "$before")"
expect "  o aviso no journal" 1 "$(grep -c 'AVISO: o manager subiu sem a configuração gerada' "$state/out")"
touch "$state/copy.broken"
printf '%s\n' "$HASH_C" >"$state/hash"
printf 'healthy\nhealthy\n' >"$state/health.seq"
: >"$state/events"
expect "nem a cópia chega: erro, depois de uma tentativa só" '1 recreate copy restart error' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"
expect "  marcada como não aplicada, e nada diz o que o manager roda" "$HASH_C ausente ausente" \
  "$(cat "$run/wazuh-apply/unapplied") $(present "$run/wazuh-apply/running") $(present "$run/wazuh-apply/failed")"
: >"$state/events"
before=$(applied_seq)
expect "a mesma configuração de novo: só a conferência, sem reiniciar, e o erro continua" '1  error 0' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied) $(seq_step "$before")"
expect "  com o caminho para tentar de novo no journal" 1 "$(grep -c 'sudo systemctl restart verax-wazuh' "$state/out")"
# Ela chega ao manager por fora (o `systemctl restart verax-wazuh`, que o sobe num contêiner novo).
printf '%s\n' "$HASH_C" >"$state/effective"
expect "quando ele passa a lê-la: ok, sem reiniciar, e a troca de fora contada" '0  ok 1' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied) $(seq_step "$before")"
expect "  a marca sai e o hash dela roda" "ausente $HASH_C" \
  "$(present "$run/wazuh-apply/unapplied") $(cat "$run/wazuh-apply/running")"

echo "== wazuh-apply.sh: o manager lê a gerada, mas não está saudável (nenhum ok sem o healthcheck)"
# A configuração nova fica pronta com o manager parado (a primeira chamada do wazuh-up), e o contêiner novo do wazuh-up
# não fica saudável (o `compose up --wait` falha, e esse caminho não tem a volta à anterior): o init copiou, e a
# conferência dá igual. Antes, o timer gravava ok a cada 15 min com o manager fora do ar.
scenario
mkdir -p "$run/wazuh-apply"
printf '%s\n' "$HASH_A" >"$run/wazuh-apply/running"
printf '%s\n' "$HASH_B" >"$state/hash"
expect "manager parado: a configuração nova fica pronta, sem sinal" '0  ausente' \
  "$(code_of wazuh-apply) $(events) $(applied)"
manager_up
echo unhealthy >"$state/health"
before=$(counter)
expect "no ar, lendo a gerada, mas sem o healthcheck: erro, sem reiniciar nada" '1  error' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"
expect "  conferida, com o motivo no journal, e nenhuma troca contada" '1 1 0' \
  "$(checks) $(grep -c 'ERRO: o manager lê a configuração gerada, mas não está saudável' "$state/out") $(
    counter_step "$before")"
expect "  o hash do que ele roda fica (nada a desfazer: a execução seguinte confere de novo)" "$HASH_B" \
  "$(cat "$run/wazuh-apply/running")"
: >"$state/health"
expect "o contêiner sem estado de saúde: erro também" '1  error' "$(code_of wazuh-apply) $(events) $(status_of_applied)"
echo healthy >"$state/health"
expect "saudável de novo: ok, sem reiniciar" '0  ok' "$(code_of wazuh-apply) $(events) $(status_of_applied)"

echo "== wazuh-apply.sh: a conferência que não roda nunca vira ok nem reinício"
scenario
manager_up
mkdir -p "$run/wazuh-apply"
printf '%s\n' "$HASH_A" >"$run/wazuh-apply/running"
touch "$state/check.fail"
expect "com a configuração que ele roda: erro, sem reiniciar nada" '1  error' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"
expect "  e o hash do que ele roda fica (a execução seguinte confere de novo)" "$HASH_A" \
  "$(cat "$run/wazuh-apply/running")"
printf '%s\n' "$HASH_B" >"$state/hash"
echo healthy >"$state/health.seq"
expect "depois de uma troca: erro, sem a recuperação" '1 recreate error' \
  "$(code_of wazuh-apply) $(events) $(status_of_applied)"

echo "== wazuh-apply.sh: o CLI ou o gerador falham, e a configuração fica como está"
scenario
touch "$state/running" "$state/sources.fail"
expect "CLI sem o banco: erro, sem chamar o gerador nem reiniciar" '1  ausente' \
  "$(code_of wazuh-apply) $(events) $([[ -f $state/render.in ]] && echo chamado || echo ausente)"
expect "applied: error sem geração (a lista nem chegou)" \
  "\\{\"generation\":null,\"status\":\"error\",\"at\":\"$ISO\",\"seq\":[1-9][0-9]{9,14}\\}" "$(applied)"
scenario
touch "$state/running" "$state/render.fail"
expect "gerador recusa a lista: erro, sem reiniciar" '1 ' "$(code_of wazuh-apply) $(events)"
expect "applied: error com a geração da lista recusada" \
  "\\{\"generation\":\"$GENERATION\",\"status\":\"error\",\"at\":\"$ISO\",\"seq\":[1-9][0-9]{9,14}\\}" "$(applied)"
scenario
touch "$state/running"
printf 'saída que não é hash\n' >"$state/hash"
expect "saída do gerador que não é um hash: erro, sem reiniciar" '1 ' "$(code_of wazuh-apply) $(events)"

echo "== wazuh-apply.sh na VM própria: o gerador sem o papel e as sessões renovadas logo depois"
scenario NODE_PLATFORM=vm CREDENTIALS_VAULT=true
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "aplicada" 0 "$(code_of wazuh-apply)"
expect "o gerador no modo da chave de leitura" 1 "$(grep -c -- '-e VERAX_AWS_STATIC_KEYS=1 manager-config' "$state/docker.log")"
expect "as sessões renovadas depois da lista" igual "$(same "$SESSIONS" "$(sessions_file)")"
scenario
code_of wazuh-apply >/dev/null
expect "nos nós da GCP, o gerador com o papel e sem o job das sessões" '1 0' \
  "$(grep -c -- '-e VERAX_AWS_STATIC_KEYS=0 manager-config' "$state/docker.log") $(grep -c aws-sessions "$state/docker.log" || true)"

echo "== wazuh-apply.sh no nó na AWS: o gerador sem o papel do Google e as sessões do papel de leitura logo depois"
scenario NODE_PLATFORM=aws CREDENTIALS_VAULT=true
printf '%s\n' "$SESSIONS" >"$state/sessions"
expect "aplicada" 0 "$(code_of wazuh-apply)"
expect "o gerador no modo das credenciais do arquivo (como na VM própria)" 1 \
  "$(grep -c -- '-e VERAX_AWS_STATIC_KEYS=1 manager-config' "$state/docker.log")"
expect "as sessões renovadas depois da lista, de dentro do worker" '1 igual' \
  "$(grep -c 'exec -T .* worker node dist/cli/aws-sessions.js --assume-role$' "$state/docker.log") $(same "$SESSIONS" "$(sessions_file)")"

echo "== wazuh-apply.sh fora da GCP com o gerador de verdade: os profiles pedem a sessão ao ajudante do nó"
# O nó na AWS logo depois de uma atualização: a pasta ainda com o credentials que a versão anterior do aws-token.sh
# gravava. O gerador troca os profiles pelo comando do ajudante (o único credential_process que ele escreve) e tira o
# credentials, que o botocore leria uma vez só, na frente do ajudante; as sessões que o host renova ficam.
scenario NODE_PLATFORM=aws CREDENTIALS_VAULT=true
cat >"$state/generator" <<EOF
#!/bin/bash
exec python3 "$here/../wazuh/scripts/render-manager-config.py" "$here/../wazuh/config/manager/ossec.conf" \\
  "$state/volume" "$run/wazuh-aws" "$here/../wazuh/config/manager/rules"
EOF
chmod +x "$state/generator"
printf '[%s,%s]\n' "${SOURCES_A/111122223333/111111111111}" "${SOURCES_B/444455556666/222222222222}" >"$state/sources"
printf '%s\n' "$SESSIONS" >"$state/sessions"
printf '[verax-111111111111]\naws_access_key_id = ASIAEXEMPLO000000000\n' >"$run/wazuh-aws/credentials"
expect "aplicada com o gerador de verdade" 0 "$(code_of wazuh-apply)"
expect "  um profile por conta, cada um só com o comando do ajudante para a própria conta" \
  'verax-111111111111 verax-222222222222' \
  "$(sed -n 's#^credential_process = /var/ossec/framework/python/bin/python3 -I /verax/aws-session.py \(verax-[0-9]\{12\}\)$#\1#p' \
    "$run/wazuh-aws/config" | paste -sd' ' -)"
expect "  nenhum outro credential_process, nem papel, token do Google ou chave nos profiles" '2 0' \
  "$(grep -c credential_process "$run/wazuh-aws/config") $(
    grep -cE 'role_arn|web_identity_token_file|aws_access_key_id|aws_secret_access_key|aws_session_token' "$run/wazuh-aws/config" || true)"
expect "  o credentials da versão anterior sai, e as sessões do host ficam ao lado dos profiles" 'config sessions igual' \
  "$(listing "$run/wazuh-aws") $(same "$SESSIONS" "$(sessions_file)")"
expect "  cada profile da lista tem a sessão dele no arquivo que o ajudante lê" igual \
  "$(same "$(sed -n 's/^\[profile \(verax-[0-9]\{12\}\)\]$/\1/p' "$run/wazuh-aws/config")" \
    "$(sed -n 's/^\[\(verax-[0-9]\{12\}\)\]$/\1/p' "$run/wazuh-aws/sessions")")"
expect "  a pasta 0700 e os dois arquivos 0600" '700 600 600' \
  "$(mode "$run/wazuh-aws") $(mode "$run/wazuh-aws/config") $(mode "$run/wazuh-aws/sessions")"

echo "== wazuh-apply.sh: o projeto do Compose e o IP de saída do node.conf"
scenario NODE_EGRESS_IPS=203.0.113.10/24
expect "IP de saída fora do formato: aviso, e as regras sem o IP" '0 VERAX_NODE_EGRESS_IPS= 1' \
  "$(code_of wazuh-apply) $(cat "$state/render.egress") $(grep -c 'AVISO: NODE_EGRESS_IPS fora do formato' "$state/out")"
# Numa troca de máquina, os IPs anteriores do nó com o último dia vão ao gerador, que confere o prazo.
scenario
code_of wazuh-apply >/dev/null
expect "sem IP anterior no node.conf: a variável vai vazia" 'VERAX_NODE_PREVIOUS_EGRESS_IPS=' "$(cat "$state/render.previous")"
scenario NODE_PREVIOUS_EGRESS_IPS=198.51.100.7/32@2026-12-06,192.0.2.44/32@2026-12-05
expect "os IPs anteriores com o último dia de cada um, sem aviso" \
  '0 VERAX_NODE_PREVIOUS_EGRESS_IPS=198\.51\.100\.7/32@2026-12-06,192\.0\.2\.44/32@2026-12-05 0' \
  "$(code_of wazuh-apply) $(cat "$state/render.previous") $(grep -c AVISO "$state/out" || true)"
# Um dia que não existe no calendário (passa pelo formato) também fica de fora aqui, e não derruba o gerador.
for previous in 198.51.100.7/32 198.51.100.7/24@2026-12-06 '198.51.100.7/32@06-12-2026' \
  '198.51.100.7/32@2026-12-06,' "$(printf '192.0.2.%s/32@2026-12-06,' 1 2 3 4)192.0.2.5/32@2026-12-06" \
  '198.51.100.7/32@2026-02-30' '198.51.100.7/32@2026-12-06,192.0.2.44/32@2026-13-01'; do
  scenario "NODE_PREVIOUS_EGRESS_IPS=$previous"
  expect "IP anterior fora do formato (${previous:0:28}): aviso, e as regras só com o IP de agora" \
    '0 VERAX_NODE_PREVIOUS_EGRESS_IPS= VERAX_NODE_EGRESS_IPS=203\.0\.113\.10/32 1' \
    "$(code_of wazuh-apply) $(cat "$state/render.previous") $(cat "$state/render.egress") $(grep -c 'AVISO: NODE_PREVIOUS_EGRESS_IPS fora do formato' "$state/out")"
done
scenario WAZUH_AGENTS=true CREDENTIALS_VAULT=true
code_of wazuh-apply >/dev/null
expect "com os agentes e o cofre, os arquivos do projeto do start.sh" \
  '-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml -f /opt/verax/compose.wazuh-agents.yaml -f /opt/verax/compose.vault.yaml' \
  "$(head -n 1 "$state/docker.log" | grep -oE '(-f [^ ]+ ?)+' | sed 's/ $//')"
scenario NODE_MODE=cell CREDENTIALS_VAULT=true
code_of wazuh-apply >/dev/null
expect "na célula, com o cofre, os arquivos do projeto do start.sh (o manager sobe aqui com a definição do wazuh-up)" \
  '-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml -f /opt/verax/compose.vault.yaml -f /opt/verax/compose.cell.yaml' \
  "$(head -n 1 "$state/docker.log" | grep -oE '(-f [^ ]+ ?)+' | sed 's/ $//')"

if ((failures > 0)); then
  echo "$failures verificação(ões) falharam." >&2
  exit 1
fi
echo "aws-token.sh e wazuh-apply.sh: todas as verificações passaram."
