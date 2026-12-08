#!/bin/bash
# Aplica a configuração do manager do Wazuh no nó de cliente (perfil standard; fase 2, PR-V4'). A lista das contas AWS
# conectadas, lida do banco pelo CLI `wazuh-sources` (imagem da API, ambiente do worker, rede `verax`), vai para o
# gerador (job `manager-config`, imagem do manager, sem rede), que escreve o ossec.conf do nó, as regras locais e os
# profiles da AWS em /run/verax/wazuh-aws (memória, só root). Nenhum valor é segredo: não existe chave da AWS, e o token
# do Google (aws-token.sh) nunca passa por aqui.
#
# Roda como root, uma execução de cada vez (flock): pelo `start.sh wazuh-up`, antes de subir o manager; pelo
# verax-wazuh-apply.path, quando o worker grava uma `generation` nova (contas, buckets ou o início da coleta mudaram); e
# pelo verax-wazuh-apply.timer, a cada 15 min, que cobre um sinal perdido. Sem a pasta /run/verax/wazuh-aws (o Wazuh
# não subiu desde a partida do nó, ou o nó parou), não faz nada.
#
# Só troca a configuração do manager quando o hash da que ele lê ao subir (o gerador o imprime) não é o da que ele roda,
# e só o manager: o banco, a API, o worker e o indexer seguem no ar. A troca é um contêiner novo do manager
# (`up --force-recreate --no-deps`), e não o reinício do mesmo: quem copia a configuração gerada (/wazuh-config-mount)
# para /var/ossec/etc é o init da imagem (0-wazuh-init), e ele só chega à cópia quando roda inteiro. No reinício do mesmo
# contêiner, num nó sem grupos de agentes, ele para antes (04/12/2026, Wazuh 4.14.9: o volume var/multigroups vazio, a
# cópia de data_tmp já apagada na primeira partida, "0-wazuh-init: exited 1"; o init da 4.14.11 é o mesmo), e o
# manager subia saudável com a configuração da primeira partida. Num contêiner novo, o init roda do começo, como na
# instalação e numa atualização.
#
# Saudável não basta: com o healthcheck de pé (até 180 s), o job manager-config-check (só leitura) imprime o hash dos
# arquivos que o manager tem em /var/ossec/etc nos caminhos da configuração gerada, e o sinal só diz ok com o hash igual
# ao do gerador. Diferente, uma tentativa de recuperação que não depende do init: a mesma cópia que ele faria
# (`cp -r /wazuh-config-mount/etc /var/ossec/`, de dentro do manager) e o reinício. Ainda diferente, o sinal error, e a
# mesma configuração não é tentada de novo enquanto for a mesma (fica em `unapplied`): as execuções seguintes só
# conferem, sem reiniciar, até ela chegar ao manager (um `systemctl restart verax-wazuh`) ou a lista mudar. A cada
# execução com a configuração que o manager roda, a conferência é refeita, sem reiniciar nada: um manager que subiu por
# fora do script com o volume de antes (um `docker start`, uma partida antiga) é visto, e a configuração é aplicada de
# novo; um que lê a gerada mas não está saudável dá error, e não ok. Sem o healthcheck depois de uma troca, a
# configuração anterior volta ao lugar (o gerador a guardou em .prev), o manager sobe com ela num contêiner novo,
# conferida do mesmo jeito, e a que falhou não é tentada de novo enquanto for a mesma. Um manager parado nunca é ligado
# aqui: a configuração fica pronta para a partida dele, sem sinal (não há o que conferir), e o `start.sh wazuh-up` (que
# o para antes de chamar este script) o sobe num contêiner novo e chama este script de novo, para conferir e gravar o
# sinal.
#
# Fora da GCP (NODE_PLATFORM=vm, a VM própria do cliente, e NODE_PLATFORM=aws, o nó na AWS), o gerador recebe
# VERAX_AWS_STATIC_KEYS=1: os profiles ficam sem o papel e o token do Google, e cada um pede a sessão ao ajudante do nó
# (/verax/aws-session.py, `credential_process`), que a lê do arquivo `sessions` que o aws-token.sh escreve (as sessões
# de 1 hora de cada conta: da chave de leitura, na VM própria; do papel de leitura assumido com o papel da instância, no
# nó na AWS). Com uma lista aplicada, o aws-token.sh roda logo em seguida: uma conta que acabou de entrar no manager
# ganha a sessão dela sem esperar o timer.
#
# No fim, o sinal sem segredo para o worker: /run/verax/wazuh-signal/applied, com a geração (o SHA-256 da lista, o mesmo
# que o worker calcula; null se a lista nem chegou), ok ou error, a hora e o número de sequência (seq). Com error, o
# worker marca as contas AWS com `wazuh_apply_failed`. Ok só sai com a conferência: o manager no ar e saudável, lendo o
# hash do gerador. Com ele parado, o sinal fica como estava (o worker vê a geração nova como pendente até a
# conferência).
#
# O número de sequência conta as trocas da configuração que o manager roda: cada contêiner novo dele com outra
# configuração (o da volta à anterior também), o reinício da recuperação, a configuração deixada para a próxima partida
# dele e, quando a conferência acha o manager com outra configuração, a troca que ninguém tinha contado. O sinal só
# guarda a última tentativa, então duas trocas entre duas leituras do worker pareceriam uma só; pelo salto do número, o
# worker sabe que perdeu uma, e a prova do dono dos alertas do CloudWatch Logs recomeça
# (apps/api/src/alerts/cloudwatch-ownership.ts). O contador fica no disco do nó (/var/lib/verax/wazuh-apply/seq), e não
# em /run: o reboot não o zera. Ele só cresce.
set -euo pipefail
umask 077

# shellcheck source=/dev/null
source /etc/verax/node.conf
if [[ ${NODE_PROFILE:-lean} != standard ]]; then
  echo 'O Wazuh só existe no perfil standard (NODE_PROFILE em /etc/verax/node.conf).' >&2
  exit 2
fi

run=/run/verax
signal=$run/wazuh-signal
# Estado do host (só root): o hash da configuração que o manager roda (`running`), o da última que o derrubou
# (`failed`), o da última que não chegou a ele nem com a recuperação (`unapplied`) e a trava.
state=$run/wazuh-apply
# O contador das trocas da configuração do manager (só root), no disco: sobrevive ao reboot, ao contrário do /run.
seq_dir=/var/lib/verax/wazuh-apply
# O usuário do worker (o `node` da imagem da API), o mesmo WORKER_UID do start.sh: ele lê o sinal pelo grupo.
WORKER_UID=1000
HEALTH_TIMEOUT=180

if [[ ! -d $run/wazuh-aws ]]; then
  echo "Sem $run/wazuh-aws (o Wazuh não está no ar): nada a aplicar."
  exit 0
fi
install -d -m 0700 "$state" "$seq_dir"
install -d -m 1770 -o 0 -g "$WORKER_UID" "$signal"
exec 9>"$state/lock"
flock 9

# O número de sequência (com a trava já tomada: uma execução por vez o lê e o aumenta). Gravado por troca atômica.
write_seq() {
  local file
  file=$(mktemp "$seq_dir/.seq.XXXXXX")
  printf '%s\n' "$seq" >"$file"
  mv -fT "$file" "$seq_dir/seq"
}
seq=$(cat "$seq_dir/seq" 2>/dev/null || true)
if [[ ! $seq =~ ^(0|[1-9][0-9]{0,14})$ ]]; then
  # Sem contador (a primeira execução, ou o arquivo perdido ou estragado), ele recomeça da hora do host, em segundos:
  # acima de qualquer valor já contado (as trocas são muito menos que uma por segundo), para o worker ver um salto, e
  # nunca um número que ele já viu.
  seq=$(date -u +%s)
  write_seq
fi
# Conta uma troca da configuração do manager, ANTES de trocá-la: se o script parar no meio, o número já andou.
count_change() {
  seq=$((seq + 1))
  write_seq
}

env_files=(--env-file /etc/verax/images.env)
if [[ -f $run/memory.env ]]; then env_files+=(--env-file "$run/memory.env"); fi
# Com os agentes (WAZUH_AGENTS=true), o compose.wazuh-agents.yaml dá ao gerador a pasta dos agentes e a senha de
# registro (só leitura): o ossec.conf sai com o registro ligado, mais o authd.pass e o agent.conf do grupo default.
files=(-f /opt/verax/compose.yaml -f /opt/verax/compose.wazuh.yaml)
if [[ ${WAZUH_AGENTS:-false} == true ]]; then files+=(-f /opt/verax/compose.wazuh-agents.yaml); fi
# O projeto inteiro, como o do start.sh: com o cofre, o compose.vault.yaml também, e na célula, o compose.cell.yaml (os
# dois só mudam o worker; o manager sobe aqui num contêiner novo, com a mesma definição que o wazuh-up dá a ele).
if [[ ${CREDENTIALS_VAULT:-false} == true ]]; then files+=(-f /opt/verax/compose.vault.yaml); fi
if [[ ${NODE_MODE:-dedicated} == cell ]]; then files+=(-f /opt/verax/compose.cell.yaml); fi
compose() { docker compose --project-directory /opt/verax "${files[@]}" "${env_files[@]}" "$@"; }

# O IP de saída do nó vai para as regras do papel de leitura (o gerador confere de novo). Fora do formato do install.sh,
# fica de fora, com o aviso: as regras saem sem a parte por IP.
octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
egress_ip="$octet(\\.$octet){3}/32"
egress=''
if [[ -n ${NODE_EGRESS_IPS:-} ]]; then
  if [[ $NODE_EGRESS_IPS =~ ^$egress_ip(,$egress_ip){0,3}$ ]]; then
    egress=$NODE_EGRESS_IPS
  else
    echo 'AVISO: NODE_EGRESS_IPS fora do formato em /etc/verax/node.conf: as regras do papel de leitura saem sem o' \
      'IP do nó.' >&2
  fi
fi
# Numa troca de máquina, os IPs de saída anteriores do nó (NODE_PREVIOUS_EGRESS_IPS, opcional), cada um com o último dia
# em que ainda conta como dele: `<ip>/32@AAAA-MM-DD`. O gerador confere de novo e só usa os que estão no prazo. Fora do
# formato (um dia que não existe no calendário incluído), ficam de fora, com o aviso: as regras saem só com o IP de
# agora (a leitura do nó antigo vira alerta), e a lista das contas segue para o manager.
previous_ip="$egress_ip@[0-9]{4}-[0-9]{2}-[0-9]{2}"
previous_days_exist() { # <lista já no formato>: cada último dia existe no calendário (o `date` recusa 2026-02-30)
  local items item day
  IFS=, read -ra items <<<"$1"
  for item in "${items[@]}"; do
    day=${item#*@}
    [[ $(date -u -d "$day" +%Y-%m-%d 2>/dev/null || true) == "$day" ]] || return 1
  done
}
previous_egress=''
if [[ -n ${NODE_PREVIOUS_EGRESS_IPS:-} ]]; then
  if [[ $NODE_PREVIOUS_EGRESS_IPS =~ ^$previous_ip(,$previous_ip){0,3}$ ]] &&
    previous_days_exist "$NODE_PREVIOUS_EGRESS_IPS"; then
    previous_egress=$NODE_PREVIOUS_EGRESS_IPS
  else
    echo 'AVISO: NODE_PREVIOUS_EGRESS_IPS fora do formato em /etc/verax/node.conf: as regras do papel de leitura saem' \
      'só com o IP de saída de agora.' >&2
  fi
fi

# O sinal para o worker: troca atômica, legível pelo grupo dele, sem segredo.
signal_applied() { # <geração, ou vazio> <ok|error>
  local file generation=null
  if [[ -n $1 ]]; then generation="\"$1\""; fi
  file=$(mktemp "$signal/.applied.XXXXXX")
  printf '{"generation":%s,"status":"%s","at":"%s","seq":%s}\n' "$generation" "$2" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$seq" >"$file"
  chmod 0440 "$file"
  chown "0:$WORKER_UID" "$file"
  mv -fT "$file" "$signal/applied"
}

manager_running() { [[ -n $(compose ps --status running --quiet wazuh.manager) ]]; }

# O healthcheck do compose (a API do manager no ar), até HEALTH_TIMEOUT segundos depois da partida.
manager_healthy() {
  local container health deadline=$((SECONDS + HEALTH_TIMEOUT))
  while ((SECONDS < deadline)); do
    container=$(compose ps --quiet wazuh.manager)
    health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$container" 2>/dev/null ||
      true)
    if [[ $health == healthy ]]; then return 0; fi
    sleep 5
  done
  return 1
}

rollback() { # imprime o hash da configuração que voltou (nada, se não havia anterior)
  compose --profile setup run --rm -T -e VERAX_MANAGER_CONFIG_ROLLBACK=1 manager-config </dev/null || true
}

# A conferência: o hash do que o manager tem em /var/ossec/etc, nos caminhos da configuração gerada (job
# manager-config-check, só leitura; os arquivos diferentes vão, pelo nome, para o journal). 0: é o <hash>; 1: é outro;
# 2: a conferência não rodou, e não se sabe o que o manager lê.
manager_reads() { # <hash>
  local effective status=0
  effective=$(compose --profile setup run --rm -T manager-config-check </dev/null) || status=$?
  if ((status != 0)) || [[ ! $effective =~ ^[0-9a-f]{64}$ ]]; then
    echo 'ERRO: a conferência do que o manager lê não rodou (manager-config-check).' >&2
    return 2
  fi
  [[ $effective == "$1" ]] || return 1
}

# Sobe o manager num contêiner novo, com a configuração que está no volume, e confere se ele a lê. Sem isso, a
# recuperação: a cópia que o init da imagem faria, de dentro do manager, e o reinício (os arquivos já estão no lugar,
# faça o init o que fizer). Cada partida é uma troca, contada antes de acontecer. 0: saudável e lendo o <hash>; 1: não
# ficou saudável; 2: saudável, mas sem ler o <hash> nem depois da recuperação (ou sem conferir); 3: o Docker recusou o
# contêiner novo (ou o reinício).
start_manager() { # <hash>
  local status=0
  count_change
  compose up --detach --force-recreate --no-deps wazuh.manager || return 3
  manager_healthy || return 1
  manager_reads "$1" || status=$?
  if ((status != 1)); then return "$status"; fi
  echo 'AVISO: o manager subiu sem a configuração gerada em /var/ossec/etc: copiando-a de dentro dele, como o init da' \
    'imagem faria, e reiniciando.' >&2
  count_change
  compose exec -T wazuh.manager cp -r /wazuh-config-mount/etc /var/ossec/ </dev/null || return 2
  compose restart wazuh.manager || return 3
  manager_healthy || return 1
  manager_reads "$1" || return 2
  echo 'Recuperado: o manager lê a configuração gerada.' >&2
}

# A lista numa variável, antes do gerador: um erro do CLI (o banco fora do ar) para aqui. Num cano direto, o gerador
# leria a entrada vazia como "nenhuma conta" e tiraria todas do manager.
status=0
sources=$(compose --profile setup run --rm -T wazuh-sources </dev/null) || status=$?
if ((status != 0)); then
  echo 'ERRO: a lista das contas AWS não veio do banco (wazuh-sources): a configuração do manager fica como está.' >&2
  signal_applied '' error
  exit 1
fi
# A geração é o SHA-256 da lista como o CLI a imprime (sem a quebra de linha do fim): o worker calcula a mesma.
generation=$(printf '%s' "$sources" | sha256sum | cut -c1-64)

static_keys=0
if [[ ${NODE_PLATFORM:-gcp} == vm || ${NODE_PLATFORM:-gcp} == aws ]]; then static_keys=1; fi
hash=$(printf '%s\n' "$sources" |
  compose --profile setup run --rm -T -e "VERAX_NODE_EGRESS_IPS=$egress" \
    -e "VERAX_NODE_PREVIOUS_EGRESS_IPS=$previous_egress" -e "VERAX_AWS_STATIC_KEYS=$static_keys" \
    manager-config) || status=$?
if ((status != 0)) || [[ ! $hash =~ ^[0-9a-f]{64}$ ]]; then
  echo 'ERRO: o gerador recusou a lista das contas AWS: a configuração do manager fica como está.' >&2
  signal_applied "$generation" error
  exit 1
fi

# Fora da GCP: as sessões das contas da lista de agora (uma conta nova não espera o timer). Uma falha não para a
# aplicação: o timer tenta de novo, e o worker avisa se as sessões envelhecerem.
if ((static_keys == 1)); then
  /opt/verax/bin/aws-token.sh >/dev/null ||
    echo 'AVISO: as sessões da AWS não foram renovadas agora; o verax-aws-token.timer tenta de novo.' >&2
fi

running=$(cat "$state/running" 2>/dev/null || true)
failed=$(cat "$state/failed" 2>/dev/null || true)
unapplied=$(cat "$state/unapplied" 2>/dev/null || true)
if [[ $hash == "$failed" ]]; then
  # A mesma configuração que já derrubou o manager: a anterior volta ao lugar, sem reiniciar (é a que ele roda).
  rollback >/dev/null
  echo 'ERRO: a configuração nova é a mesma que já derrubou o manager: ele segue com a anterior.' >&2
  signal_applied "$generation" error
  exit 1
fi
if ! manager_running; then
  # Parado (o wazuh-up o sobe em seguida, num contêiner novo, e chama este script de novo para conferir; ou alguém o
  # parou): ele lê esta configuração quando subir. Se não é a que ele rodava (depois de um reboot, nem se sabe qual
  # era), é uma troca. Sem sinal: ok só com a conferência, e com ele parado não há o que conferir (até 04/12/2026, o
  # sinal dizia ok aqui, e o manager que voltava no mesmo contêiner seguia com a configuração de antes).
  if [[ $hash != "$running" ]]; then count_change; fi
  printf '%s\n' "$hash" >"$state/running"
  rm -f "$state/unapplied"
  echo 'Configuração do manager pronta para a próxima partida dele; o sinal sai com a conferência, depois que ele' \
    'subir.'
  exit 0
fi
if [[ $hash == "$running" || $hash == "$unapplied" ]]; then
  # A que ele deveria rodar, ou a que não chegou a ele nem com a recuperação: só a conferência, sem reiniciar.
  status=0
  manager_reads "$hash" || status=$?
  if ((status == 0)); then
    if [[ $hash != "$running" ]]; then
      # A que não tinha chegado chegou (o manager subiu de novo por fora deste script): uma troca que não foi contada.
      count_change
      printf '%s\n' "$hash" >"$state/running"
      rm -f "$state/unapplied"
      echo 'O manager passou a ler a configuração gerada.'
    fi
    # Lendo a gerada, mas ok só com ele saudável (o healthcheck, como depois de cada partida deste script): um manager
    # que subiu por fora e não ficou saudável (o `compose up --wait` do wazuh-up que falhou, caminho sem a volta à
    # anterior) não vira "aplicada" a cada execução do timer. Sem reiniciar nada: o erro vai para o painel.
    if ! manager_healthy; then
      echo 'ERRO: o manager lê a configuração gerada, mas não está saudável' \
        "(o healthcheck, em $HEALTH_TIMEOUT s): veja o journal do verax-wazuh." >&2
      signal_applied "$generation" error
      exit 1
    fi
    signal_applied "$generation" ok
    exit 0
  fi
  if ((status == 2)) || [[ $hash == "$unapplied" ]]; then
    if [[ $hash == "$unapplied" ]]; then
      echo 'ERRO: o manager segue sem ler a configuração gerada (ela não chegou a ele nem com a recuperação; não é' \
        'tentada de novo enquanto for a mesma): sudo systemctl restart verax-wazuh.' >&2
    fi
    signal_applied "$generation" error
    exit 1
  fi
  # O manager subiu por fora deste script (o Docker, um `docker start`) com o /var/ossec/etc de antes: a troca que o
  # levou a outra configuração não foi contada, e a que o traz de volta, abaixo, também é uma.
  echo 'AVISO: o manager não lê a configuração que deveria rodar (subiu de novo com o volume de antes): aplicando de' \
    'novo.' >&2
  count_change
fi

echo 'Configuração do manager nova: subindo só o manager, num contêiner novo.'
# O hash da que ele rodava é esquecido antes da troca (que o start_manager conta antes de fazer): se o script parar
# daqui até o sinal, a execução seguinte não sabe o que o manager roda, troca de novo e conta outra troca (o worker vê o
# salto).
rm -f "$state/running"
result=0
start_manager "$hash" || result=$?
case $result in
  0)
    printf '%s\n' "$hash" >"$state/running"
    rm -f "$state/failed" "$state/unapplied"
    signal_applied "$generation" ok
    echo 'Manager saudável, lendo a configuração nova.'
    exit 0
    ;;
  2)
    # Saudável, mas com outra configuração: o init da imagem não a copiou, nem a cópia de dentro dele chegou. Não é
    # tentada de novo enquanto for a mesma (as execuções seguintes só conferem); a do manager fica como está.
    printf '%s\n' "$hash" >"$state/unapplied"
    echo 'ERRO: o manager está saudável, mas não lê a configuração gerada (veja acima quais arquivos diferem).' >&2
    signal_applied "$generation" error
    exit 1
    ;;
  3)
    # O Docker recusou o contêiner novo (ou o reinício): nada diz que a configuração faz mal ao manager. A execução
    # seguinte tenta de novo (o hash do que ele roda já foi esquecido) e conta outra troca.
    echo 'ERRO: o Docker recusou subir o manager com a configuração nova: o timer tenta de novo.' >&2
    signal_applied "$generation" error
    exit 1
    ;;
esac

echo "ERRO: o manager não ficou saudável em $HEALTH_TIMEOUT s com a configuração nova: voltando a anterior." >&2
printf '%s\n' "$hash" >"$state/failed"
previous=$(rollback)
result=0
if [[ $previous =~ ^[0-9a-f]{64}$ ]]; then
  # A volta à configuração anterior é outra troca (contada no start_manager).
  start_manager "$previous" || result=$?
else
  # Sem a anterior, o volume segue com a que falhou: o contêiner novo é só a última chance de ele voltar, e outra troca.
  count_change
  compose up --detach --force-recreate --no-deps wazuh.manager || true
  result=1
fi
if ((result == 0)); then
  printf '%s\n' "$previous" >"$state/running"
  echo 'Manager saudável de novo, lendo a configuração anterior.' >&2
else
  rm -f "$state/running"
  echo 'ERRO: o manager também não ficou saudável com a configuração anterior (ou não a lê): veja o journal do' \
    'verax-wazuh.' >&2
fi
signal_applied "$generation" error
exit 1
