#!/bin/bash
# Limpeza dos arquivos do manager do Wazuh no nó de cliente (verax-wazuh-alerts.timer, perfil standard). A Verax nunca
# guarda nem faz backup do log bruto do cliente (regra de 04/12/2026): no disco do manager fica só o mínimo para a
# sincronização dos achados.
# - logs/alerts: os arquivos diários já compactados (`*.gz`) e os resumos deles (`*.sum`) com mais de 3 dias. O filebeat
#   lê só o alerts.json do dia; o alerta fica no indexer (7 dias, a fila da sincronização) e no achado do Postgres (o
#   evento enxuto e mascarado). Os 3 dias são a folga para reenviar à mão um dia que o indexer perdeu.
# - logs/archives e logs/firewall: tudo o que não é o arquivo do dia, de qualquer idade. O analysisd abre os dois todo
#   dia mesmo com o `logall` desligado, e o monitord os compacta na virada do dia: são arquivos vazios (conferido na
#   4.14.9). O firewall.log também fica vazio com o `analysisd.log_fw=0` que o render-manager-config.py escreve; sem ele,
#   o analysisd guardava ali todo evento de firewall decodificado, com ou sem alerta. Se o arquivo do dia tiver alguma
#   coisa (um nó de antes ou uma configuração que escapou da guarda), ele é esvaziado, e o aviso vai para o log.
# O arquivo do dia é o que tem dois nomes (o datado e o archives.log, archives.json ou firewall.log, o mesmo inode), e o
# analysisd o mantém aberto para acrescentar: esvaziar pelo nome não o troca de lugar.
# Roda dentro do contêiner do manager (sem caminho de volume no host). Com o manager parado, não faz nada.
set -euo pipefail

# O projeto do Compose é o do nó; o ci-test troca pelo dele. Só o contêiner em execução, e um só: no meio de uma
# recriação pelo Compose, o antigo e o novo coexistem por um instante, e dois ids quebrariam o `docker exec`.
project=${COMPOSE_PROJECT_NAME:-verax}
manager=$(docker ps -q --filter "label=com.docker.compose.project=$project" \
  --filter label=com.docker.compose.service=wazuh.manager --filter status=running | head -n 1)
if [[ -z $manager ]]; then
  echo 'Manager do Wazuh parado: nada a apagar.'
  exit 0
fi
# 3 dias em minutos: -mtime arredonda para dias inteiros.
removed=$(docker exec "$manager" find /var/ossec/logs/alerts -type f \( -name '*.gz' -o -name '*.sum' \) -mmin +4320 \
  -print -delete | wc -l)
echo "Alertas antigos do Wazuh apagados: $removed arquivo(s)."

# shellcheck disable=SC2016 # expandido pelo sh do contêiner
report=$(docker exec "$manager" sh -c '
  removed=0
  for dir in /var/ossec/logs/archives /var/ossec/logs/firewall; do
    [ -d "$dir" ] || continue
    count=$(find "$dir" -mindepth 2 -type f -links 1 -print -delete | wc -l)
    removed=$((removed + count))
    find "$dir" -mindepth 1 -type d -empty -delete
    for current in "$dir"/*.log "$dir"/*.json; do
      if [ -f "$current" ] && [ -s "$current" ]; then
        : >"$current"
        echo "emptied ${current#/var/ossec/logs/}"
      fi
    done
  done
  echo "removed $removed"')
while read -r kind value; do
  case $kind in
    removed) echo "Arquivos de archives e firewall apagados: $value." ;;
    emptied) echo "AVISO: $value tinha eventos gravados e foi esvaziado (a Verax não guarda log bruto)." >&2 ;;
  esac
done <<<"$report"
