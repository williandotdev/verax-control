#!/usr/bin/env bash
# Retenção e shards do indexer (T4.9 e fase 2, PR-W1; sem cópia de log bruto, 04/12/2026), aplicados a cada deploy, de
# forma idempotente:
# - template dos índices diários de alertas com 1 shard e nenhuma réplica (nó único);
# - pipeline dos alertas sem o previous_output (os eventos de base das contagens, que não viraram alerta);
# - política ISM que apaga os índices diários do Wazuh depois de ALERT_RETENTION_DAYS (padrão e teto: 7), ligada aos
#   índices novos (ism_template) e, num nó novo, aos que já existem. A Verax nunca guarda nem faz backup do log bruto do
#   cliente: o índice é só a fila de passagem da sincronização (o worker lê a cada poucos minutos e grava no achado o
#   evento enxuto e mascarado, `apps/api/src/alerts/alert-event.ts`). Os 7 dias são a folga para o worker parado voltar
#   sem perder alerta (um fim de semana prolongado). Num nó que já tinha a política, os índices que já existem seguem a
#   versão com que nasceram (30 dias, antes de 04/12/2026) até sair: é o prazo para o worker gravar o evento enxuto nos
#   achados de antes (`alerts/alert-event-backfill.ts`), que dependiam do índice;
# - sem snapshot: a política de Snapshot Management `verax-diario`, os snapshots e o repositório `verax-snapshots` que uma
#   versão anterior criou são apagados aqui (o alerta perdido com o índice já está no achado, que tem o backup do banco).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=SCRIPTDIR/lib-indexer.sh
source scripts/lib-indexer.sh

# O teto também está no infra/wazuh/tests/test_raw_log_guard.py e no modules/wazuh do Terraform (EC2).
readonly max_retention=7
retention=${ALERT_RETENTION_DAYS:-$max_retention}
if [[ ! $retention =~ ^[1-9][0-9]{0,3}$ ]] || ((retention > max_retention)); then
  echo "ERRO: ALERT_RETENTION_DAYS deve ser um número de dias de 1 a $max_retention: o índice é só a fila de passagem" \
    "da sincronização (a Verax não guarda log bruto)." >&2
  exit 1
fi

# Sem snapshot (04/12/2026). Primeiro cada snapshot (a API apaga os arquivos deles do volume), e só depois a política: se
# um snapshot não sai, a política continua expirando os antigos com 7 dias até a próxima partida tentar de novo. Depois
# da política, os snapshots de novo (um que ela tenha criado no meio) e, por fim, o registro do repositório. Num nó novo,
# tudo já responde 404. Uma falha aqui (um snapshot em andamento, por exemplo) não impede o Wazuh de subir: o aviso vai
# para o log, e a próxima partida tenta de novo.
delete_snapshots() {
  local snapshot
  indexer_admin GET '/_cat/snapshots/verax-snapshots?h=id' </dev/null
  [[ $response_code == 200 ]] || return 1
  for snapshot in $(grep -E '^[A-Za-z0-9._-]+$' <<<"$response_body" || true); do
    indexer_admin DELETE "/_snapshot/verax-snapshots/$snapshot" </dev/null
    [[ $response_code == 200 ]] || return 1
  done
}
remove_snapshots() {
  indexer_admin GET /_snapshot/verax-snapshots </dev/null
  if [[ $response_code == 200 ]]; then
    delete_snapshots || return 1
  elif [[ $response_code != 404 ]]; then
    return 1
  fi
  indexer_admin DELETE /_plugins/_sm/policies/verax-diario </dev/null
  [[ $response_code =~ ^(200|404)$ ]] || return 1
  indexer_admin GET /_snapshot/verax-snapshots </dev/null
  [[ $response_code == 404 ]] && return 0
  [[ $response_code == 200 ]] || return 1
  delete_snapshots || return 1
  indexer_admin DELETE /_snapshot/verax-snapshots </dev/null
  [[ $response_code == 200 ]] || return 1
  echo "Snapshots do indexer de uma versão anterior apagados."
}
if ! remove_snapshots; then
  echo "AVISO: snapshots antigos do indexer não apagados agora (HTTP ${response_code:-sem resposta}); a próxima partida" \
    "tenta de novo." >&2
fi

# O template do Wazuh (legado, order 0, instalado pelo filebeat do manager) cria cada índice diário com 3 shards. Este,
# de order 1, vale por cima dele só nos alertas: 1 shard por dia, longe da regra prática de até 25 shards por GiB de
# heap. Legado de propósito: um template composto que casasse com o índice faria o do Wazuh (os mapeamentos dos campos)
# ser ignorado.
template='{"order":1,"index_patterns":["wazuh-alerts-4.x-*"],'
template+='"settings":{"index.number_of_shards":1,"index.number_of_replicas":0}}'
indexer_admin PUT /_template/verax-alertas <<<"$template"
require_ok "template dos alertas (1 shard)"

# Alertas sem os eventos de base das contagens (regra "sem cópia de log bruto", 04/12/2026). Todo alerta de contagem do
# Wazuh (frequency: as correlações por conta, os flow logs, os logs das aplicações, o WAF e as contagens do CloudTrail)
# traz em previous_output o log inteiro de até 10 eventos que somaram, e esses eventos não viraram alerta. O Wazuh 4.x
# não tem opção para não gravar o campo. O filebeat do manager manda cada alerta pelo pipeline do módulo wazuh, que
# redireciona o documento para o índice do dia (date_index_name), e depois de um redirecionamento o OpenSearch não roda
# o final_pipeline de índice nenhum (conferido no OpenSearch 2.19.6 do indexer 4.14.9). Por isso o ID que o filebeat
# usa vira um invólucro: roda o pipeline do módulo (copiado da imagem do manager da compose, com outro nome) e tira o
# previous_output. O filebeat não sobrescreve um pipeline que já existe (overwrite_pipelines desligado), e este script
# roda antes de o manager subir. O ID leva a versão do filebeat da imagem (7.10.2): numa versão nova, o ci-test.sh
# falha (o alerta indexado volta com o previous_output) até o ID ser acertado aqui.
alerts_pipeline=filebeat-7.10.2-wazuh-alerts-pipeline
module_copy=verax-wazuh-alerts-modulo
compose_images=$(docker compose config --images)
manager_image=$(grep -m 1 '^wazuh/wazuh-manager:' <<<"$compose_images" || true)
if [[ -z $manager_image ]]; then
  echo "ERRO: a imagem do manager do Wazuh não está na compose." >&2
  exit 1
fi
module_body=$(docker run --rm --network none --entrypoint cat "$manager_image" \
  /usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json)
if ! grep -q '"date_index_name"' <<<"$module_body"; then
  echo "ERRO: o pipeline do módulo wazuh na imagem do manager não é o esperado (sem date_index_name)." >&2
  exit 1
fi
indexer_admin PUT "/_ingest/pipeline/$module_copy" <<<"$module_body"
require_ok "cópia do pipeline do módulo wazuh"
wrapper='{"description":"Verax: pipeline do modulo wazuh ('"$module_copy"') sem o previous_output","processors":['
wrapper+='{"pipeline":{"name":"'"$module_copy"'"}},{"remove":{"field":"previous_output","ignore_missing":true}}]}'
indexer_admin PUT "/_ingest/pipeline/$alerts_pipeline" <<<"$wrapper"
require_ok "pipeline dos alertas sem previous_output"

# upsert <descrição> <caminho> <método de criação> <corpo>: cria, ou atualiza com controle de concorrência.
# Devolve 0 se criou e 1 se atualizou.
upsert() {
  local label=$1 path=$2 create_method=$3 body=$4 seq term
  indexer_admin GET "$path" </dev/null
  if [[ $response_code == 404 ]]; then
    indexer_admin "$create_method" "$path" <<<"$body"
    require_ok "$label (criação)"
    return 0
  fi
  require_ok "$label (leitura)"
  seq=$(grep -oE '"_seq_no":[0-9]+' <<<"$response_body" | head -n 1 | cut -d: -f2)
  term=$(grep -oE '"_primary_term":[0-9]+' <<<"$response_body" | head -n 1 | cut -d: -f2)
  indexer_admin PUT "$path?if_seq_no=$seq&if_primary_term=$term" <<<"$body"
  require_ok "$label (atualização)"
  return 1
}

patterns='wazuh-alerts-*,wazuh-monitoring-*,wazuh-statistics-*'
if upsert "política de retenção" /_plugins/_ism/policies/verax-retencao PUT \
  "$(sed "s/__RETENTION_DAYS__/$retention/" config/indexer/ism-retention.json)"; then
  # Política nova: os índices que já existiam também passam a segui-la (os novos entram pelo ism_template).
  indexer_admin POST "/_plugins/_ism/add/$patterns" <<<'{"policy_id":"verax-retencao"}'
  require_ok "retenção nos índices existentes"
else
  # Política atualizada: os índices novos nascem com a versão nova (ism_template), e os que já existem seguem a versão
  # com que nasceram até sair, sem change_policy. Na troca de 30 para 7 dias (04/12/2026), é esse prazo que deixa o
  # worker gravar o evento enxuto nos achados de antes, que ainda o buscavam no índice; trocar a versão deles agora
  # apagaria, na rodada seguinte do ISM, os de 8 a 30 dias antes disso. Como todo índice novo já nasce com o teto de 7
  # dias, nenhum passa dele depois que os de antes saem.
  echo "Retenção atualizada para os índices novos; os que já existem seguem a versão com que nasceram até sair."
fi

echo "Retenção de $retention dias, 1 shard por índice de alertas e alertas sem previous_output configurados," \
  "sem snapshot."
