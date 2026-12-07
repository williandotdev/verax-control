#!/usr/bin/env bash
# Retenção, shards e snapshots do indexer (T4.9 e fase 2, PR-W1), aplicados a cada deploy, de forma idempotente:
# - repositório de snapshots em disco (verax-snapshots); só no EC2 o host o copia para o S3;
# - template dos índices diários de alertas com 1 shard e nenhuma réplica (nó único);
# - pipeline dos alertas sem o previous_output (os eventos de base das contagens, que não viraram alerta);
# - política ISM que apaga os índices diários do Wazuh depois de ALERT_RETENTION_DAYS (padrão 30, decisão D-6 da
#   fase 2: os achados ficam no Postgres pelo prazo do plano, e só o evento bruto do detalhe expira), ligada aos
#   índices novos (ism_template) e aos que já existem;
# - política de Snapshot Management: snapshot diário às 02:00 (Brasília), mantido 7 dias no repositório local.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=SCRIPTDIR/lib-indexer.sh
source scripts/lib-indexer.sh

retention=${ALERT_RETENTION_DAYS:-30}
if [[ ! $retention =~ ^[1-9][0-9]{0,3}$ ]]; then
  echo "ERRO: ALERT_RETENTION_DAYS deve ser um número de dias (1 a 9999)." >&2
  exit 1
fi

indexer_admin PUT /_snapshot/verax-snapshots <<<'{"type":"fs","settings":{"location":"/mnt/snapshots","compress":true}}'
require_ok "repositório de snapshots"

# O template do Wazuh (legado, order 0, instalado pelo filebeat do manager) cria cada índice diário com 3 shards. Este,
# de order 1, vale por cima dele só nos alertas: 1 shard por dia, 30 no total, longe da regra prática de até 25 shards
# por GiB de heap. Legado de propósito: um template composto que casasse com o índice faria o do Wazuh (os mapeamentos
# dos campos) ser ignorado.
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
  # Política atualizada: os índices que já a seguem passam para a versão nova. Sem nenhum índice nos padrões (nó
  # novo, ainda sem alerta de nível 5), a API recusa a troca com 400 ("no documents to get"): não há o que mudar.
  indexer_admin GET "/_cat/indices/$patterns?h=index" </dev/null
  require_ok "índices dos padrões de retenção"
  if [[ -n ${response_body//[[:space:]]/} ]]; then
    indexer_admin POST "/_plugins/_ism/change_policy/$patterns" <<<'{"policy_id":"verax-retencao"}'
    require_ok "retenção nos índices existentes"
  fi
fi

upsert "snapshot diário" /_plugins/_sm/policies/verax-diario POST "$(cat config/indexer/sm-daily.json)" || true
echo "Retenção de $retention dias, 1 shard por índice de alertas, alertas sem previous_output e snapshot diário configurados."
