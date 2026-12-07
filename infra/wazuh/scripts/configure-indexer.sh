#!/usr/bin/env bash
# Retenção e shards do indexer (T4.9 e fase 2, PR-W1; sem cópia de log bruto, 04/12/2026), aplicados a cada deploy, de
# forma idempotente:
# - template dos índices diários de alertas com 1 shard e nenhuma réplica (nó único);
# - política ISM que apaga os índices diários do Wazuh depois de ALERT_RETENTION_DAYS (padrão e teto: 7), ligada aos
#   índices novos (ism_template) e aos que já existem. A Verax nunca guarda nem faz backup do log bruto do cliente: o
#   índice é só a fila de passagem da sincronização (o worker lê a cada poucos minutos e grava no achado o evento enxuto
#   e mascarado, `apps/api/src/alerts/alert-event.ts`). Os 7 dias são a folga para o worker parado voltar sem perder
#   alerta (um fim de semana prolongado);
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

# Sem snapshot (04/12/2026). Primeiro a política, para nenhum snapshot novo nascer no meio; depois cada snapshot (a API
# apaga os arquivos deles do volume) e o registro do repositório. Num nó novo, tudo já responde 404. Uma falha aqui (um
# snapshot em andamento, por exemplo) não impede o Wazuh de subir: o aviso vai para o log, e a próxima partida tenta de
# novo.
remove_snapshots() {
  local snapshot
  indexer_admin DELETE /_plugins/_sm/policies/verax-diario </dev/null
  [[ $response_code =~ ^(200|404)$ ]] || return 1
  indexer_admin GET /_snapshot/verax-snapshots </dev/null
  [[ $response_code == 404 ]] && return 0
  [[ $response_code == 200 ]] || return 1
  indexer_admin GET '/_cat/snapshots/verax-snapshots?h=id' </dev/null
  [[ $response_code == 200 ]] || return 1
  for snapshot in $(grep -E '^[A-Za-z0-9._-]+$' <<<"$response_body" || true); do
    indexer_admin DELETE "/_snapshot/verax-snapshots/$snapshot" </dev/null
    [[ $response_code == 200 ]] || return 1
  done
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

echo "Retenção de $retention dias e 1 shard por índice de alertas configurados, sem snapshot."
