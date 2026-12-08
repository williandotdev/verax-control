#!/usr/bin/env bash
# Teste de ponta a ponta do Wazuh do nó de cliente (perfil standard; T4.2 a T4.9 e fase 2, PR-W1), usado no CI
# (iac.yml) e localmente. Sobe o Wazuh como o `start.sh up` do nó: o compose.yaml do nó mais o compose.wazuh.yaml, num
# pacote montado como o install.sh monta /opt/verax (os dois arquivos e a cópia de infra/wazuh), com as senhas em
# /run/verax e a mesma sequência do start.sh. O banco, a API e o worker não sobem (a imagem da API tem teste próprio).
#
# Precisa de Docker com uns 5 GB livres, de /run/verax gravável por quem roda (no CI, criado antes com sudo) e das
# faixas das redes do Wazuh (172.30.54.0/24, 172.30.55.0/24 e 172.30.56.0/24) livres no Docker. Usa um projeto
# próprio (verax-wazuh-ci), apagado com os volumes no começo e no fim. Nunca rode num nó: o teste recusa onde houver
# /etc/verax/node.conf.
#
# 1. instalação nova com senhas aleatórias e sem contas AWS → o usuário verax_stats da API do manager
#    (init-api-users.sh) → smoke test;
# 2. rotação das cinco senhas, agora com duas contas AWS de exemplo → smoke test, e as senhas antigas recusadas;
# 3. filebeat do manager gravando no indexer com TLS verificado e com o usuário wazuh_filebeat (só escrita): um alerta
#    posto no alerts.json chega ao índice do dia pelo pipeline do módulo, com o template do Wazuh instalado por ele, e
#    sem o previous_output (os eventos de base de uma contagem): o invólucro do configure-indexer.sh continua no lugar
#    depois de o filebeat conectar;
# 4. contas AWS sem chave (fase 2, PR-V4'): módulo aws-s3 aceito pelo manager, um bucket por fonte com o profile da
#    conta, só leitura (remove_from_bucket no), profiles de web identity (papel derivado, token do Google do host, sem
#    chave nem credential_process) só para o root (no diretório em memória do host, só leitura no manager), o boto3 do
#    manager com o provedor de web identity, as correlações por conta e as regras do papel de leitura (com o IP do nó)
#    instaladas e carregadas (o efeito delas é testado no scripts/test-rules.sh). Nenhum token é posto na pasta: o
#    módulo falha ao ler o arquivo do token, antes de qualquer chamada à AWS;
# 5. cada volume de certificado só com as próprias chaves, e a chave da CA inexistente;
# 6. acesso como a API e o worker fazem (INDEXER_AUTH=node): da rede `wazuh-read`, pelo nome do serviço, com a CA do
#    volume público dos certificados; e à API do manager como o worker faz (PR-V6): da rede `wazuh`, pelo nome
#    wazuh.manager, com a mesma CA e o verax_stats, que lê os contadores do analysisd; da rede da API (`wazuh-read`), o
#    manager não é alcançado;
# 7. retenção sem backup (a Verax não guarda log bruto, 04/12/2026): política de 7 dias ligada aos índices novos, 1 shard
#    por índice de alertas, nenhum snapshot; num nó de antes, o snapshot, a política diária e o repositório apagados, e
#    retenção acima de 7 dias recusada;
# 8. perfil do nó: limites de memória, CPU e processos, capabilities, log local, heap travado, tempo de parada, redes
#    (o indexer só nas internas e sem rota para fora, o manager fora da rede do banco e sem alcançar a rede da API),
#    ossec.conf do nó, um evento de firewall sem alerta que não fica em disco nenhum do manager e a limpeza dos alertas
#    antigos, do archives e do firewall;
# 9. atualização do manager (UPGRADE_FROM → a versão da compose) com os mesmos volumes: o código que a imagem nova traz
#    para os volumes persistentes (wodles, integrations, active-response/bin e agentless) não fica escondido por eles,
#    e o marcador do módulo da AWS continua lá;
# 10. a versão que as imagens fixadas trazem de fato (logo depois da instalação nova): a da tag da compose, final da
#    4.14.x, e o manager construído com os pacotes de produção da Wazuh, não com os de pré-lançamento (RC);
# 11. configuração nova com o manager no ar e o multigroups vazio (o defeito de 04/12/2026): a conferência do
#    wazuh-apply.sh (job manager-config-check) vê o que o manager lê; o reinício do mesmo contêiner fica registrado (um
#    detalhe da imagem: na 4.14.9 e na 4.14.11, o init para antes de copiar a configuração); o contêiner novo e a
#    recuperação (a cópia de dentro do manager e o reinício) fazem o manager ler a configuração gerada. Em cada subida do item 1 e do
#    2, o manager também lê a gerada. Antes, toda troca de configuração deste teste vinha com a rotação das senhas (o
#    Compose recria o contêiner quando o arquivo de ambiente muda), e o reinício do mesmo contêiner nunca passava aqui.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -e /etc/verax/node.conf ]]; then
  echo "ERRO: isto parece um nó do Verax Control (/etc/verax/node.conf): o teste apagaria arquivos de /run/verax." >&2
  exit 2
fi
if [[ ! -d /run/verax || ! -w /run/verax ]]; then
  echo "ERRO: /run/verax precisa existir e ser gravável por quem roda o teste (sudo install -d -o \"\$USER\" /run/verax)." >&2
  exit 2
fi

# Versão anterior do manager para o teste de atualização. Quando a compose subir de versão (Dependabot), esta passa a
# ser a que estava em produção (4.14.9 até a 4.14.11, com o digest que estava fixado nas compose).
UPGRADE_FROM=wazuh/wazuh-manager:4.14.9@sha256:dbb337727a6b6b17e24b1ccfe4c6e95fd983286ba0ccbf29d568144aa9527c6b

# shellcheck source=SCRIPTDIR/lib-passwords.sh
source scripts/lib-passwords.sh

# O pacote como o install.sh o instala em /opt/verax, e o Compose do projeto de teste para este script e para os
# scripts do pacote (as variáveis COMPOSE_*, como no start.sh).
stage=$(mktemp -d)
cp ../node/compose.yaml ../node/compose.wazuh.yaml "$stage/"
mkdir -p "$stage/wazuh/config"
cp -R scripts "$stage/wazuh/"
cp -R config/indexer config/manager "$stage/wazuh/config/"
bundle=$stage/wazuh
zeros=$(printf '0%.0s' {1..64})
printf 'API_IMAGE=exemplo/api@sha256:%s\nMIGRATE_IMAGE=exemplo/migrate@sha256:%s\n' "$zeros" "$zeros" >"$stage/images.env"
export COMPOSE_PROJECT_NAME=verax-wazuh-ci
export COMPOSE_FILE=$stage/compose.yaml:$stage/compose.wazuh.yaml
export COMPOSE_ENV_FILES=$stage/images.env
project=$COMPOSE_PROJECT_NAME

remove_project() { docker compose --profile setup down -v --remove-orphans >/dev/null 2>&1 || true; }
cleanup() {
  remove_project
  rm -f /run/verax/wazuh-security.env /run/verax/wazuh-manager.env
  # Criado pelo Docker como root; no CI fica para trás com a máquina, que é descartada.
  rm -rf /run/verax/wazuh-aws 2>/dev/null || true
  rm -rf "$stage"
}
remove_project
trap cleanup EXIT

failures=0
expect() { # <descrição> <esperado (regex)> <obtido>
  if [[ $3 =~ ^($2)$ ]]; then
    printf 'ok     %s\n' "$1"
  else
    printf 'FALHA  %s (esperado %s, obtido %s)\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

container() { docker compose ps -q "$1"; }

code_as() { # <serviço> <usuário> <senha> <curl args...>
  local service=$1 user=$2 password=$3
  shift 3
  printf 'user = "%s:%s"\n' "$user" "$password" |
    docker exec -i "$(container "$service")" curl -s -K - -o /dev/null -w '%{http_code}' "$@" || true
}

manager_file_count() { # <regex> <arquivo no manager>
  docker exec "$(container wazuh.manager)" grep -cE "$1" "$2" || true
}

new_passwords() {
  INDEXER_ADMIN_PASSWORD=$(new_wazuh_password)
  INDEXER_FILEBEAT_PASSWORD=$(new_wazuh_password)
  WAZUH_API_PASSWORD=$(new_wazuh_password)
  INDEXER_API_READ_PASSWORD=$(new_wazuh_password)
  WAZUH_STATS_PASSWORD=$(new_wazuh_password)
  export INDEXER_ADMIN_PASSWORD INDEXER_FILEBEAT_PASSWORD WAZUH_API_PASSWORD INDEXER_API_READ_PASSWORD WAZUH_STATS_PASSWORD
}

# Mesmo formato do write_env do start.sh: CHAVE='valor', só para quem roda.
write_env() { # <arquivo> <CHAVE=valor...>
  local file=/run/verax/$1 line
  : >"$file"
  chmod 0600 "$file"
  for line in "${@:2}"; do printf "%s='%s'\n" "${line%%=*}" "${line#*=}" >>"$file"; done
}

# O gerador (job manager-config), com a lista e o IP de saída: imprime o hash da configuração gerada.
render_config() { # <lista de contas AWS> <IP de saída>
  docker compose --profile setup run --rm -T -e "VERAX_NODE_EGRESS_IPS=$2" manager-config <"$1"
}
# A conferência do wazuh-apply.sh (job manager-config-check, só leitura): o hash do que o manager tem em /var/ossec/etc.
effective_hash() { docker compose --profile setup run --rm -T manager-config-check </dev/null; }
# O healthcheck do manager depois do reinício do mesmo contêiner (até 10 min).
wait_manager() {
  local health
  for _ in {1..120}; do
    health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$(container wazuh.manager)")
    [[ $health == healthy ]] && return 0
    sleep 5
  done
  return 1
}

# A sequência do wazuh_up do start.sh. A diferença é a lista de contas: no nó, o wazuh-apply.sh a lê do banco (o CLI
# wazuh-sources); aqui, a do arquivo, com um IP de saída de documentação para as regras do papel de leitura.
wazuh_up() { # <lista de contas AWS>
  check_wazuh_passwords INDEXER_ADMIN_PASSWORD INDEXER_FILEBEAT_PASSWORD WAZUH_API_PASSWORD INDEXER_API_READ_PASSWORD \
    WAZUH_STATS_PASSWORD
  write_env wazuh-security.env "INDEXER_ADMIN_PASSWORD=$INDEXER_ADMIN_PASSWORD" \
    "INDEXER_FILEBEAT_PASSWORD=$INDEXER_FILEBEAT_PASSWORD" "INDEXER_API_READ_PASSWORD=$INDEXER_API_READ_PASSWORD"
  write_env wazuh-manager.env "INDEXER_PASSWORD=$INDEXER_FILEBEAT_PASSWORD" "API_PASSWORD=$WAZUH_API_PASSWORD"
  docker compose --profile setup run --rm certs-init
  docker compose --profile setup run --rm security-init
  docker compose up --detach --wait --wait-timeout 600 wazuh.indexer
  bash "$bundle/scripts/security-admin.sh"
  bash "$bundle/scripts/configure-indexer.sh"
  local generated
  generated=$(render_config "$1" 203.0.113.10/32)
  docker compose up --detach --wait --wait-timeout 900 --force-recreate --no-deps wazuh.manager
  expect "o manager lê a configuração gerada (a conferência do wazuh-apply.sh)" "$generated" "$(effective_hash)"
  bash "$bundle/scripts/init-api-users.sh"
  bash "$bundle/scripts/smoke-test.sh"
}

new_passwords
echo "== Instalação nova"
wazuh_up /dev/null
expect "sem contas, sem módulo aws-s3" 0 "$(manager_file_count '<wodle name="aws-s3">' /var/ossec/etc/ossec.conf)"

echo "== Versão do Wazuh: a da tag da compose, final da 4.14.x, com os pacotes de produção"
# A política (04/12/2026): o nó fica na 4.14.x, só em versão final; nada de RC nem de 5.x (o caminho oficial para a 5.0
# exige os agentes já na 4.14.x). O texto das compose e dos pacotes do agente é conferido em todo CI
# (tests/test_wazuh_version.py); aqui, o que as imagens fixadas trazem. A versão sozinha não separa um RC (o
# 4.14.12-rc1 diz v4.14.12, e o VERSION.json das versões finais diz "rc2"): o que separa é o argumento do build da
# imagem do manager, WAZUH_PACKAGES_SOURCE=production desde a 4.14.10 (antes, o build caía nos pacotes de
# pré-lançamento quando não conseguia conferir a tag no GitHub). O indexer é montado em dois estágios e não guarda o
# argumento: dele, só a versão.
wazuh_tag=$(docker inspect --format '{{.Config.Image}}' "$(container wazuh.manager)")
wazuh_tag=${wazuh_tag#*:}
wazuh_tag=${wazuh_tag%@*}
expect "a tag da compose é uma versão final da 4.14.x" '4\.14\.[0-9]+' "$wazuh_tag"
expect "o manager roda a versão da tag" "v${wazuh_tag//./\\.}" \
  "$(docker exec "$(container wazuh.manager)" /var/ossec/bin/wazuh-control info -v)"
manager_build=$(docker history --no-trunc --format '{{.CreatedBy}}' \
  "$(docker inspect --format '{{.Image}}' "$(container wazuh.manager)")")
expect "a imagem do manager foi construída com os pacotes de produção" 'production' \
  "$(grep -oE 'WAZUH_PACKAGES_SOURCE=[a-z-]+' <<<"$manager_build" | sort -u | cut -d= -f2 | tr '\n' ' ' | sed 's/ $//')"
expect "a imagem do manager foi construída para a versão da tag" "${wazuh_tag//./\\.}" \
  "$(grep -oE 'WAZUH_VERSION=[0-9][0-9a-z.-]*' <<<"$manager_build" | sort -u | cut -d= -f2 | tr '\n' ' ' | sed 's/ $//')"
expect "o indexer roda a versão da tag" "${wazuh_tag//./\\.}" \
  "$(docker exec "$(container wazuh.indexer)" cat /usr/share/wazuh-indexer/VERSION.json |
    grep -oE '"version": *"[^"]+"' | grep -oE '[0-9][0-9a-z.-]*')"

old_admin=$INDEXER_ADMIN_PASSWORD old_filebeat=$INDEXER_FILEBEAT_PASSWORD old_api=$WAZUH_API_PASSWORD
old_api_read=$INDEXER_API_READ_PASSWORD old_stats=$WAZUH_STATS_PASSWORD
new_passwords

echo "== Rotação das cinco senhas, com duas contas AWS"
wazuh_up tests/fixtures/aws-sources.example.json

echo "== Depois da rotação"
indexer_ca=/usr/share/wazuh-indexer/config/certs/root-ca.pem
expect "admin antigo recusado" 401 \
  "$(code_as wazuh.indexer admin "$old_admin" --cacert "$indexer_ca" https://wazuh.indexer:9200/)"
expect "wazuh_filebeat antigo recusado" 401 \
  "$(code_as wazuh.indexer wazuh_filebeat "$old_filebeat" --cacert "$indexer_ca" https://wazuh.indexer:9200/)"
expect "verax_api_read antigo recusado" 401 \
  "$(code_as wazuh.indexer verax_api_read "$old_api_read" --cacert "$indexer_ca" https://wazuh.indexer:9200/)"
# A API do manager com o par do manager, da CA do nó (manager-api-tls.sh): conferida pelo nome wazuh.manager.
manager_api_tls=(--cacert /etc/ssl/verax/root-ca.pem --resolve wazuh.manager:55000:127.0.0.1)
expect "wazuh-wui antigo recusado" 401 \
  "$(code_as wazuh.manager wazuh-wui "$old_api" -X POST "${manager_api_tls[@]}" \
    https://wazuh.manager:55000/security/user/authenticate)"
expect "verax_stats antigo recusado" 401 \
  "$(code_as wazuh.manager verax_stats "$old_stats" -X POST "${manager_api_tls[@]}" \
    https://wazuh.manager:55000/security/user/authenticate)"

echo "== Filebeat do manager: usuário só de escrita, TLS verificado e um alerta de ponta a ponta"
manager=$(container wazuh.manager)
filebeat=$(docker exec "$manager" filebeat test output 2>&1 || true)
expect "filebeat verifica o certificado do indexer" 1 \
  "$(grep -c "server's certificate chain verification is enabled" <<<"$filebeat")"
expect "filebeat autentica no indexer" 1 "$(grep -c 'talk to server... OK' <<<"$filebeat")"
expect "filebeat configurado com o usuário wazuh_filebeat, e não com o admin" "username: 'wazuh_filebeat'" \
  "$(docker exec "$manager" grep -oE "^  username: '[a-z_]+'" /etc/filebeat/filebeat.yml | sed 's/^ *//')"
expect "a senha do admin do indexer não está no ambiente do manager" 0 \
  "$(docker inspect --format '{{json .Config.Env}}' "$manager" | grep -c "$INDEXER_ADMIN_PASSWORD" || true)"
# shellcheck source=SCRIPTDIR/lib-indexer.sh
source "$bundle/scripts/lib-indexer.sh"
match_count() { grep -oE "$1" <<<"$response_body" | head -n 1 || true; }
# Um alerta de nível 5 posto no alerts.json (o que o analysisd grava) tem de aparecer no índice do dia: o caminho
# inteiro do filebeat com o usuário só de escrita (bulk, criação do índice e pipeline). O filebeat só abre a conexão
# com o indexer quando tem o que enviar (um manager sem agentes e com corte no nível 5 pode ficar minutos sem alerta):
# é este alerta que força a conexão, e só depois dele o template existe. O alerta vem como um de contagem (frequency),
# com o previous_output que o analysisd grava (o log dos eventos de base), e tem de chegar ao índice sem ele.
alert_marker="verax-ci-$(date -u +%s)"
alert=$(printf '{"timestamp":"%s","rule":{"level":5,"description":"Verax CI: alerta de teste","id":"999999","frequency":10,"firedtimes":1,"mail":false,"groups":["verax-ci"]},"agent":{"id":"000","name":"wazuh.manager"},"manager":{"name":"wazuh.manager"},"id":"%s.1","decoder":{"name":"json"},"data":{"verax_ci":"%s"},"previous_output":"evento de base verax-ci 1\\nevento de base verax-ci 2","location":"verax-ci"}' \
  "$(date -u +%Y-%m-%dT%H:%M:%S.000+0000)" "$(date -u +%s)" "$alert_marker")
docker exec "$manager" sh -c "printf '%s\n' '$alert' >>/var/ossec/logs/alerts/alerts.json"
for _ in {1..36}; do
  indexer_admin GET "/wazuh-alerts-4.x-*/_count?q=data.verax_ci:$alert_marker" </dev/null
  [[ $(match_count '"count":[0-9]+') == '"count":1' ]] && break
  sleep 5
done
expect "alerta do alerts.json indexado pelo filebeat no índice do dia" '"count":1' "$(match_count '"count":[0-9]+')"
indexer_admin GET "/wazuh-alerts-4.x-*/_search?q=data.verax_ci:$alert_marker&filter_path=hits.hits._source" </dev/null
expect "o alerta indexado é o do teste" 1 "$(grep -c "$alert_marker" <<<"$response_body" || true)"
expect "alerta de contagem indexado sem o previous_output (os eventos de base não são guardados)" 0 \
  "$(grep -c -e previous_output -e 'evento de base verax-ci' <<<"$response_body" || true)"
# O que o filebeat instalou ao conectar, com as permissões do wazuh_filebeat: o template legado do Wazuh. O pipeline de
# ingestão do módulo (o índice do dia vem do `date_index_name` dele) já existia, posto pelo configure-indexer.sh como
# invólucro que tira o previous_output, e o filebeat não o sobrescreve.
indexer_admin GET /_template/wazuh </dev/null
expect "template wazuh instalado pelo filebeat" 200 "$response_code"
indexer_admin GET /_ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline </dev/null
expect "pipeline dos alertas que o filebeat usa existe" 200 "$response_code"
expect "o filebeat manteve o invólucro (cópia do módulo, depois a remoção do previous_output)" 2 \
  "$(grep -oE '"name":"verax-wazuh-alerts-modulo"|"field":"previous_output"' <<<"$response_body" | sort -u | grep -c . || true)"
indexer_admin GET /_ingest/pipeline/verax-wazuh-alerts-modulo </dev/null
expect "cópia do pipeline do módulo wazuh no indexer" 1 "$(grep -c '"date_index_name"' <<<"$response_body" || true)"
# O harvester de inventário do manager (4.14.9) sobe mesmo com o bloco <indexer> desligado e tenta criar um template
# wazuh-states-inventory-* por tipo com a credencial do keystore, a do filebeat: tem de falhar (um aviso por índice a
# cada partida, nada indexado). Se um dia conseguir, o usuário do filebeat ganhou permissão demais.
expect "o harvester do manager não consegue iniciar o conector com o usuário do filebeat" 0 \
  "$(manager_file_count 'IndexerConnector initialized successfully' /var/ossec/logs/ossec.log)"
# Quantas vezes ele tentou é um detalhe da 4.14.9 (uma versão nova pode honrar o <indexer> desligado e nem tentar):
# fica registrado, sem ser exigido. As sentinelas são a de cima e a de baixo: nenhum conector iniciado, nenhum índice.
echo "       tentativas do harvester registradas no log: $(manager_file_count 'IndexerConnector initialization failed' /var/ossec/logs/ossec.log)"
indexer_admin GET '/_cat/indices/wazuh-states-*?h=index' </dev/null
expect "nenhum índice wazuh-states-* criado pelo manager" '' "${response_body//[[:space:]]/}"

echo "== Acesso como a API e o worker (redes wazuh-read e wazuh, nome do serviço e CA do volume público)"
indexer_image=$(docker inspect --format '{{.Config.Image}}' "$(container wazuh.indexer)")
indexer_ip_of() { # <rede>
  docker inspect --format "{{(index .NetworkSettings.Networks \"$1\").IPAddress}}" "$(container wazuh.indexer)"
}
indexer_ip=$(indexer_ip_of "${project}_wazuh-read")
# Um contêiner só na rede da API, com a CA montada onde a API e o worker a leem (INDEXER_CA_FILE do start.sh).
as_app() { # <curl args...>
  printf 'user = "verax_api_read:%s"\n' "$INDEXER_API_READ_PASSWORD" |
    docker run --rm -i --network "${project}_wazuh-read" -v "${project}_certs-public:/etc/verax/wazuh:ro" \
      --entrypoint curl "$indexer_image" -s -K - -o /dev/null -w '%{http_code}' \
      --cacert /etc/verax/wazuh/root-ca.pem "$@" || true
}
expect "pelo nome do serviço, com a CA do volume público" 200 \
  "$(as_app 'https://wazuh.indexer:9200/wazuh-alerts-*/_search?size=0')"
expect "por outro nome, o TLS recusa" 000 \
  "$(as_app --resolve "outro-nome.exemplo.internal:9200:$indexer_ip" https://outro-nome.exemplo.internal:9200/)"
# A API do manager como o worker a chama (tarefa wazuh-usage, PR-V6): da rede `wazuh`, pelo nome wazuh.manager, com a CA
# do volume público e o verax_stats (as credenciais e o token vão pela entrada padrão do curl).
manager_ip=$(docker inspect --format "{{(index .NetworkSettings.Networks \"${project}_wazuh\").IPAddress}}" \
  "$(container wazuh.manager)")
on_network() { # <rede> <curl args...>: o corpo da resposta, do curl num contêiner só nessa rede
  local network=$1
  shift
  docker run --rm -i --network "${project}_$network" -v "${project}_certs-public:/etc/verax/wazuh:ro" \
    --entrypoint curl "$indexer_image" -s -m 10 -K - --cacert /etc/verax/wazuh/root-ca.pem "$@" || true
}
stats_token=$(printf 'user = "verax_stats:%s"\n' "$WAZUH_STATS_PASSWORD" |
  on_network wazuh -X POST 'https://wazuh.manager:55000/security/user/authenticate?raw=true')
expect "worker: o verax_stats entra pelo nome do serviço, com a CA do volume público" 1 \
  "$([[ $stats_token =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] && echo 1 || echo 0)"
expect "worker: lê os contadores do analysisd" '.*"name": ?"wazuh-analysisd".*"bytes": ?\{"received": ?[0-9]+\}.*' \
  "$(printf 'header = "Authorization: Bearer %s"\n' "$stats_token" |
    on_network wazuh 'https://wazuh.manager:55000/manager/daemons/stats?daemons_list=wazuh-analysisd')"
expect "worker: por outro nome, o TLS recusa" 000 \
  "$(printf '' | on_network wazuh -o /dev/null -w '%{http_code}' --resolve "outro-nome.exemplo.internal:55000:$manager_ip" \
    https://outro-nome.exemplo.internal:55000/)"
# A API do Verax Control fica só na `wazuh-read`: dali, o manager não existe (nem pelo nome, nem pelo endereço).
expect "da rede da API, o manager não é alcançado pelo nome" 000 \
  "$(printf '' | on_network wazuh-read -o /dev/null -w '%{http_code}' https://wazuh.manager:55000/)"
expect "da rede da API, o manager não é alcançado pelo endereço" 000 \
  "$(printf '' | on_network wazuh-read -o /dev/null -w '%{http_code}' --resolve "wazuh.manager:55000:$manager_ip" \
    https://wazuh.manager:55000/)"

echo "== Contas AWS (papel de leitura sem chave)"
expect "um bucket por fonte" 4 "$(manager_file_count '<bucket type="(cloudtrail|guardduty|waf)">' /var/ossec/etc/ossec.conf)"
expect "todo bucket só lido (remove_from_bucket no)" 4 \
  "$(manager_file_count '<remove_from_bucket>no</remove_from_bucket>' /var/ossec/etc/ossec.conf)"
expect "nenhuma chave nem papel no ossec.conf" 0 \
  "$(manager_file_count '<(access_key|secret_key|iam_role_arn|external_id)>' /var/ossec/etc/ossec.conf)"
expect "profiles com o papel derivado de cada conta e o token do host" '2 2' \
  "$(manager_file_count '^role_arn = arn:aws:iam::[0-9]{12}:role/verax/verax-control-reader$' /root/.aws/config) $(
    manager_file_count '^web_identity_token_file = /root/.aws/google-id-token$' /root/.aws/config)"
expect "nenhuma chave nem credential_process nos profiles, e nenhum arquivo credentials" '0 ausente' \
  "$(manager_file_count 'credential_process|aws_access_key_id|aws_secret_access_key|external_id' /root/.aws/config) $(
    docker exec "$manager" test -e /root/.aws/credentials && echo presente || echo ausente)"
# O provedor só é montado: a credencial seria buscada na primeira chamada (e, sem o token, nem isso).
expect "o boto3 do manager entra no papel pelo provedor de web identity" assume-role-with-web-identity \
  "$(docker exec "$manager" /var/ossec/framework/python/bin/python3 -c \
    'import boto3; print(boto3.Session(profile_name="verax-111122223333").get_credentials().method)' 2>/dev/null || true)"
expect "profiles só para o root" 'root:700 root:600' \
  "$(docker exec "$manager" stat -c '%U:%a' /root/.aws /root/.aws/config | tr '\n' ' ' | sed 's/ $//')"
expect "profiles no diretório em memória do host, só leitura no manager" '/run/verax/wazuh-aws:false' \
  "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/root/.aws"}}{{.Source}}:{{.RW}}{{end}}{{end}}' "$manager")"
expect "wazuh-modulesd (que lê os profiles) roda como root" root \
  "$(docker exec "$manager" ps -o user= -C wazuh-modulesd | head -n 1 | tr -d ' ')"
# O módulo roda ao subir; sem AWS, cada bucket falha na credencial, mas a análise mostra o profile usado.
for _ in {1..36}; do
  [[ $(manager_file_count 'aws-s3: INFO: Fetching logs finished' /var/ossec/logs/ossec.log) -ge 1 ]] && break
  sleep 5
done
expect "módulo AWS iniciado" '[1-9][0-9]*' "$(manager_file_count 'aws-s3: INFO: Module AWS started' /var/ossec/logs/ossec.log)"
expect "conta A: 3 buckets com o profile dela" 3 \
  "$(manager_file_count 'Executing Bucket Analysis.*Profile: verax-111122223333\)' /var/ossec/logs/ossec.log)"
expect "conta B: 1 bucket com o profile dela" 1 \
  "$(manager_file_count 'Executing Bucket Analysis.*Profile: verax-444455556666\)' /var/ossec/logs/ossec.log)"
# O efeito das regras (correlação só dentro da mesma conta) é testado no scripts/test-rules.sh; aqui, a instalação.
expect "correlações por conta instaladas como no repositório" "$(sha256sum <config/manager/rules/verax_aws_rules.xml | cut -c1-64)" \
  "$(docker exec "$manager" sha256sum /var/ossec/etc/rules/verax_aws_rules.xml | cut -c1-64)"
expect "regras críticas da AWS instaladas como no repositório" \
  "$(sha256sum <config/manager/rules/verax_aws_critical_rules.xml | cut -c1-64)" \
  "$(docker exec "$manager" sha256sum /var/ossec/etc/rules/verax_aws_critical_rules.xml | cut -c1-64)"
expect "correlações dos flow logs da VPC instaladas como no repositório" \
  "$(sha256sum <config/manager/rules/verax_aws_flow_rules.xml | cut -c1-64)" \
  "$(docker exec "$manager" sha256sum /var/ossec/etc/rules/verax_aws_flow_rules.xml | cut -c1-64)"
expect "regras dos logs das aplicações instaladas como no repositório" \
  "$(sha256sum <config/manager/rules/verax_app_rules.xml | cut -c1-64)" \
  "$(docker exec "$manager" sha256sum /var/ossec/etc/rules/verax_app_rules.xml | cut -c1-64)"
expect "regras da injeção barrada pelo WAF instaladas como no repositório" \
  "$(sha256sum <config/manager/rules/verax_aws_waf_rules.xml | cut -c1-64)" \
  "$(docker exec "$manager" sha256sum /var/ossec/etc/rules/verax_aws_waf_rules.xml | cut -c1-64)"
expect "regras do papel de leitura com o IP do nó (as duas do próprio nó e as duas de fora dele)" 4 \
  "$(manager_file_count '203\\.0\\.113\\.10' /var/ossec/etc/rules/verax_reader_rules.xml)"
expect "analysisd carregou as regras" 0 "$(manager_file_count 'Error loading the rules' /var/ossec/logs/ossec.log)"
expect "analysisd rodando como wazuh" wazuh "$(docker exec "$manager" ps -o user= -C wazuh-analysisd | head -n 1 | tr -d ' ')"

echo "== Retenção, sem backup do indexer"
indexer_admin GET /_plugins/_ism/policies/verax-retencao </dev/null
expect "política de retenção apaga com 7 dias" '"min_index_age":"7d"' "$(match_count '"min_index_age":"[^"]*"')"
indexer_admin GET /_plugins/_sm/policies/verax-diario </dev/null
expect "sem política de snapshot" 404 "$response_code"
indexer_admin GET /_snapshot/verax-snapshots </dev/null
expect "sem repositório de snapshots" 404 "$response_code"
test_index=wazuh-alerts-4.x-verax-teste
for n in 1 2 3; do
  indexer_admin PUT "/$test_index/_doc/$n?refresh=true" <<<"{\"rule\":{\"level\":5},\"teste\":$n}"
done
indexer_admin GET "/$test_index/_settings?flat_settings=true" </dev/null
expect "índice de alertas com 1 shard" '"index.number_of_shards":"1"' "$(match_count '"index.number_of_shards":"[^"]*"')"
expect "índice de alertas sem réplica" '"index.number_of_replicas":"0"' \
  "$(match_count '"index.number_of_replicas":"[^"]*"')"
# O ISM liga o índice à política de forma assíncrona, logo depois da criação: espera até 2 minutos.
for _ in {1..24}; do
  indexer_admin GET "/_plugins/_ism/explain/$test_index" </dev/null
  [[ -n $(match_count '"policy_id":"verax-retencao"') ]] && break
  sleep 5
done
expect "índice novo de alertas segue a retenção" '"policy_id":"verax-retencao"' "$(match_count '"policy_id":"[^"]*"')"
# Um nó de antes (04/12/2026) tinha o repositório em disco, o snapshot diário e a política de 30 dias: a versão nova
# apaga os snapshots, a política e o registro do repositório, e a retenção cai para 7 dias.
indexer_admin PUT /_snapshot/verax-snapshots <<<'{"type":"fs","settings":{"location":"/mnt/snapshots","compress":true}}'
expect "nó de antes: repositório registrado" 200 "$response_code"
indexer_admin PUT '/_snapshot/verax-snapshots/antigo?wait_for_completion=true' \
  <<<"{\"indices\":\"$test_index\",\"include_global_state\":false}"
expect "nó de antes: snapshot com alertas" 200 "$response_code"
indexer_admin POST /_plugins/_sm/policies/verax-diario <<<'{"description":"nó de antes","creation":{"schedule":{"cron":{"expression":"0 2 * * *","timezone":"America/Sao_Paulo"}}},"deletion":{"schedule":{"cron":{"expression":"30 4 * * *","timezone":"America/Sao_Paulo"}},"condition":{"max_age":"7d","min_count":3}},"snapshot_config":{"repository":"verax-snapshots","indices":"wazuh-*"}}'
expect "nó de antes: política de snapshot" 201 "$response_code"
if ALERT_RETENTION_DAYS=30 bash "$bundle/scripts/configure-indexer.sh" >/dev/null 2>&1; then
  retention_refused=0
else
  retention_refused=1
fi
expect "retenção acima de 7 dias recusada" 1 "$retention_refused"
bash "$bundle/scripts/configure-indexer.sh" >/dev/null
indexer_admin GET /_plugins/_sm/policies/verax-diario </dev/null
expect "política de snapshot antiga apagada" 404 "$response_code"
indexer_admin GET /_snapshot/verax-snapshots </dev/null
expect "repositório de snapshots antigo apagado" 404 "$response_code"
expect "nenhum arquivo de snapshot com alerta no volume" 0 \
  "$(docker exec "$(container wazuh.indexer)" find /mnt/snapshots -path '*/indices/*' -type f | wc -l)"
bash "$bundle/scripts/configure-indexer.sh" >/dev/null
indexer_admin GET /_snapshot/verax-snapshots </dev/null
expect "configuração do indexer idempotente, ainda sem snapshot" 404 "$response_code"
indexer_admin DELETE "/$test_index" </dev/null
expect "índice de teste apagado" 200 "$response_code"

echo "== Certificados"
# Pelo serviço certs-init, que monta os três volumes em /out (mesma imagem da compose).
volume_files() {
  # shellcheck disable=SC2016 # expandido pelo sh do contêiner
  docker compose --profile setup run --rm --no-deps -T --entrypoint sh certs-init \
    -c 'cd "/out/$1" && for f in *; do printf "%s:%s:%s " "$f" "$(stat -c %u "$f")" "$(stat -c %a "$f")"; done' \
    sh "$1"
}
expect "indexer: só as próprias chaves" \
  'admin-key.pem:1000:400 admin.pem:1000:400 root-ca.pem:1000:400 wazuh.indexer-key.pem:1000:400 wazuh.indexer.pem:1000:400 ' \
  "$(volume_files indexer)"
expect "manager: só as próprias chaves" \
  'root-ca.pem:999:400 wazuh.manager-key.pem:999:400 wazuh.manager.pem:999:400 ' "$(volume_files manager)"
expect "público: só o certificado da CA" 'root-ca.pem:0:444 ' "$(volume_files public)"

echo "== Perfil do nó"
indexer=$(container wazuh.indexer)
host_config() { docker inspect --format "{{.HostConfig.$1}}" "$2"; }
networks_of() { docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$1"; }
expect "indexer: 3 GiB de memória e 1,5 CPU" '3221225472 1500000000' \
  "$(host_config Memory "$indexer") $(host_config NanoCpus "$indexer")"
expect "manager: 1,5 GiB de memória e 1 CPU" '1610612736 1000000000' \
  "$(host_config Memory "$manager") $(host_config NanoCpus "$manager")"
expect "indexer: nenhuma capability" '\[ALL\] \[\]' "$(host_config CapDrop "$indexer") $(host_config CapAdd "$indexer")"
# O Docker guarda as capabilities acrescentadas no formato dele (prefixo CAP_, em ordem alfabética): a comparação
# normaliza o nome e a ordem.
caps_added() { docker inspect --format '{{range .HostConfig.CapAdd}}{{.}}{{"\n"}}{{end}}' "$1" | sed -e 's/^CAP_//' -e '/^$/d' | sort | tr '\n' ' '; }
expect "manager: todas as capabilities retiradas" '\[ALL\]' "$(host_config CapDrop "$manager")"
expect "manager: só as capabilities do init" 'CHOWN DAC_OVERRIDE FOWNER KILL SETGID SETUID SYS_CHROOT ' "$(caps_added "$manager")"
for service in wazuh.indexer wazuh.manager; do
  id=$(container "$service")
  expect "$service: limite de processos, sem ganho de privilégio e log local" '1024 \[no-new-privileges:true\] local' \
    "$(host_config PidsLimit "$id") $(host_config SecurityOpt "$id") $(host_config LogConfig.Type "$id")"
  expect "$service: 60 s para parar antes do SIGKILL" 60 "$(docker inspect --format '{{.Config.StopTimeout}}' "$id")"
  # Para calibrar os limites no ensaio: o uso agora, sem carga.
  docker stats --no-stream --format "       uso de $service: {{.MemUsage}}, CPU {{.CPUPerc}}, {{.PIDs}} processos" "$id"
done
indexer_admin GET '/_nodes/_local/process?filter_path=nodes.*.process.mlockall' </dev/null
expect "indexer com o heap travado na memória" '"mlockall":true' "$(match_count '"mlockall":(true|false)')"
expect "indexer só nas redes internas (manager de um lado, API e worker do outro)" \
  "${project}_wazuh ${project}_wazuh-read " "$(networks_of "$indexer")"
for network in wazuh wazuh-read; do
  expect "rede $network sem saída" true "$(docker network inspect --format '{{.Internal}}' "${project}_$network")"
done
expect "indexer sem rota para fora" 0 "$(docker exec "$indexer" awk '$2 == "00000000"' /proc/net/route | wc -l)"
expect "manager nas redes interna e de saída, fora da rede do banco e da rede da API" \
  "${project}_wazuh ${project}_wazuh-egress " "$(networks_of "$manager")"
# O manager não chega à rede da API (wazuh-read): o Docker isola uma rede bridge da outra, e o único caminho dele
# para fora é a wazuh-egress. Sem isso, um manager comprometido falaria com a API por dentro, fora do Cloudflare.
expect "manager não alcança a rede da API (indexer pelo endereço da wazuh-read)" 000 \
  "$(docker exec "$manager" curl -s -m 3 -o /dev/null -w '%{http_code}' -k "https://$indexer_ip:9200/" || true)"
expect "manager alcança o indexer pela rede dele (wazuh)" 401 \
  "$(docker exec "$manager" curl -s -m 3 -o /dev/null -w '%{http_code}' -k "https://$(indexer_ip_of "${project}_wazuh"):9200/" || true)"
expect "só alertas de nível 5 para cima no indexer" 1 \
  "$(manager_file_count '<log_alert_level>5</log_alert_level>' /var/ossec/etc/ossec.conf)"
expect "sem alerts.log em texto" 1 "$(manager_file_count '<alerts_log>no</alerts_log>' /var/ossec/etc/ossec.conf)"
# Sem agentes: o remoted escuta só no loopback (sem o bloco <remote>, o wazuh-control não sobe nenhum daemon) e o authd
# não sobe. Fora do loopback, só a API do manager (55000, em IPv4 e IPv6), na rede interna. Os sockets em escuta
# (estado 0A) vêm de /proc/net/tcp e tcp6, com o endereço em hexadecimal: 127.x.x.x termina em 7F (também o
# 127.0.0.11 do DNS interno do Docker e o IPv4 mapeado em IPv6), e ::1 é 00...01000000.
listening=$(docker exec "$manager" sh -c "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null" | awk '$4 == "0A" { print $2 }' | sort -u)
expect "remoted só no loopback (127.0.0.1:1514)" 1 "$(grep -c '^0100007F:05EA$' <<<"$listening" || true)"
expect "fora do loopback, o manager só escuta a API (55000)" D6D8 \
  "$(awk -F: '$1 !~ /7F$/ && $1 != "00000000000000000000000001000000" { print $2 }' <<<"$listening" | sort -u | tr '\n' ' ' | sed 's/ $//')"
# Sem cópia de log bruto (04/12/2026): o firewall.log desligado pelo gerador, e um evento que não virou alerta não fica em
# disco nenhum do manager. O evento de firewall (iptables do kernel, sem regra de nível 5) e, de controle, uma falha de
# login no sshd (regra de nível 5) entram pela fila do analysisd, como o logcollector os entregaria. Só o segundo aparece,
# e só no alerts.json.
expect "firewall.log desligado (analysisd.log_fw=0)" 1 \
  "$(manager_file_count '^analysisd.log_fw=0$' /var/ossec/etc/local_internal_options.conf)"
docker exec "$manager" /var/ossec/framework/python/bin/python3 -c '
import socket
queue = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
queue.connect("/var/ossec/queue/sockets/queue")
queue.send(b"1:/var/log/kern.log:Dec  4 17:50:01 srv1 kernel: [123456.789012] IN=eth0 OUT= SRC=198.51.100.77 DST=203.0.113.5 LEN=60 PROTO=TCP SPT=40009 DPT=22 SYN URGP=0")
queue.send(b"1:/var/log/auth.log:Dec  4 17:50:02 srv1 sshd[1234]: Failed password for root from 198.51.100.78 port 40010 ssh2")'
for _ in {1..12}; do
  [[ $(manager_file_count '198\.51\.100\.78' /var/ossec/logs/alerts/alerts.json) -ge 1 ]] && break
  sleep 5
done
expect "o evento com alerta chega ao alerts.json (controle)" 1 \
  "$(manager_file_count '198\.51\.100\.78' /var/ossec/logs/alerts/alerts.json)"
expect "o evento sem alerta não fica em disco nenhum do manager" '' \
  "$(docker exec "$manager" grep -rl '198\.51\.100\.77' /var/ossec/logs /var/ossec/queue /var/ossec/stats 2>/dev/null || true)"
expect "archives.log e firewall.log vazios" '0 0' \
  "$(docker exec "$manager" stat -c %s /var/ossec/logs/archives/archives.log /var/ossec/logs/firewall/firewall.log | tr '\n' ' ' | sed 's/ $//')"
# Limpeza dos arquivos antigos (o script do timer do nó): em alerts, só os .gz e .sum com mais de 3 dias saem; em
# archives e firewall, tudo o que não é o arquivo do dia sai, e o do dia com eventos é esvaziado (o mesmo inode).
# shellcheck disable=SC2016 # expandido pelo sh do contêiner
docker exec "$manager" sh -c 'd=/var/ossec/logs/alerts/1999/Jan && mkdir -p "$d" &&
  touch -d "4 days ago" "$d/ossec-alerts-01.json.gz" "$d/ossec-alerts-01.json.sum" "$d/ossec-alerts-01.json" &&
  touch -d "2 days ago" "$d/ossec-alerts-03.json.gz" &&
  a=/var/ossec/logs/archives/1999/Jan && mkdir -p "$a" && echo evento-bruto | gzip >"$a/ossec-archive-02.log.gz" &&
  touch "$a/ossec-archive-02.log.sum" && f=/var/ossec/logs/firewall/1999/Jan && mkdir -p "$f" &&
  touch "$f/ossec-firewall-03.log.gz" && echo "linha de firewall" >>/var/ossec/logs/firewall/firewall.log'
bash ../node/bin/wazuh-alerts-cleanup.sh
expect "alertas compactados com mais de 3 dias apagados; os outros ficam" 'ossec-alerts-01.json ossec-alerts-03.json.gz ' \
  "$(docker exec "$manager" sh -c 'cd /var/ossec/logs/alerts/1999/Jan && ls | tr "\n" " "')"
expect "archives e firewall sem nada fora do arquivo do dia" '' \
  "$(docker exec "$manager" find /var/ossec/logs/archives /var/ossec/logs/firewall -path '*/1999*')"
expect "firewall.log do dia esvaziado" '0 0' "$(docker exec "$manager" sh -c 'stat -c %s /var/ossec/logs/firewall/firewall.log
  stat -c %s "$(find /var/ossec/logs/firewall -mindepth 2 -samefile /var/ossec/logs/firewall/firewall.log)"' | tr '\n' ' ' | sed 's/ $//')"

echo "== Configuração nova com o manager no ar e o multigroups vazio (o defeito de 04/12/2026)"
# A troca que o wazuh-apply.sh faz quando uma fonte muda depois da instalação, sem mudar senha nenhuma: a lista vazia e
# outro IP de saída mudam o ossec.conf e as regras do papel de leitura.
expect "nó sem agentes: o volume var/multigroups vazio" 0 \
  "$(docker exec "$manager" find /var/ossec/var/multigroups -mindepth 1 | wc -l)"
changed=$(render_config /dev/null 198.51.100.20/32)
expect "a conferência vê que o manager ainda lê a configuração de antes" diferente \
  "$([[ $(effective_hash) == "$changed" ]] && echo igual || echo diferente)"
# O reinício do mesmo contêiner (o que o wazuh-apply.sh fazia até 04/12/2026) é um detalhe da imagem: fica registrado,
# sem ser exigido. Na 4.14.9 e na 4.14.11 (o mesmo 0-wazuh-init), ele sai com 1 antes de copiar /wazuh-config-mount.
docker compose restart wazuh.manager >/dev/null
if ! wait_manager; then echo "       o manager não ficou saudável depois do reinício do mesmo contêiner"; fi
if [[ $(effective_hash) == "$changed" ]]; then
  echo "       reinício do mesmo contêiner: a configuração chegou ao manager (a imagem passou a copiar no reinício)"
else
  echo "       reinício do mesmo contêiner: a configuração NÃO chegou ao manager ($(docker logs "$manager" 2>&1 |
    grep -c '0-wazuh-init: exited 1' || true) saída(s) do 0-wazuh-init com erro no log)"
fi
# A troca do wazuh-apply.sh e do wazuh-up: um contêiner novo só do manager.
docker compose up --detach --wait --wait-timeout 900 --force-recreate --no-deps wazuh.manager
manager=$(container wazuh.manager)
expect "contêiner novo: o manager lê a configuração gerada" "$changed" "$(effective_hash)"
expect "  sem o módulo aws-s3 (a lista vazia) no ossec.conf que ele lê" 0 \
  "$(manager_file_count '<wodle name="aws-s3">' /var/ossec/etc/ossec.conf)"
expect "  as regras do papel de leitura com o IP novo" 4 \
  "$(manager_file_count '198\\.51\\.100\\.20' /var/ossec/etc/rules/verax_reader_rules.xml)"
expect "  o indexer ficou como estava (--no-deps)" "$indexer" "$(container wazuh.indexer)"
# A recuperação do wazuh-apply.sh, que não depende do init: a cópia que ele faria, de dentro do manager, e o reinício do
# mesmo contêiner. Volta a configuração da rotação, que a atualização abaixo usa.
restored=$(render_config tests/fixtures/aws-sources.example.json 203.0.113.10/32)
docker compose exec -T wazuh.manager cp -r /wazuh-config-mount/etc /var/ossec/ </dev/null
docker compose restart wazuh.manager >/dev/null
expect "recuperação: o manager saudável depois do reinício" 0 "$(wait_manager && echo 0 || echo 1)"
expect "recuperação: a cópia de dentro do manager e o reinício do mesmo contêiner" "$restored" "$(effective_hash)"
expect "  um bucket por fonte de novo" 4 \
  "$(manager_file_count '<bucket type="(cloudtrail|guardduty|waf)">' /var/ossec/etc/ossec.conf)"
expect "  o ossec.conf com o dono e o modo da imagem" 'root:wazuh:660' \
  "$(docker exec "$manager" stat -c '%U:%G:%a' /var/ossec/etc/ossec.conf)"
expect "  analysisd carregou as regras" 0 "$(manager_file_count 'Error loading the rules' /var/ossec/logs/ossec.log)"

echo "== Atualização do manager ($UPGRADE_FROM → a versão da compose), com os mesmos volumes"
current_image=$(docker inspect --format '{{.Config.Image}}' "$manager")
old_version=${UPGRADE_FROM#*:}
old_version=v${old_version%@*}
new_version=$(docker run --rm --entrypoint /var/ossec/bin/wazuh-control "$current_image" info -v)
# Um manager instalado do zero na versão anterior: volumes novos, criados por ela.
docker compose rm --stop --force wazuh.manager >/dev/null
for volume in manager-api-configuration manager-etc manager-logs manager-queue manager-var-multigroups \
  manager-integrations manager-active-response manager-agentless manager-wodles filebeat-etc filebeat-var; do
  docker volume rm "${project}_$volume" >/dev/null
done
printf 'services:\n  wazuh.manager:\n    image: %s\n' "$UPGRADE_FROM" >"$stage/upgrade-from.yaml"
COMPOSE_FILE=$COMPOSE_FILE:$stage/upgrade-from.yaml docker compose up --detach --wait --wait-timeout 900 wazuh.manager
expect "manager na versão anterior" "$old_version" "$(docker exec "$(container wazuh.manager)" /var/ossec/bin/wazuh-control info -v)"
docker exec "$(container wazuh.manager)" sh -c 'echo marcador >/var/ossec/wodles/aws/verax-ci-marcador.db'
# A atualização como no nó: a compose com a imagem nova, os mesmos volumes.
docker compose up --detach --wait --wait-timeout 900 wazuh.manager
manager=$(container wazuh.manager)
expect "manager atualizado" "$new_version" "$(docker exec "$manager" /var/ossec/bin/wazuh-control info -v)"
expect "marcador do módulo da AWS mantido no volume" marcador \
  "$(docker exec "$manager" cat /var/ossec/wodles/aws/verax-ci-marcador.db)"
# Os volumes persistentes que guardam código da imagem (permanent_data.env dela): wodles, integrations,
# active-response/bin e agentless. Para cada um, o que a imagem traz: a base (copiada na primeira partida) e a lista
# que o init copia a cada partida, que vale por cima. Cada arquivo tem de estar no volume igual ao da imagem; os que
# sobram da versão anterior não importam, e os arquivos de estado (os bancos *.db dos wodles) são do volume.
files_of_image() { # <imagem> <diretório sob /var/ossec>
  # shellcheck disable=SC2016 # expandido pelo sh do contêiner
  docker run --rm --entrypoint sh "$1" -c 'for base in permanent exclusion; do
      dir="/var/ossec/data_tmp/$base/var/ossec/$1"
      [ -d "$dir" ] && cd "$dir" && find . -type f ! -path "*/__pycache__/*" -exec sha256sum {} +
    done; true' sh "$2" |
    awk '{ hash[$2] = $1 } END { for (file in hash) print hash[file], file }' | sort
}
for dir in wodles integrations active-response/bin agentless; do
  expected=$(files_of_image "$current_image" "$dir")
  # shellcheck disable=SC2016 # expandido pelo sh do contêiner
  installed=$(docker exec "$manager" sh -c \
    'cd "/var/ossec/$1" && find . -type f ! -name "*.db" ! -path "*/__pycache__/*" -exec sha256sum {} +' sh "$dir" |
    awk '{ print $1, $2 }' | sort)
  hidden=$(comm -23 <(echo "$expected") <(echo "$installed"))
  expect "$dir: código igual ao da imagem nova (nada escondido pelo volume)" 0 "$(grep -c . <<<"$hidden" || true)"
  if [[ -n $hidden ]]; then
    while read -r line; do echo "       diferente ou ausente no volume: $line"; done <<<"$hidden"
  fi
  # Sem nenhum arquivo diferente entre as duas versões, o teste acima não prova nada: fica registrado.
  changed=$(comm -23 <(echo "$expected") <(files_of_image "$UPGRADE_FROM" "$dir") | grep -c . || true)
  echo "       $dir: $changed arquivo(s) mudaram de $old_version para $new_version"
done

if ((failures > 0)); then
  echo "$failures verificação(ões) falharam." >&2
  exit 1
fi
echo "Teste de ponta a ponta do Wazuh do nó passou."
