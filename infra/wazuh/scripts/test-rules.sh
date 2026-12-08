#!/usr/bin/env bash
# Testa as regras locais da AWS no wazuh-logtest de um manager avulso, sem indexer e sem rede, na mesma imagem da
# compose. Usado no CI (iac.yml) e localmente; precisa só de Docker. Os arquivos entram no contêiner por `docker cp`.
#
# Correlações por conta (config/manager/rules/verax_aws_rules.xml). Um Wazuh atende todos os clientes, então eventos
# de contas diferentes não podem somar numa correlação:
# 1. logins com falha (80255), objetos apagados (80252) e bloqueios do WAF (80443) divididos entre duas contas não
#    disparam a correlação; completando o limite numa conta só, ela dispara com a conta certa;
# 2. a correlação genérica de falhas de autenticação (40111) não pega eventos da AWS;
# 3. guarda de versão: toda regra de frequência dos arquivos da AWS do Wazuh está tratada aqui ou é de uma fonte que
#    a Verax não coleta. Uma versão nova com outra correlação derruba o teste até ela ser avaliada.
#
# Flow logs da VPC (onboarding self-service; o tipo `vpcflow` do módulo e as correlações de
# config/manager/rules/verax_aws_flow_rules.xml, 100400 e 100401):
# 3a. cada registro chega com `aws.source: vpc` (é por ele que o sync dos alertas reconhece a fonte) e casa com a
#     regra do Wazuh da ação dele (80401 no aceito, 80402 no rejeitado), as duas abaixo do corte dos alertas do nó
#     (`log_alert_level` do ossec.conf): um registro sozinho nunca vira alerta. Uma versão nova que mude isso derruba
#     o teste;
# 3b. varredura (100400): 39 registros rejeitados do mesmo endereço não alertam; o 40º alerta uma vez, no nível 8, com
#     o MITRE T1046, a conta e o endereço; a rajada que continua dentro do ignore (60 s) não alerta de novo; o tráfego
#     aceito nunca conta; registros de dois endereços ou de duas contas não somam;
# 3c. insistência em porta de administração remota (100401): 14 registros rejeitados do mesmo endereço para a porta 22
#     (ou 3389) do mesmo destino não alertam; o 15º alerta uma vez, no nível 10, com o MITRE T1110; dentro do ignore,
#     nada; a passada pela porta 22 de vários destinos, as duas portas misturadas, outra porta, o tráfego aceito e duas
#     contas não somam; os registros da insistência não somam para a varredura;
# 3d. guarda dos limites: os números das duas regras (nível, quantidade, janela e ignore) são os documentados, a faixa
#     é a 100400 a 100499 e a mãe é só a 80402 (o registro rejeitado).
#
# Papel de leitura (verax_reader_rules.xml, que o render-manager-config.py gera do modelo com o IP de saída do nó; fase
# 2, PR-V4'), com os eventos como o módulo aws-s3 os entrega:
# 4. a leitura do próprio nó e a entrada dele no papel, vindas do IP do nó: nível 0 (100200 e 100201), também quando o
#    evento desce pela cadeia de erro do Wazuh (80202, 80203, 80250); uma escrita da própria sessão não é silenciada;
# 5. a mesma sessão ou a entrada no papel de outro IP: nível 12 com MITRE T1078.004 (100202 e 100203), também acima da
#    regra de alteração do papel; uma chamada que um serviço da AWS faz em nome da sessão (origem sem IP) não;
#    numa troca de máquina, o IP anterior do nó (NODE_PREVIOUS_EGRESS_IPS, no prazo) ainda conta como do nó;
# 6. alterar o papel ou as políticas da pilha: nível 5 (100204 e 100205); outro papel ou outra política, não;
# 7. sem o IP do nó, só as regras de alteração (nenhuma leitura do nó vira nível 12);
# 8. guarda de versão: as mães das regras do papel são a cadeia do CloudTrail do Wazuh, nem mais nem menos.
#
# Regras críticas da AWS (verax_aws_critical_rules.xml, 100300 a 100324 da fase 2, PR-V7, e 100325 a 100350 do consenso
# de mercado, 07/12/2026), com os eventos no formato do json.dumps do módulo:
# 9. cada regra, com o caso que casa e os que não casam (outro valor, a tentativa negada, outro serviço com o mesmo
#    nome de evento), o nível e o MITRE; a regra de nível mais alto vale sobre a genérica (root) e sobre a do papel;
# 10. grupo de segurança: as portas de administração e de banco, cada uma com os vizinhos e uma faixa que a inclui;
# 11. o papel de leitura do nó não gera ruído: as leituras dele seguem no nível 0 (100200), e a escrita dele que de
#     fato aconteça não é silenciada;
# 12. guarda de versão: as regras críticas são filhas da mesma cadeia das do papel ou de outra regra crítica, e nenhum
#     padrão passa do tamanho que o XML do Wazuh aceita;
# 12a. contagens do consenso (100342, 100344 e 100350): abaixo do limite só a base, no nível 3 (abaixo do corte do
#     nó); no limite, o alerta, com a contagem recomeçando depois dele; conta ou identidade diferentes não somam; o
#     mesmo segredo lido em laço não conta, mas 2 segredos bastam (9 leituras de um e 1 de outro alertam: o
#     different_field não conta segredos distintos); carga de trabalho (papel de instância), sessão de console do
#     usuário no Bedrock, chamada negada e chamada de um serviço da AWS em nome de alguém ficam de fora, e a credencial
#     temporária tirada da chave (GetSessionToken) e o usuário federado contam no Bedrock; e a guarda dos números
#     (nível, quantidade, janela, mães, campos de agrupamento e o nível das bases).
#
# Logs das aplicações lidos do CloudWatch Logs (verax_app_rules.xml, 100500 a 100509), com a linha crua e o `location`
# `Wazuh-AWS`, como o serviço `cloudwatchlogs` do módulo a entrega:
# 13. erro de sintaxe SQL (100500) e coluna desconhecida (100501): nível 12, T1190, em JSON e em texto, de cada banco;
#     as linhas parecidas (JSON inválido, conexão recusada, a palavra "error" solta) e a mesma linha vinda de outro
#     `location` não casam; o ignore de 60 s deixa um alerta por minuto; a rejeição não tratada sozinha (100502) fica
#     abaixo do corte, e a quinta em 10 min vira a rajada (100503, nível 10, com ignore de 10 min); o Redis sem memória
#     (100504) é nível 10.
#
# Injeção barrada pelo WAF (verax_aws_waf_rules.xml, 100510 a 100519), com os campos como o módulo os entrega:
# 14. o bloqueio por uma regra de injeção de SQL ou de XSS de grupo da AWS (100510) ou do próprio cliente (100511) é
#     nível 8, T1190; outro bloqueio, a injeção só contada (fora da regra que barrou) e a liberada não; o quinto em
#     10 min da mesma Web ACL e do mesmo IP é nível 12 (100512); IPs ou contas diferentes não somam; o bloqueio de
#     injeção não soma para a rajada genérica (80443).
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=$(grep -m1 -oE 'wazuh/wazuh-manager:[^[:space:]]+' docker-compose.yml)
NAME="verax-rules-test-$$"
RENDER="verax-rules-render-$$"
ACCOUNT_A=111122223333
ACCOUNT_B=444455556666
ATTACKER_IP=203.0.113.50
# IPs de saída do nó (RFC 5737), como o NODE_EGRESS_IPS do node.conf.
NODE_IP=203.0.113.10
NODE_IP_2=198.51.100.20
# O IP de saída anterior do nó numa troca de máquina (NODE_PREVIOUS_EGRESS_IPS), no prazo: o último dia é depois de amanhã.
OLD_NODE_IP=192.0.2.44
OLD_NODE_UNTIL=$(date -u -d '+2 days' +%Y-%m-%d)

# Correlações dos arquivos da AWS do Wazuh e o motivo de cada uma estar resolvida.
declare -A KNOWN_FREQUENCY_RULES=(
  [80252]="separada por conta em verax_aws_rules.xml"
  [80255]="separada por conta em verax_aws_rules.xml"
  [80443]="separada por Web ACL em verax_aws_rules.xml"
  [80369]="logs de acesso do S3: fonte não coletada (render-manager-config.py)"
  [80371]="logs de acesso do S3: fonte não coletada (render-manager-config.py)"
  [99021]="Amazon Security Lake: fonte não coletada"
  [99027]="Amazon Security Lake: fonte não coletada"
)
AWS_RULE_FILES=(0350-amazon_rules.xml 0990-amazon-security-lake_rules.xml 0998-aws-security-hub-rules.xml)

failures=0
expect() { # <descrição> <esperado> <obtido>
  if [[ $2 == "$3" ]]; then
    printf 'ok     %s\n' "$1"
  else
    printf 'FALHA  %s\n       esperado: %s\n       obtido:   %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

work=$(mktemp -d)
cleanup() {
  docker rm -f "$NAME" "$RENDER" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# --- eventos como o módulo aws-s3 os entrega ao analysisd ---

login_failure() { # <conta>
  printf '{"integration":"aws","aws":{"log_info":{"aws_account_alias":"","log_file":"AWSLogs/%s/CloudTrail/sa-east-1/2026/11/01/t.json.gz","s3bucket":"trilha-%s"},"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"%s","userName":"usuario"},"eventTime":"2026-11-01T10:00:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"%s","responseElements":{"ConsoleLogin":"Failure"},"eventType":"AwsConsoleSignIn","recipientAccountId":"%s","source":"cloudtrail","aws_account_id":"%s"}}\n' \
    "$1" "$1" "$1" "$ATTACKER_IP" "$1" "$1"
}

delete_objects() { # <conta>
  printf '{"integration":"aws","aws":{"log_info":{"aws_account_alias":"","log_file":"AWSLogs/%s/CloudTrail/sa-east-1/2026/11/01/t.json.gz","s3bucket":"trilha-%s"},"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"%s","userName":"usuario"},"eventTime":"2026-11-01T10:00:00Z","eventSource":"s3.amazonaws.com","eventName":"DeleteObjects","awsRegion":"sa-east-1","sourceIPAddress":"%s","requestParameters":{"bucketName":"dados-%s"},"eventType":"AwsApiCall","recipientAccountId":"%s","source":"cloudtrail","aws_account_id":"%s"}}\n' \
    "$1" "$1" "$1" "$ATTACKER_IP" "$1" "$1" "$1"
}

waf_block() { # <conta>
  printf '{"integration":"aws","aws":{"log_info":{"aws_account_alias":"","log_file":"waf/2026/11/01/w.gz","s3bucket":"aws-waf-logs-%s"},"timestamp":1793527200000,"formatVersion":1,"webaclId":"arn:aws:wafv2:sa-east-1:%s:regional/webacl/painel/0000","terminatingRuleId":"AWS-AWSManagedRulesCommonRuleSet","terminatingRuleType":"MANAGED_RULE_GROUP","action":"BLOCK","httpSourceName":"ALB","httpRequest":{"clientIp":"%s","country":"BR","headers":{"Host":"app.exemplo"},"uri":"/login","args":"","httpVersion":"HTTP/1.1","httpMethod":"POST","requestId":"1-0000"},"source":"waf"}}\n' \
    "$1" "$1" "$ATTACKER_IP"
}

# Um registro dos flow logs, como o tipo vpcflow do módulo o entrega: os 14 campos do formato padrão (o início e o fim já
# em ISO 8601), `source: vpc` e a conta da pasta lida.
vpc_flow() { # <conta> <ACCEPT|REJECT> [origem] [destino] [porta de destino] [porta de origem]
  printf '{"integration":"aws","aws":{"log_info":{"aws_account_alias":"","log_file":"AWSLogs/%s/vpcflowlogs/sa-east-1/2026/11/01/f.log.gz","s3bucket":"fluxo-%s"},"version":"2","account_id":"%s","interface_id":"eni-0123456789abcdef0","srcaddr":"%s","dstaddr":"%s","srcport":"%s","dstport":"%s","protocol":"6","packets":"1","bytes":"40","start":"2026-11-01T10:00:00Z","end":"2026-11-01T10:01:00Z","action":"%s","log_status":"OK","source":"vpc","aws_account_id":"%s"}}\n' \
    "$1" "$1" "$1" "${3:-$ATTACKER_IP}" "${4:-10.0.0.10}" "${6:-44321}" "${5:-443}" "$2" "$1"
}

# <n> registros, cada um de uma conexão (a porta de origem muda de um para o outro); o resto como no vpc_flow.
flows() { # <n> <conta> <ACCEPT|REJECT> [origem] [destino] [porta de destino]
  local i
  for ((i = 0; i < $1; i++)); do vpc_flow "$2" "$3" "${4:-}" "${5:-}" "${6:-}" $((40000 + i)); done
}

repeat() { # <n> <gerador> <conta>
  local i
  for ((i = 0; i < $1; i++)); do "$2" "$3"; done
}

# Cada execução do wazuh-logtest é uma sessão própria: as correlações valem só dentro dela. Imprime, por evento,
# "<regra> <conta>" (a conta vem de aws.aws_account_id ou do ARN da Web ACL).
logtest() {
  docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest 2>&1 | awk '
    function flush() { if (rule != "") print rule, account; rule = ""; account = "-" }
    /\*\*Phase 1:/ { flush() }
    /^[[:space:]]+aws\.aws_account_id: / { account = $2 }
    /^[[:space:]]+aws\.webaclId: / { split($2, arn, ":"); account = arn[5] }
    /^[[:space:]]+id: / { rule = $2 }
    END { flush() }' | tr -d "'"
}

fired() { # <regra> <saída do logtest>: contas em que a regra disparou, em ordem
  awk -v rule="$1" '$1 == rule { print $2 }' <<<"$2" | paste -sd' ' -
}

# As regras como o gerador as escreve para o manager, com o IP de saída do nó dado (vazio: sem a variável no node.conf).
mkdir -p "$work/render-in/verax"
cp scripts/render-manager-config.py config/manager/ossec.conf "$work/render-in/verax/"
cp -R config/manager/rules "$work/render-in/verax/"
render_rules() { # <VERAX_NODE_EGRESS_IPS> <pasta de saída> [<VERAX_NODE_PREVIOUS_EGRESS_IPS>]
  docker rm -f "$RENDER" >/dev/null 2>&1 || true
  docker create --name "$RENDER" -i --network none -e "VERAX_NODE_EGRESS_IPS=$1" \
    -e "VERAX_NODE_PREVIOUS_EGRESS_IPS=${3:-}" \
    --entrypoint /var/ossec/framework/python/bin/python3 "$IMAGE" \
    /verax/render-manager-config.py /verax/ossec.conf /out/config /out/aws /verax/rules >/dev/null
  docker cp "$work/render-in/verax" "$RENDER:/verax"
  echo '[]' | docker start -ai "$RENDER" >/dev/null
  docker cp "$RENDER:/out/config/etc/rules" "$2"
}
render_rules "$NODE_IP/32,$NODE_IP_2/32" "$work/rules" "$OLD_NODE_IP/32@$OLD_NODE_UNTIL"
render_rules '' "$work/rules-sem-ip"

echo "== Manager avulso ($IMAGE)"
docker create --name "$NAME" --network none "$IMAGE" >/dev/null
# Todas as regras locais, como o gerador as instala.
for rules_file in "$work"/rules/*.xml; do
  docker cp "$rules_file" "$NAME:/var/ossec/etc/rules/${rules_file##*/}"
done
docker start "$NAME" >/dev/null
for _ in $(seq 1 90); do
  docker exec "$NAME" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && break
  sleep 2
done
docker exec "$NAME" test -S /var/ossec/queue/sockets/logtest || {
  echo "O wazuh-logtest não ficou disponível." >&2
  docker logs --tail 50 "$NAME" >&2
  exit 1
}

echo "== Logins com falha no console (80255: 6 em 360 s)"
out=$({ repeat 3 login_failure $ACCOUNT_A; repeat 3 login_failure $ACCOUNT_B; } | logtest)
expect "3 + 3 em contas diferentes: sem correlação" "" "$(fired 80255 "$out")"
expect "cada evento é uma falha de login (80254)" 6 "$(awk '$1 == 80254' <<<"$out" | wc -l | tr -d ' ')"
expect "a correlação genérica (40111) não pega eventos da AWS" "" "$(fired 40111 "$out")"
out=$({ repeat 3 login_failure $ACCOUNT_A; repeat 3 login_failure $ACCOUNT_B; repeat 3 login_failure $ACCOUNT_A; } | logtest)
expect "6 na mesma conta: correlação na conta A" "$ACCOUNT_A" "$(fired 80255 "$out")"

echo "== Objetos apagados no S3 (80252: 22 em 600 s)"
out=$({ repeat 11 delete_objects $ACCOUNT_A; repeat 11 delete_objects $ACCOUNT_B; } | logtest)
expect "11 + 11 em contas diferentes: sem correlação" "" "$(fired 80252 "$out")"
# A 80251 descende da 80202, que só aceita eventos da lista aws-eventnames. Sem o DeleteObjects na lista (caso do
# 4.14.9), a correlação não dispara em conta nenhuma; a sobrescrita vale quando uma versão nova o incluir.
if docker exec "$NAME" grep -q '^DeleteObjects:' /var/ossec/etc/lists/amazon/aws-eventnames; then
  expect "cada evento é um DeleteObjects (80251)" 22 "$(awk '$1 == 80251' <<<"$out" | wc -l | tr -d ' ')"
  out=$({ repeat 11 delete_objects $ACCOUNT_B; repeat 11 delete_objects $ACCOUNT_A; repeat 11 delete_objects $ACCOUNT_B; } | logtest)
  expect "22 na mesma conta: correlação na conta B" "$ACCOUNT_B" "$(fired 80252 "$out")"
else
  expect "DeleteObjects fora da lista aws-eventnames: 80251 inalcançável" 0 "$(awk '$1 == 80251' <<<"$out" | wc -l | tr -d ' ')"
fi

echo "== Bloqueios do WAF do mesmo IP (80443: 8 em 120 s)"
out=$({ repeat 4 waf_block $ACCOUNT_A; repeat 4 waf_block $ACCOUNT_B; } | logtest)
expect "4 + 4 em Web ACLs de contas diferentes: sem correlação" "" "$(fired 80443 "$out")"
expect "cada evento é um bloqueio (80442)" 8 "$(awk '$1 == 80442' <<<"$out" | wc -l | tr -d ' ')"
out=$({ repeat 4 waf_block $ACCOUNT_A; repeat 4 waf_block $ACCOUNT_B; repeat 4 waf_block $ACCOUNT_A; } | logtest)
expect "8 na mesma Web ACL: correlação na conta A" "$ACCOUNT_A" "$(fired 80443 "$out")"

# --- flow logs da VPC (verax_aws_flow_rules.xml) ---

# Por evento, "<regra> <nível> <MITRE> <conta> <origem> <alerta|sem-alerta>". Dentro do ignore de uma regra, o logtest
# mostra a regra que casou, sem a linha "Alert to be generated": é ela que diz se o manager gravaria o alerta. (O manager
# avulso roda com o ossec.conf da imagem, de corte 3: aqui a 80401 e a 80402 saem com "alerta"; no nó, o corte é 5.)
logtest_alerts() {
  docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest 2>&1 | awk '
    function flush() {
      if (rule != "") print rule, level, (mitre == "" ? "-" : mitre), account, source, (alert ? "alerta" : "sem-alerta")
      rule = ""; level = ""; mitre = ""; account = "-"; source = "-"; alert = 0
    }
    /\*\*Phase 1:/ { flush() }
    /^[[:space:]]+aws\.aws_account_id: / { account = $2 }
    /^[[:space:]]+aws\.srcaddr: / { source = $2 }
    /^[[:space:]]+id: / { rule = $2 }
    /^[[:space:]]+level: / { level = $2 }
    /^[[:space:]]+mitre\.id: / { mitre = substr($0, index($0, ": ") + 2); gsub(/ /, "", mitre) }
    /^\*\*Alert to be generated/ { alert = 1 }
    END { flush() }' | tr -d "'[]"
}
count() { # <linha inteira> <saída do logtest_alerts>: quantos eventos saíram assim
  grep -cxF -- "$1" <<<"$2" || true
}
rules_in() { # <saída do logtest_alerts>: as regras que casaram, sem repetição
  awk '{ print $1 }' <<<"$1" | sort -u | paste -sd' ' -
}
OTHER_IP=203.0.113.51
HOST=10.0.0.10
scan="100400 8 T1046 $ACCOUNT_A $ATTACKER_IP"
insistence="100401 10 T1110 $ACCOUNT_A $ATTACKER_IP"

echo "== Flow logs da VPC (80401 e 80402): cada registro abaixo do corte dos alertas do nó"
out=$({ flows 39 $ACCOUNT_A REJECT; flows 2 $ACCOUNT_A ACCEPT; } | logtest_alerts)
expect "o registro rejeitado casa com a 80402, com a conta da pasta lida" 39 \
  "$(count "80402 4 - $ACCOUNT_A $ATTACKER_IP alerta" "$out")"
expect "o registro aceito casa com a 80401" 2 "$(count "80401 3 - $ACCOUNT_A $ATTACKER_IP alerta" "$out")"
expect "39 rejeitados do mesmo endereço (abaixo do limite) não disparam mais nada" "80401 80402" "$(rules_in "$out")"
alert_level=$(grep -oE '<log_alert_level>[0-9]+' config/manager/ossec.conf | grep -oE '[0-9]+')
flow_levels=$(docker exec "$NAME" sh -c "grep -E '<rule id=\"8040[12]\"' /var/ossec/ruleset/rules/0350-amazon_rules.xml" |
  grep -oE 'level="[0-9]+"' | grep -oE '[0-9]+' | sort -n | paste -sd' ' -)
expect "as duas regras do Wazuh para os flow logs são dos níveis 3 e 4" "3 4" "$flow_levels"
expect "e ficam abaixo do corte dos alertas do nó (log_alert_level)" 5 "$alert_level"

echo "== Flow logs da VPC: varredura vinda do mesmo endereço (100400: 40 rejeitados em 120 s, nível 8, ignore de 60 s)"
# Para qualquer destino e porta: metade num destino, metade noutro.
out=$({ flows 20 $ACCOUNT_A REJECT '' "$HOST" 443; flows 20 $ACCOUNT_A REJECT '' 10.0.0.11 8080; } | logtest_alerts)
expect "o 40º rejeitado do mesmo endereço alerta uma vez: nível 8, T1046, a conta e o endereço" 1 "$(count "$scan alerta" "$out")"
expect "e é o último evento (os 39 de antes ficam na 80402)" "$scan alerta" "$(tail -n 1 <<<"$out")"
out=$(flows 120 $ACCOUNT_A REJECT | logtest_alerts)
expect "a rajada que continua (120 registros) dentro do ignore: um alerta só" 1 "$(count "$scan alerta" "$out")"
expect "as outras duas vezes em que a regra casa não viram alerta" 2 "$(count "$scan sem-alerta" "$out")"
out=$({ flows 100 $ACCOUNT_A ACCEPT; flows 39 $ACCOUNT_A REJECT; } | logtest_alerts)
expect "o tráfego aceito nunca conta: 100 aceitos e 39 rejeitados não alertam" "80401 80402" "$(rules_in "$out")"
out=$({ flows 20 $ACCOUNT_A REJECT; flows 20 $ACCOUNT_A REJECT "$OTHER_IP"; } | logtest_alerts)
expect "20 + 20 de endereços diferentes: sem correlação" "80402" "$(rules_in "$out")"
out=$({ flows 20 $ACCOUNT_A REJECT; flows 20 $ACCOUNT_B REJECT; } | logtest_alerts)
expect "20 + 20 do mesmo endereço em contas diferentes: sem correlação" "80402" "$(rules_in "$out")"
out=$({ flows 20 $ACCOUNT_A REJECT; flows 20 $ACCOUNT_B REJECT; flows 20 $ACCOUNT_A REJECT; } | logtest_alerts)
expect "40 na mesma conta: correlação na conta A" "$scan alerta" "$(grep -E '^100400 ' <<<"$out")"

echo "== Flow logs da VPC: insistência em porta de administração remota (100401: 15 rejeitados em 120 s, nível 10, ignore de 60 s)"
out=$(flows 14 $ACCOUNT_A REJECT '' "$HOST" 22 | logtest_alerts)
expect "14 rejeitados para a porta 22 do mesmo destino (abaixo do limite): sem correlação" "80402" "$(rules_in "$out")"
out=$(flows 15 $ACCOUNT_A REJECT '' "$HOST" 22 | logtest_alerts)
expect "o 15º para a porta 22 alerta uma vez: nível 10, T1110, a conta e o endereço" 1 "$(count "$insistence alerta" "$out")"
expect "e é o último evento (os 14 de antes ficam na 80402)" "$insistence alerta" "$(tail -n 1 <<<"$out")"
out=$(flows 15 $ACCOUNT_A REJECT '' "$HOST" 3389 | logtest_alerts)
expect "o mesmo para a porta 3389" 1 "$(count "$insistence alerta" "$out")"
out=$(flows 30 $ACCOUNT_A REJECT '' "$HOST" 22 | logtest_alerts)
expect "a rajada que continua (30 registros) dentro do ignore: um alerta só" \
  "1 1" "$(count "$insistence alerta" "$out") $(count "$insistence sem-alerta" "$out")"
out=$(for last in $(seq 1 15); do vpc_flow $ACCOUNT_A REJECT '' "10.0.1.$last" 22 $((40000 + last)); done | logtest_alerts)
expect "a porta 22 de 15 destinos diferentes não é insistência" "80402" "$(rules_in "$out")"
out=$({ flows 8 $ACCOUNT_A REJECT '' "$HOST" 22; flows 7 $ACCOUNT_A REJECT '' "$HOST" 3389; } | logtest_alerts)
expect "8 para a porta 22 e 7 para a 3389: as duas portas não somam" "80402" "$(rules_in "$out")"
out=$({ flows 14 $ACCOUNT_A REJECT '' "$HOST" 443; flows 1 $ACCOUNT_A REJECT '' "$HOST" 22; } | logtest_alerts)
expect "14 para outra porta e 1 para a 22: os de outra porta não contam" "80402" "$(rules_in "$out")"
out=$(flows 15 $ACCOUNT_A REJECT '' "$HOST" 2222 | logtest_alerts)
expect "15 para uma porta que não é de administração remota (2222): sem correlação" "80402" "$(rules_in "$out")"
out=$({ flows 15 $ACCOUNT_A ACCEPT '' "$HOST" 22; flows 14 $ACCOUNT_A REJECT '' "$HOST" 22; } | logtest_alerts)
expect "o tráfego aceito nunca conta: 15 aceitos e 14 rejeitados para a porta 22 não alertam" "80401 80402" "$(rules_in "$out")"
out=$({ flows 8 $ACCOUNT_A REJECT '' "$HOST" 22; flows 7 $ACCOUNT_B REJECT '' "$HOST" 22; } | logtest_alerts)
expect "8 + 7 em contas diferentes: sem correlação" "80402" "$(rules_in "$out")"
out=$({ flows 8 $ACCOUNT_A REJECT '' "$HOST" 22; flows 7 $ACCOUNT_A REJECT "$OTHER_IP" "$HOST" 22; } | logtest_alerts)
expect "8 + 7 de endereços diferentes: sem correlação" "80402" "$(rules_in "$out")"
out=$(flows 60 $ACCOUNT_A REJECT '' "$HOST" 22 | logtest_alerts)
expect "60 para a porta 22 do mesmo destino: só a insistência (os registros dela não somam para a varredura)" \
  "100401 80402" "$(rules_in "$out")"

echo "== Guarda dos limites das regras dos flow logs (os números documentados no arquivo, no README e na arquitetura)"
flow_rules=config/manager/rules/verax_aws_flow_rules.xml
expect "as duas regras, com o nível, a quantidade, a janela e o ignore documentados" \
  '<rule id="100400" level="8" frequency="40" timeframe="120" ignore="60"> <rule id="100401" level="10" frequency="15" timeframe="120" ignore="60">' \
  "$(grep -oE '<rule id="[0-9]+"[^>]*>' "$flow_rules" | sort | paste -sd' ' -)"
flow_ids=$(grep -oE '<rule id="[0-9]+"' "$flow_rules" | grep -oE '[0-9]+')
expect "os IDs são da faixa 100400 a 100499, sem repetição" "" \
  "$(grep -vxE '1004[0-9]{2}' <<<"$flow_ids"; sort <<<"$flow_ids" | uniq -d)"
expect "a mãe das duas é só o registro rejeitado (80402), e nenhuma regra do Wazuh é sobrescrita" \
  "<if_matched_sid>80402</if_matched_sid> 2 0" \
  "$(grep -oE '<if(_matched)?_sid>[^<]+</if(_matched)?_sid>' "$flow_rules" | sort -u | paste -sd' ' -) $(grep -c '<if_matched_sid>' "$flow_rules") $(grep -c 'overwrite=' "$flow_rules")"
expect "cada uma só soma registros da mesma conta e do mesmo endereço de origem" "2 2" \
  "$(grep -c '<same_field>aws.aws_account_id</same_field>' "$flow_rules") $(grep -c '<same_field>aws.srcaddr</same_field>' "$flow_rules")"

echo "== Guarda de versão: correlações nos arquivos da AWS do Wazuh"
found=$(docker exec "$NAME" sh -c "cd /var/ossec/ruleset/rules && cat ${AWS_RULE_FILES[*]}" |
  grep -oE '<rule id="[0-9]+"[^>]*frequency=' | sed -E 's/^<rule id="([0-9]+)".*/\1/' | sort -u | paste -sd' ' -)
known=$(printf '%s\n' "${!KNOWN_FREQUENCY_RULES[@]}" | sort -u | paste -sd' ' -)
expect "toda correlação da AWS foi avaliada" "$known" "$found"

# --- papel de leitura (verax_reader_rules.xml) ---

# Quem chama, como o CloudTrail registra: a sessão do papel (o nó, ou quem tiver a credencial dela), a mesma sessão
# por um serviço da AWS (o KMS chamado pelo S3), a entrada no papel com o token do Google e um usuário do cliente.
CUSTOMER_IP=198.51.100.77
ROLE_ARN="arn:aws:iam::$ACCOUNT_A:role/verax/verax-control-reader"
identity() { # <sessao|servico|web|usuario>
  local session="\"type\":\"AssumedRole\",\"principalId\":\"EXEMPLOPRINCIPAL:verax-control-wazuh\",\"arn\":\"arn:aws:sts::$ACCOUNT_A:assumed-role/verax-control-reader/verax-control-wazuh\",\"accountId\":\"$ACCOUNT_A\",\"sessionContext\":{\"sessionIssuer\":{\"type\":\"Role\",\"arn\":\"$ROLE_ARN\",\"userName\":\"verax-control-reader\"}}"
  case $1 in
    sessao) printf '{%s}' "$session" ;;
    servico) printf '{%s,"invokedBy":"s3.amazonaws.com"}' "$session" ;;
    web) printf '{"type":"WebIdentityUser","principalId":"accounts.google.com:123456789012345678901:123456789012345678901","userName":"123456789012345678901","identityProvider":"accounts.google.com"}' ;;
    usuario) printf '{"type":"IAMUser","accountId":"%s","userName":"admin-do-cliente","arn":"arn:aws:iam::%s:user/admin-do-cliente"}' "$ACCOUNT_A" "$ACCOUNT_A" ;;
  esac
}
reader_event() { # <identidade> <origem> <eventSource> <eventName> <requestParameters> [errorCode]
  local error=''
  if [[ -n ${6:-} ]]; then error=",\"errorCode\":\"$6\",\"errorMessage\":\"negado\""; fi
  printf '{"integration":"aws","aws":{"log_info":{"aws_account_alias":"","log_file":"AWSLogs/%s/CloudTrail/sa-east-1/2026/11/01/t.json.gz","s3bucket":"trilha-%s"},"eventVersion":"1.08","userIdentity":%s,"eventTime":"2026-11-01T10:00:00Z","eventSource":"%s","eventName":"%s","awsRegion":"sa-east-1","sourceIPAddress":"%s","requestParameters":%s%s,"eventType":"AwsApiCall","recipientAccountId":"%s","source":"cloudtrail","aws_account_id":"%s"}}\n' \
    "$ACCOUNT_A" "$ACCOUNT_A" "$(identity "$1")" "$3" "$4" "$2" "$5" "$error" "$ACCOUNT_A" "$ACCOUNT_A"
}
assume='{"roleArn":"'"$ROLE_ARN"'","roleSessionName":"verax-control-wazuh"}'
role='{"roleName":"verax-control-reader"}'

# Por evento, "<regra> <nível> <MITRE>" (- sem MITRE; mais de uma técnica separadas por vírgula, sem espaço).
logtest_levels() {
  docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest 2>&1 | awk '
    function flush() { if (rule != "") print rule, level, (mitre == "" ? "-" : mitre); rule = ""; level = ""; mitre = "" }
    /\*\*Phase 1:/ { flush() }
    /^[[:space:]]+id: / { rule = $2 }
    /^[[:space:]]+level: / { level = $2 }
    /^[[:space:]]+mitre\.id: / { mitre = substr($0, index($0, ": ") + 2); gsub(/ /, "", mitre) }
    END { flush() }' | tr -d "'[]"
}

# <descrição> <resultado esperado> <evento>: os eventos vão juntos para uma sessão do logtest, na ordem.
cases=()
check() { cases+=("$1|$2|$3"); }
run_cases() {
  local out index=0 entry
  out=$(for entry in "${cases[@]}"; do printf '%s\n' "${entry##*|}"; done | logtest_levels)
  for entry in "${cases[@]}"; do
    index=$((index + 1))
    IFS='|' read -r description expected _ <<<"$entry"
    expect "$description" "$expected" "$(sed -n "${index}p" <<<"$out")"
  done
  cases=()
}

echo "== Papel de leitura: o nó, de dentro e de fora do IP dele, e as alterações do papel (100200 a 100205)"
check "leitura do nó pelo IP dele: nível 0" '100200 0 -' "$(reader_event sessao "$NODE_IP" s3.amazonaws.com GetObject '{"bucketName":"trilha"}')"
check "leitura do nó pelo segundo IP dele: nível 0" '100200 0 -' "$(reader_event sessao "$NODE_IP_2" s3.amazonaws.com ListObjects '{"bucketName":"trilha"}')"
check "leitura do nó antigo pelo IP anterior, no prazo (o dia relido numa troca de máquina): nível 0" '100200 0 -' \
  "$(reader_event sessao "$OLD_NODE_IP" s3.amazonaws.com GetObject '{"bucketName":"trilha"}')"
check "o nó antigo entra no papel pelo IP anterior, no prazo: nível 0" '100201 0 -' \
  "$(reader_event web "$OLD_NODE_IP" sts.amazonaws.com AssumeRoleWithWebIdentity "$assume")"
check "leitura negada do nó, pela cadeia de erro do Wazuh (80250): nível 0" '100200 0 -' \
  "$(reader_event sessao "$NODE_IP" iam.amazonaws.com ListUsers '{}' AccessDenied)"
check "o nó entra no papel com o token, pelo IP dele: nível 0" '100201 0 -' \
  "$(reader_event web "$NODE_IP" sts.amazonaws.com AssumeRoleWithWebIdentity "$assume")"
check "a sessão do nó usada de outro IP: nível 12, T1078.004" '100202 12 T1078.004' \
  "$(reader_event sessao "$ATTACKER_IP" s3.amazonaws.com GetObject '{"bucketName":"trilha"}')"
check "o token do nó usado de outro IP (recusado pela confiança): nível 12, T1078.004" '100203 12 T1078.004' \
  "$(reader_event web "$ATTACKER_IP" sts.amazonaws.com AssumeRoleWithWebIdentity "$assume" AccessDenied)"
check "a sessão alterando o papel de outro IP: o nível 12 vale sobre o de alteração" '100202 12 T1078.004' \
  "$(reader_event sessao "$ATTACKER_IP" iam.amazonaws.com DeleteRole "$role" AccessDenied)"
check "um serviço da AWS em nome da sessão (origem sem IP): não é nível 12" '80200 0 -' \
  "$(reader_event servico s3.amazonaws.com kms.amazonaws.com Decrypt '{}')"
check "escrita da própria sessão pelo IP do nó (negada): não é silenciada" '100204 5 -' \
  "$(reader_event sessao "$NODE_IP" iam.amazonaws.com UpdateAssumeRolePolicy "$role" AccessDenied)"
check "o cliente troca a confiança do papel: nível 5" '100204 5 -' \
  "$(reader_event usuario "$CUSTOMER_IP" iam.amazonaws.com UpdateAssumeRolePolicy "$role")"
check "o cliente troca o limite de permissões do papel: nível 5" '100204 5 -' \
  "$(reader_event usuario "$CUSTOMER_IP" iam.amazonaws.com PutRolePermissionsBoundary "$role")"
check "o cliente muda a política de negação da pilha: nível 5" '100205 5 -' \
  "$(reader_event usuario "$CUSTOMER_IP" iam.amazonaws.com CreatePolicyVersion \
    '{"policyArn":"arn:aws:iam::'"$ACCOUNT_A"':policy/verax/VeraxControlGuardrails"}')"
check "o cliente troca a confiança de outro papel: fora das regras do papel" '80202 3 -' \
  "$(reader_event usuario "$CUSTOMER_IP" iam.amazonaws.com UpdateAssumeRolePolicy '{"roleName":"outro-papel"}')"
run_cases

# --- regras críticas da AWS (verax_aws_critical_rules.xml) ---

# Os eventos como o módulo os entrega ao analysisd: o json.dumps do wodle (", " e ": "), as listas de um item já como o
# próprio item e o requestParameters ou o responseElements nulo como {"string": "None"}. Como no registro real, todo
# evento traz o "eventCategory": "Management" depois do pedido e da resposta, e a sessão do console (usuario-console)
# traz o "sessionCredentialFromConsole": "true". Quem age (WHO), a origem (FROM), o erro (ERROR), outros campos (EXTRA),
# o readOnly (READ_ONLY) e a conta da trilha lida (ACCOUNT, por padrão a A) vêm por variável, só na chamada.
NONE='{"string": "None"}'
critical_identity() { # <root|root-servico|usuario|sso|sessao>
  local root="\"type\": \"Root\", \"principalId\": \"$ACCOUNT_A\", \"arn\": \"arn:aws:iam::$ACCOUNT_A:root\", \"accountId\": \"$ACCOUNT_A\""
  case $1 in
    root) printf '{%s}' "$root" ;;
    root-servico) printf '{%s, "invokedBy": "support.amazonaws.com"}' "$root" ;;
    usuario) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "userName": "dev"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    sso) printf '{"type": "AssumedRole", "principalId": "EXEMPLOPRINCIPAL:dev", "arn": "arn:aws:sts::%s:assumed-role/AWSReservedSSO_Admin_0000000000000000/dev", "accountId": "%s"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    # O usuário IAM com chave de longa duração (AKIA), a mesma chave numa chamada que um serviço da AWS faz em nome
    # dele, outro usuário com chave, o usuário pela sessão do console (ASIA), o usuário com a credencial temporária que
    # ele mesmo tirou da chave (ASIA do GetSessionToken, fora do console), o usuário federado do GetFederationToken, a
    # chave de API do Bedrock (sem accessKeyId) e o papel de uma instância (credencial entregue pelo serviço de
    # metadados).
    usuario-chave) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "accessKeyId": "AKIA-EXEMPLO-0000000", "userName": "dev"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    usuario-chave-servico) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "accessKeyId": "AKIA-EXEMPLO-0000000", "userName": "dev", "invokedBy": "cloudformation.amazonaws.com"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    ops) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL2", "arn": "arn:aws:iam::%s:user/ops", "accountId": "%s", "accessKeyId": "AKIA-EXEMPLO-0000009", "userName": "ops"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    usuario-console) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "accessKeyId": "ASIA-EXEMPLO-0000000", "userName": "dev", "sessionContext": {"attributes": {"creationDate": "2026-11-01T09:00:00Z", "mfaAuthenticated": "true"}}}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    usuario-sessao) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "accessKeyId": "ASIA-EXEMPLO-0000002", "userName": "dev", "sessionContext": {"attributes": {"creationDate": "2026-11-01T09:55:00Z", "mfaAuthenticated": "false"}}}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    federado) printf '{"type": "FederatedUser", "principalId": "%s:revenda", "arn": "arn:aws:sts::%s:federated-user/revenda", "accountId": "%s", "accessKeyId": "ASIA-EXEMPLO-0000003", "sessionContext": {"sessionIssuer": {"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:user/dev", "accountId": "%s", "userName": "dev"}, "attributes": {"creationDate": "2026-11-01T09:55:00Z", "mfaAuthenticated": "false"}}}' \
      "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" ;;
    chave-api) printf '{"type": "IAMUser", "principalId": "EXEMPLOPRINCIPAL3", "arn": "arn:aws:iam::%s:user/BedrockAPIKey-exemplo", "accountId": "%s", "userName": "BedrockAPIKey-exemplo"}' \
      "$ACCOUNT_A" "$ACCOUNT_A" ;;
    papel-instancia) printf '{"type": "AssumedRole", "principalId": "EXEMPLOPRINCIPAL:i-0exemplo", "arn": "arn:aws:sts::%s:assumed-role/app/i-0exemplo", "accountId": "%s", "accessKeyId": "ASIA-EXEMPLO-0000001", "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": "EXEMPLOPRINCIPAL", "arn": "arn:aws:iam::%s:role/app", "accountId": "%s", "userName": "app"}, "attributes": {"creationDate": "2026-11-01T09:00:00Z", "mfaAuthenticated": "false"}, "ec2RoleDelivery": "2.0"}}' \
      "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" ;;
    *) identity "$1" ;;
  esac
}
ct() { # <eventSource> <eventName> <requestParameters> [responseElements]
  local error='' console=''
  if [[ -n ${ERROR:-} ]]; then error=", \"errorCode\": \"$ERROR\", \"errorMessage\": \"negado\""; fi
  if [[ ${WHO:-} == usuario-console ]]; then console=', "sessionCredentialFromConsole": "true"'; fi
  printf '{"integration": "aws", "aws": {"log_info": {"aws_account_alias": "", "log_file": "AWSLogs/%s/CloudTrail/sa-east-1/2026/11/01/t.json.gz", "s3bucket": "trilha-%s"}, "eventVersion": "1.09", "userIdentity": %s, "eventTime": "2026-11-01T10:00:00Z", "eventSource": "%s", "eventName": "%s", "awsRegion": "sa-east-1", "sourceIPAddress": "%s", "userAgent": "aws-cli/2.17.0"%s%s, "requestParameters": %s, "responseElements": %s, "readOnly": %s, "eventType": "AwsApiCall", "managementEvent": true, "recipientAccountId": "%s", "eventCategory": "Management"%s, "source": "cloudtrail", "aws_account_id": "%s"}}\n' \
    "${ACCOUNT:-$ACCOUNT_A}" "${ACCOUNT:-$ACCOUNT_A}" "$(critical_identity "${WHO:-usuario}")" "$1" "$2" "${FROM:-$CUSTOMER_IP}" \
    "$error" "${EXTRA:-}" "$3" "${4:-$NONE}" "${READ_ONLY:-false}" "${ACCOUNT:-$ACCOUNT_A}" "$console" "${ACCOUNT:-$ACCOUNT_A}"
}
# Texto como valor JSON: a política vem como texto no CloudTrail (policyDocument), com aspas e quebras escapadas.
json_text() {
  local text=${1//\\/\\\\}
  text=${text//\"/\\\"}
  printf '"%s"' "${text//$'\n'/\\n}"
}
login() { # <identidade> <Success|Failure> <MFAUsed>
  WHO=$1 EXTRA=", \"additionalEventData\": {\"LoginTo\": \"https://console.aws.amazon.com/console/home\", \"MobileVersion\": \"No\", \"MFAUsed\": \"$3\"}" \
    ct signin.amazonaws.com ConsoleLogin "$NONE" "{\"ConsoleLogin\": \"$2\"}"
}
iam_policy() { # <eventName> <política> [outros campos do pedido]
  ct iam.amazonaws.com "$1" "{\"userName\": \"dev\", \"roleName\": \"app\", \"groupName\": \"devs\", \"policyName\": \"inline\"${3:-}, \"policyDocument\": $(json_text "$2")}"
}
trust() { # <eventName> <papel> <confiança>
  local field=policyDocument
  if [[ $1 == CreateRole ]]; then field=assumeRolePolicyDocument; fi
  ct iam.amazonaws.com "$1" "{\"roleName\": \"$2\", \"$field\": $(json_text "$3")}"
}
statement() { # <declarações, separadas por vírgula>
  printf '{\n  "Version": "2012-10-17",\n  "Statement": [%s]\n}' "$1"
}
bucket_policy() { # <declarações>: a política do bucket vem como objeto (uma declaração só já vira o objeto dela)
  ct s3.amazonaws.com PutBucketPolicy "{\"bucketPolicy\": {\"Version\": \"2012-10-17\", \"Statement\": $1}, \"bucketName\": \"dados\", \"Host\": \"dados.s3.amazonaws.com\", \"policy\": \"\"}"
}
sg_item() { # <protocolo> <de> <até> <faixa>: o item do pedido do AuthorizeSecurityGroupIngress
  printf '{"ipProtocol": "%s", "fromPort": %s, "toPort": %s, "groups": {}, "ipRanges": {"items": {"cidrIp": "%s"}}, "ipv6Ranges": {}, "prefixListIds": {}}' "$@"
}
sg_ingress() { # <itens> [resposta]
  ct ec2.amazonaws.com AuthorizeSecurityGroupIngress "{\"groupId\": \"sg-0exemplo\", \"ipPermissions\": {\"items\": $1}}" "${2:-}"
}
sg_open() { sg_ingress "$(sg_item tcp "$1" "$2" 0.0.0.0/0)"; } # <de> <até>: TCP aberto para a internet
sg_modify() { # <regra>: a regra do ModifySecurityGroupRules, com as chaves com maiúscula
  ct ec2.amazonaws.com ModifySecurityGroupRules "{\"ModifySecurityGroupRulesRequest\": {\"GroupId\": \"sg-0exemplo\", \"SecurityGroupRule\": {\"SecurityGroupRuleId\": \"sgr-0exemplo\", \"SecurityGroupRule\": $1, \"tag\": 1}}}"
}

echo "== Regras críticas: login no console e conta root (100300 a 100304 e 100324)"
check "root no console sem MFA: nível 12" '100301 12 T1078.004' "$(login root Success No)"
check "root no console com MFA: nível 10" '100300 10 T1078.004' "$(login root Success Yes)"
check "login da root com falha: a regra do Wazuh (80254)" '80254 5 -' "$(login root Failure No)"
check "usuário IAM no console sem MFA: nível 8" '100302 8 T1078.004' "$(login usuario Success No)"
check "usuário IAM no console com MFA: a regra do Wazuh" '80253 3 T1078' "$(login usuario Success Yes)"
check "login pelo SSO (AssumedRole) sem o MFA da AWS: fora" '80253 3 T1078' "$(login sso Success No)"
check "a root cria a própria chave de acesso: nível 12" '100303 12 T1098.001' "$(WHO=root ct iam.amazonaws.com CreateAccessKey "$NONE")"
check "a root cria a chave de um usuário IAM: nível 10" '100304 10 T1098.001' \
  "$(WHO=root ct iam.amazonaws.com CreateAccessKey '{"userName": "dev"}')"
check "a root tenta criar a chave e é negada: fica com o Wazuh" '80250 5 -' \
  "$(WHO=root ERROR=AccessDenied ct iam.amazonaws.com CreateAccessKey "$NONE")"
check "um serviço da AWS em nome da root (invokedBy): fora" '80202 3 -' \
  "$(WHO=root-servico ct iam.amazonaws.com CreateAccessKey "$NONE")"
check "usuário IAM cria a própria chave: fora" '80202 3 -' "$(ct iam.amazonaws.com CreateAccessKey "$NONE")"
check "a root altera a conta (cria um usuário): nível 10" '100324 10 T1078.004' \
  "$(WHO=root ct iam.amazonaws.com CreateUser '{"userName": "novo"}')"
check "a root só lê (readOnly true): fora" '80202 3 -' "$(WHO=root READ_ONLY=true ct iam.amazonaws.com ListUsers '{}')"
check "um serviço da AWS em nome da root cria um usuário: fora da 100324, fica a do usuário criado (100330)" \
  '100330 7 T1136.003' \
  "$(WHO=root-servico ct iam.amazonaws.com CreateUser '{"userName": "novo"}')"
check "a root para o CloudTrail: a regra específica (12) vale sobre a da root (10)" '100310 12 T1562.008' \
  "$(WHO=root ct cloudtrail.amazonaws.com StopLogging '{"name": "trilha"}')"
run_cases

echo "== Regras críticas: permissão de administrador e papel que qualquer conta assume (100305 a 100309)"
admin=$(statement '{"Effect": "Allow", "Action": "*", "Resource": "*"}')
check "AdministratorAccess anexada a um usuário: nível 12" '100305 12 T1098.003' \
  "$(ct iam.amazonaws.com AttachUserPolicy '{"userName": "dev", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}')"
check "IAMFullAccess anexada a um papel: nível 12" '100305 12 T1098.003' \
  "$(ct iam.amazonaws.com AttachRolePolicy '{"roleName": "app", "policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}')"
check "ReadOnlyAccess anexada a um grupo: fora" '80202 3 -' \
  "$(ct iam.amazonaws.com AttachGroupPolicy '{"groupName": "devs", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}')"
check "política do cliente com o nome AdministratorAccess (não é a da AWS): fora" '80202 3 -' \
  "$(ct iam.amazonaws.com AttachUserPolicy '{"userName": "dev", "policyArn": "arn:aws:iam::'"$ACCOUNT_A"':policy/AdministratorAccess"}')"
check "anexar a AdministratorAccess, negado: fica com o Wazuh" '80250 5 -' \
  "$(ERROR=AccessDenied ct iam.amazonaws.com AttachUserPolicy '{"userName": "dev", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}')"
check "política do usuário com Action e Resource \"*\": nível 12" '100306 12 T1098.003' "$(iam_policy PutUserPolicy "$admin")"
# shellcheck disable=SC2016 # o ${aws:username} é a variável da política da AWS, não do shell
check "política do papel com [\"*\"], com Condition e com \${aws:username} em outra declaração: nível 12" '100306 12 T1098.003' \
  "$(iam_policy PutRolePolicy "$(statement '{"Sid": "Proprio", "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::dados/${aws:username}/*"},
    {"Sid": "Tudo", "Effect": "Allow", "Action": ["*"], "Resource": ["*"], "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}')")"
check "política do grupo com s3:* em \"*\": não é de administrador, só a da política inline (100333)" '100333 7 T1098.003' \
  "$(iam_policy PutGroupPolicy "$(statement '{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}')")"
check "Deny em tudo e Allow só de leitura, em declarações diferentes: só a da política inline (100333)" '100333 7 T1098.003' \
  "$(iam_policy PutUserPolicy "$(statement '{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}, {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')")"
check "versão nova padrão com Action e Resource \"*\": nível 12" '100307 12 T1098.003' \
  "$(iam_policy CreatePolicyVersion "$admin" ', "policyArn": "arn:aws:iam::'"$ACCOUNT_A"':policy/app", "setAsDefault": true')"
check "versão nova que não vira a padrão: fora" '80202 3 -' \
  "$(iam_policy CreatePolicyVersion "$admin" ', "policyArn": "arn:aws:iam::'"$ACCOUNT_A"':policy/app", "setAsDefault": false')"
public_trust=$(statement '{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}')
check "confiança para {\"AWS\": \"*\"} sem Condition: nível 12" '100308 12 T1098.003' \
  "$(trust UpdateAssumeRolePolicy app "$public_trust")"
check "confiança para \"*\" com Condition (ExternalId): fora" '80202 3 -' \
  "$(trust UpdateAssumeRolePolicy app "$(statement '{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "exemplo"}}}')")"
check "confiança para outra conta: fora" '80202 3 -' \
  "$(trust UpdateAssumeRolePolicy app "$(statement '{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::'"$ACCOUNT_B"':root"}, "Action": "sts:AssumeRole"}')")"
check "o papel da Verax aberto para qualquer conta: a crítica (12) vale sobre a do papel (5)" '100308 12 T1098.003' \
  "$(trust UpdateAssumeRolePolicy verax-control-reader "$public_trust")"
check "o papel da Verax com a confiança da pilha (Google, com Condition): só a do papel" '100204 5 -' \
  "$(trust UpdateAssumeRolePolicy verax-control-reader "$(statement '{"Effect": "Allow", "Principal": {"Federated": "accounts.google.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"accounts.google.com:sub": "123456789012345678901"}}}')")"
check "papel criado com confiança para \"*\": nível 12" '100309 12 T1098.003' \
  "$(trust CreateRole publico "$(statement '{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}')")"
check "papel criado para um serviço da AWS: fora" '80202 3 -' \
  "$(trust CreateRole lambda "$(statement '{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}')")"
run_cases

echo "== Regras críticas: CloudTrail e GuardDuty (100310 a 100313)"
check "StopLogging: nível 12" '100310 12 T1562.008' "$(ct cloudtrail.amazonaws.com StopLogging '{"name": "trilha"}')"
check "DeleteTrail (fora da lista do Wazuh): nível 12" '100310 12 T1562.008' "$(ct cloudtrail.amazonaws.com DeleteTrail '{"name": "trilha"}')"
check "StopEventDataStoreIngestion: nível 12" '100310 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com StopEventDataStoreIngestion '{"eventDataStore": "eds"}')"
check "StopLogging negado: fica com o Wazuh" '80250 5 -' "$(ERROR=AccessDenied ct cloudtrail.amazonaws.com StopLogging '{"name": "trilha"}')"
check "DeleteTrail negado (fora da lista do Wazuh): nível 0, como antes" '80200 0 -' \
  "$(ERROR=AccessDenied ct cloudtrail.amazonaws.com DeleteTrail '{"name": "trilha"}')"
check "UpdateTrail: a regra da trilha alterada (100325)" '100325 10 T1562.008' "$(ct cloudtrail.amazonaws.com UpdateTrail '{"name": "trilha"}')"
check "DeleteDetector: nível 12" '100311 12 T1562.001' "$(ct guardduty.amazonaws.com DeleteDetector '{"detectorId": "d0"}')"
check "lista de IPs confiáveis no GuardDuty: nível 12" '100311 12 T1562.001' \
  "$(ct guardduty.amazonaws.com CreateIPSet '{"detectorId": "d0", "name": "confiaveis", "format": "TXT", "activate": true}')"
check "a conta sai da administradora do GuardDuty: nível 12" '100311 12 T1562.001' \
  "$(ct guardduty.amazonaws.com DisassociateFromAdministratorAccount '{"detectorId": "d0"}')"
check "o destino da exportação muda: nível 12" '100311 12 T1562.001' \
  "$(ct guardduty.amazonaws.com UpdatePublishingDestination '{"detectorId": "d0", "destinationId": "x"}')"
check "detector desligado: nível 12" '100312 12 T1562.001' "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "enable": false}')"
check "detector ligado: fora" '80200 0 -' "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "enable": true}')"
check "filtro que arquiva sozinho: nível 12" '100313 12 T1562.001' \
  "$(ct guardduty.amazonaws.com CreateFilter '{"detectorId": "d0", "name": "silencio", "action": "ARCHIVE"}')"
check "filtro que só marca: fora" '80200 0 -' \
  "$(ct guardduty.amazonaws.com CreateFilter '{"detectorId": "d0", "name": "marca", "action": "NOOP"}')"
check "DeleteDetector negado: fora" '80200 0 -' "$(ERROR=AccessDenied ct guardduty.amazonaws.com DeleteDetector '{"detectorId": "d0"}')"
run_cases

echo "== Regras críticas: bucket S3 aberto ao público (100314)"
check "política com Principal \"*\" sem Condition: nível 12" '100314 12 T1530,T1537' \
  "$(bucket_policy '{"Sid": "Leitura {publica}", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')"
check "Deny com Condition e Allow para {\"AWS\": [\"*\"]}: nível 12" '100314 12 T1530,T1537' \
  "$(bucket_policy '[{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::dados/*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}, {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}]')"
check "Principal \"*\" com Condition (o VPC endpoint): fora" '80202 3 -' \
  "$(bucket_policy '{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0exemplo"}}}')"
check "política para outra conta: fora" '80202 3 -' \
  "$(bucket_policy '{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::'"$ACCOUNT_B"':root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')"
check "a mesma política pública, negada: fica com o Wazuh" '80250 5 -' \
  "$(ERROR=AccessDenied bucket_policy '{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')"
check "ACL com leitura para AllUsers: nível 12" '100314 12 T1530,T1537' \
  "$(ct s3.amazonaws.com PutBucketAcl '{"bucketName": "dados", "AccessControlPolicy": {"AccessControlList": {"Grant": [{"Grantee": {"xsi:type": "CanonicalUser", "ID": "exemplo"}, "Permission": "FULL_CONTROL"}, {"Grantee": {"xsi:type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}, "Owner": {"ID": "exemplo"}}, "Host": "dados.s3.amazonaws.com", "acl": ""}')"
check "ACL pronta public-read: nível 12" '100314 12 T1530,T1537' \
  "$(ct s3.amazonaws.com PutBucketAcl '{"bucketName": "dados", "x-amz-acl": "public-read", "Host": "dados.s3.amazonaws.com", "acl": ""}')"
check "ACL para o grupo de entrega de logs do S3: fora" '80202 3 -' \
  "$(ct s3.amazonaws.com PutBucketAcl '{"bucketName": "dados", "AccessControlPolicy": {"AccessControlList": {"Grant": {"Grantee": {"xsi:type": "Group", "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery"}, "Permission": "WRITE"}}}, "acl": ""}')"
run_cases

echo "== Regras críticas: grupo de segurança aberto para a internet (100315 a 100318)"
check "22 aberta (só o pedido): nível 12" '100317 12 T1562.007' "$(sg_open 22 22)"
check "faixa 20 a 25 inclui a 22: nível 12" '100317 12 T1562.007' "$(sg_open 20 25)"
check "faixa 23 a 25: nível 10" '100315 10 T1562.007' "$(sg_open 23 25)"
check "0 a 65535: nível 12" '100317 12 T1562.007' "$(sg_open 0 65535)"
check "8080 aberta: nível 10" '100315 10 T1562.007' "$(sg_open 8080 8080)"
check "443 aberta: fora" '80202 3 -' "$(sg_open 443 443)"
check "80 e 443 abertas, em dois itens: fora" '80202 3 -' \
  "$(sg_ingress "[$(sg_item tcp 80 80 0.0.0.0/0), $(sg_item tcp 443 443 0.0.0.0/0)]")"
check "faixa 80 a 443 (não é só a 80 nem só a 443): nível 10" '100315 10 T1562.007' "$(sg_open 80 443)"
check "22 para a rede interna e 443 para a internet: fora" '80202 3 -' \
  "$(sg_ingress "[$(sg_item tcp 22 22 10.0.0.0/8), $(sg_item tcp 443 443 0.0.0.0/0)]")"
check "22 com duas faixas, uma delas a internet: nível 12" '100317 12 T1562.007' \
  "$(sg_ingress '{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "groups": {}, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}, {"cidrIp": "0.0.0.0/0", "description": "temporario {teste}"}]}, "ipv6Ranges": {}, "prefixListIds": {}}')"
check "22 para ::/0: nível 12" '100317 12 T1562.007' \
  "$(sg_ingress '{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "groups": {}, "ipRanges": {}, "ipv6Ranges": {"items": {"cidrIpv6": "::/0"}}, "prefixListIds": {}}')"
check "todo o tráfego (-1): nível 12" '100316 12 T1562.007' \
  "$(sg_ingress '{"ipProtocol": "-1", "groups": {}, "ipRanges": {"items": {"cidrIp": "0.0.0.0/0"}}, "ipv6Ranges": {}, "prefixListIds": {}}')"
check "UDP 53 aberta: nível 10" '100315 10 T1562.007' "$(sg_ingress "$(sg_item udp 53 53 0.0.0.0/0)")"
check "ICMP aberto: fora" '80202 3 -' "$(sg_ingress "$(sg_item icmp 8 -1 0.0.0.0/0)")"
check "3306 aberta, com a resposta do CloudTrail (um item por faixa): nível 12" '100318 12 T1562.007' \
  "$(sg_ingress "$(sg_item tcp 3306 3306 0.0.0.0/0)" '{"requestId": "r0", "_return": true, "securityGroupRuleSet": {"items": {"groupOwnerId": "'"$ACCOUNT_A"'", "groupId": "sg-0exemplo", "securityGroupRuleId": "sgr-0exemplo", "isEgress": false, "ipProtocol": "tcp", "fromPort": 3306, "toPort": 3306, "cidrIpv4": "0.0.0.0/0"}}}')"
check "ModifySecurityGroupRules com a 5432 para a internet: nível 12" '100318 12 T1562.007' \
  "$(sg_modify '{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIpv4": "0.0.0.0/0", "Description": ""}')"
check "ModifySecurityGroupRules para a rede interna: fora" '80200 0 -' \
  "$(sg_modify '{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIpv4": "10.0.0.0/8", "Description": ""}')"
check "regra duplicada (erro): fica com o Wazuh" '80203 4 -' "$(ERROR=Client.InvalidPermission.Duplicate sg_open 22 22)"
for port in 22 445 2375 3389; do
  check "administração, $port aberta: nível 12" '100317 12 T1562.007' "$(sg_open "$port" "$port")"
  check "administração, faixa $((port - 1)) a $((port + 1)): nível 12" '100317 12 T1562.007' "$(sg_open $((port - 1)) $((port + 1)))"
  check "vizinha $((port - 1)): nível 10" '100315 10 T1562.007' "$(sg_open $((port - 1)) $((port - 1)))"
  check "vizinha $((port + 1)): nível 10" '100315 10 T1562.007' "$(sg_open $((port + 1)) $((port + 1)))"
done
for port in 1433 1521 3306 5432 6379 9200 11211 27017; do
  check "banco, $port aberta: nível 12" '100318 12 T1562.007' "$(sg_open "$port" "$port")"
  check "banco, faixa $((port - 1)) a $((port + 1)): nível 12" '100318 12 T1562.007' "$(sg_open $((port - 1)) $((port + 1)))"
  check "vizinha $((port - 1)): nível 10" '100315 10 T1562.007' "$(sg_open $((port - 1)) $((port - 1)))"
  check "vizinha $((port + 1)): nível 10" '100315 10 T1562.007' "$(sg_open $((port + 1)) $((port + 1)))"
done
run_cases

echo "== Regras críticas: snapshot público, domínio, organização e WAF (100319 a 100323)"
check "snapshot do EBS para o grupo all: nível 12" '100319 12 T1537' \
  "$(ct ec2.amazonaws.com ModifySnapshotAttribute '{"snapshotId": "snap-0exemplo", "createVolumePermission": {"add": {"items": {"group": "all"}}}, "attributeType": "CREATE_VOLUME_PERMISSION"}')"
check "snapshot do EBS para outra conta: fora" '80202 3 -' \
  "$(ct ec2.amazonaws.com ModifySnapshotAttribute '{"snapshotId": "snap-0exemplo", "createVolumePermission": {"add": {"items": {"userId": "'"$ACCOUNT_B"'"}}}, "attributeType": "CREATE_VOLUME_PERMISSION"}')"
check "snapshot do EBS deixa de ser público: fora" '80202 3 -' \
  "$(ct ec2.amazonaws.com ModifySnapshotAttribute '{"snapshotId": "snap-0exemplo", "createVolumePermission": {"remove": {"items": {"group": "all"}}}, "attributeType": "CREATE_VOLUME_PERMISSION"}')"
check "AMI pública (com outra conta junto): nível 12" '100319 12 T1537' \
  "$(ct ec2.amazonaws.com ModifyImageAttribute '{"imageId": "ami-0exemplo", "launchPermission": {"add": {"items": [{"userId": "'"$ACCOUNT_B"'"}, {"group": "all"}]}}, "attributeType": "launchPermission"}')"
check "snapshot do RDS público: nível 12" '100319 12 T1537' \
  "$(ct rds.amazonaws.com ModifyDBSnapshotAttribute '{"dBSnapshotIdentifier": "banco", "attributeName": "restore", "valuesToAdd": "all"}')"
check "snapshot de cluster do RDS público, com outra conta junto: nível 12" '100319 12 T1537' \
  "$(ct rds.amazonaws.com ModifyDBClusterSnapshotAttribute '{"dBClusterSnapshotIdentifier": "banco", "attributeName": "restore", "valuesToAdd": ["'"$ACCOUNT_B"'", "all"]}')"
check "snapshot de cluster do RDS para outra conta: fora" '80200 0 -' \
  "$(ct rds.amazonaws.com ModifyDBClusterSnapshotAttribute '{"dBClusterSnapshotIdentifier": "banco", "attributeName": "restore", "valuesToAdd": "'"$ACCOUNT_B"'"}')"
check "domínio destravado para transferência: nível 12" '100320 12 T1584.001' \
  "$(ct route53domains.amazonaws.com DisableDomainTransferLock '{"domainName": "exemplo.com.br"}')"
check "domínio passado para outra conta: nível 12" '100320 12 T1584.001' \
  "$(ct route53domains.amazonaws.com TransferDomainToAnotherAwsAccount '{"domainName": "exemplo.com.br", "accountId": "'"$ACCOUNT_B"'"}')"
check "registro DNS alterado no Route 53: fora" '80202 3 -' \
  "$(ct route53.amazonaws.com ChangeResourceRecordSets '{"hostedZoneId": "Z0EXEMPLO"}')"
check "a conta sai da organização: nível 12" '100321 12 T1484' "$(ct organizations.amazonaws.com LeaveOrganization "$NONE")"
check "SCP desanexada: nível 12" '100321 12 T1484' \
  "$(ct organizations.amazonaws.com DetachPolicy '{"policyId": "p-exemplo", "targetId": "'"$ACCOUNT_A"'"}')"
check "DeletePolicy do IAM (mesmo nome, outro serviço): fora" '80202 3 -' \
  "$(ct iam.amazonaws.com DeletePolicy '{"policyArn": "arn:aws:iam::'"$ACCOUNT_A"':policy/app"}')"
check "Web ACL apagada: nível 10" '100322 10 T1562.008' "$(ct wafv2.amazonaws.com DeleteWebACL '{"name": "painel", "scope": "REGIONAL"}')"
check "log do WAF desligado: nível 10" '100322 10 T1562.008' \
  "$(ct wafv2.amazonaws.com DeleteLoggingConfiguration '{"resourceArn": "arn:aws:wafv2:sa-east-1:'"$ACCOUNT_A"':regional/webacl/painel/0000"}')"
check "Web ACL desassociada (WAF clássico regional): nível 10" '100322 10 T1562.008' \
  "$(ct waf-regional.amazonaws.com DisassociateWebACL '{"resourceArn": "arn:aws:elasticloadbalancing:sa-east-1:'"$ACCOUNT_A"':loadbalancer/app/painel/0000"}')"
check "regras da Web ACL alteradas: nível 7" '100323 7 T1562.007' "$(ct wafv2.amazonaws.com UpdateWebACL '{"name": "painel", "scope": "REGIONAL"}')"
check "IPSet do WAF alterado: nível 7" '100323 7 T1562.007' "$(ct wafv2.amazonaws.com UpdateIPSet '{"name": "bloqueio", "scope": "REGIONAL"}')"
check "UpdateWebACL negado: fica com o Wazuh" '80250 5 -' \
  "$(ERROR=AccessDenied ct wafv2.amazonaws.com UpdateWebACL '{"name": "painel", "scope": "REGIONAL"}')"
check "Web ACL só lida: fora" '80200 0 -' "$(READ_ONLY=true ct wafv2.amazonaws.com GetWebACL '{"name": "painel", "scope": "REGIONAL"}')"
run_cases

echo "== Regras do consenso: trilha, Config, flow logs e GuardDuty (100325 a 100329)"
check "UpdateTrail (fora da lista do Wazuh): nível 10" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com UpdateTrail '{"name": "trilha", "s3BucketName": "outro-bucket", "isMultiRegionTrail": false}')"
check "a root altera a trilha: a específica vale sobre a da root no empate (vem antes no arquivo)" '100325 10 T1562.008' \
  "$(WHO=root ct cloudtrail.amazonaws.com UpdateTrail '{"name": "trilha"}')"
check "seletor que continua gravando tudo: nível 10" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "eventSelectors": {"readWriteType": "All", "includeManagementEvents": true, "dataResources": {}, "excludeManagementEventSources": {}}}')"
check "seletor básico com a resposta trazendo advancedEventSelectors vazio: nível 10, não 12" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "eventSelectors": {"readWriteType": "All", "includeManagementEvents": true}}' \
    '{"trailARN": "arn:aws:cloudtrail:sa-east-1:'"$ACCOUNT_A"':trail/trilha", "eventSelectors": {"readWriteType": "All", "includeManagementEvents": true}, "advancedEventSelectors": null}')"
check "seletor que só grava escrita (WriteOnly): nível 10" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "eventSelectors": {"readWriteType": "WriteOnly", "includeManagementEvents": true}}')"
check "seletor sem eventos de gerenciamento: nível 12" '100326 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "eventSelectors": {"readWriteType": "All", "includeManagementEvents": false, "dataResources": {}}}')"
check "seletor só de leitura (as escritas deixam de ser gravadas): nível 12" '100326 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "eventSelectors": {"readWriteType": "ReadOnly", "includeManagementEvents": true}}')"
check "seletores avançados só com eventos de dados (o registro traz eventCategory Management): nível 12" '100326 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "advancedEventSelectors": {"name": "dados", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::S3::Object"}]}}')"
check "seletores avançados só de dados, repetidos na resposta: nível 12" '100326 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "advancedEventSelectors": {"name": "dados", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::S3::Object"}]}}' \
    '{"trailARN": "arn:aws:cloudtrail:sa-east-1:'"$ACCOUNT_A"':trail/trilha", "advancedEventSelectors": {"name": "dados", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::S3::Object"}]}}')"
check "dois seletores avançados, os dois só de dados: nível 12" '100326 12 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "advancedEventSelectors": [{"name": "objetos", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::S3::Object"}]}, {"name": "funcoes", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::Lambda::Function"}]}]}')"
check "seletor avançado de gerenciamento, repetido na resposta: nível 10" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "advancedEventSelectors": {"name": "gerenciamento", "fieldSelectors": {"field": "eventCategory", "equals": "Management"}}}' \
    '{"trailARN": "arn:aws:cloudtrail:sa-east-1:'"$ACCOUNT_A"':trail/trilha", "advancedEventSelectors": {"name": "gerenciamento", "fieldSelectors": {"field": "eventCategory", "equals": "Management"}}}')"
check "seletores avançados com a categoria Management: nível 10" '100325 10 T1562.008' \
  "$(ct cloudtrail.amazonaws.com PutEventSelectors '{"trailName": "trilha", "advancedEventSelectors": [{"name": "gerenciamento", "fieldSelectors": {"field": "eventCategory", "equals": "Management"}}, {"name": "dados", "fieldSelectors": [{"field": "eventCategory", "equals": "Data"}, {"field": "resources.type", "equals": "AWS::S3::Object"}]}]}')"
check "UpdateTrail negado (fora da lista do Wazuh): nível 0, como antes" '80200 0 -' \
  "$(ERROR=AccessDenied ct cloudtrail.amazonaws.com UpdateTrail '{"name": "trilha"}')"
check "trilha só lida (GetEventSelectors): fora" '80200 0 -' \
  "$(READ_ONLY=true ct cloudtrail.amazonaws.com GetEventSelectors '{"trailName": "trilha"}')"
check "gravador do Config parado: nível 10" '100327 10 T1562.008' \
  "$(ct config.amazonaws.com StopConfigurationRecorder '{"configurationRecorderName": "default"}')"
check "gravador do Config apagado: nível 10" '100327 10 T1562.008' \
  "$(ct config.amazonaws.com DeleteConfigurationRecorder '{"configurationRecorderName": "default"}')"
check "canal de entrega do Config apagado: nível 10" '100327 10 T1562.008' \
  "$(ct config.amazonaws.com DeleteDeliveryChannel '{"deliveryChannelName": "default"}')"
check "gravador do Config ligado: fora" '80202 3 -' \
  "$(ct config.amazonaws.com StartConfigurationRecorder '{"configurationRecorderName": "default"}')"
check "parar o Config, negado: fica com o Wazuh" '80250 5 -' \
  "$(ERROR=AccessDenied ct config.amazonaws.com StopConfigurationRecorder '{"configurationRecorderName": "default"}')"
check "flow logs apagados (fora da lista do Wazuh): nível 10" '100328 10 T1562.008' \
  "$(ct ec2.amazonaws.com DeleteFlowLogs '{"DeleteFlowLogsRequest": {"FlowLogId": {"content": "fl-0exemplo", "tag": 1}}}')"
check "flow logs criados: fora" '80200 0 -' \
  "$(ct ec2.amazonaws.com CreateFlowLogs '{"CreateFlowLogsRequest": {"ResourceId": {"content": "vpc-0exemplo", "tag": 1}}}')"
check "apagar flow logs, negado: fora" '80200 0 -' \
  "$(ERROR=Client.UnauthorizedOperation ct ec2.amazonaws.com DeleteFlowLogs '{"DeleteFlowLogsRequest": {"FlowLogId": {"content": "fl-0exemplo", "tag": 1}}}')"
check "plano do GuardDuty desligado no detector (feature DISABLED): nível 7" '100329 7 T1562.001' \
  "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "features": [{"name": "S3_DATA_EVENTS", "status": "DISABLED"}, {"name": "EBS_MALWARE_PROTECTION", "status": "ENABLED"}]}')"
check "fonte de dados do GuardDuty desligada (dataSources): nível 7" '100329 7 T1562.001' \
  "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "dataSources": {"s3Logs": {"enable": false}}}')"
check "planos do GuardDuty ligados: fora" '80200 0 -' \
  "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "features": {"name": "RUNTIME_MONITORING", "status": "ENABLED"}}')"
check "o detector inteiro desligado, com planos junto: a 100312 vale (nível 12)" '100312 12 T1562.001' \
  "$(ct guardduty.amazonaws.com UpdateDetector '{"detectorId": "d0", "enable": false, "features": {"name": "S3_DATA_EVENTS", "status": "DISABLED"}}')"
run_cases

echo "== Regras do consenso: IAM e MFA (100330 a 100336)"
check "usuário IAM criado: nível 7" '100330 7 T1136.003' "$(ct iam.amazonaws.com CreateUser '{"userName": "novo"}')"
check "criar usuário, negado: fica com o Wazuh" '80250 5 -' "$(ERROR=AccessDenied ct iam.amazonaws.com CreateUser '{"userName": "novo"}')"
check "senha de console criada para um usuário: nível 8" '100331 8 T1098.001' \
  "$(ct iam.amazonaws.com CreateLoginProfile '{"userName": "ops", "passwordResetRequired": false}')"
check "senha de console trocada pelo administrador: nível 8" '100331 8 T1098.001' \
  "$(ct iam.amazonaws.com UpdateLoginProfile '{"userName": "ops", "passwordResetRequired": false}')"
check "o usuário troca a própria senha (ChangePassword): fora" '80202 3 -' "$(ct iam.amazonaws.com ChangePassword "$NONE")"
check "senha de console apagada: fora" '80202 3 -' "$(ct iam.amazonaws.com DeleteLoginProfile '{"userName": "ops"}')"
check "usuário IAM cria chave para outro usuário: nível 8" '100332 8 T1098.001' \
  "$(WHO=usuario-chave ct iam.amazonaws.com CreateAccessKey '{"userName": "ops"}')"
check "usuário IAM cria a própria chave, nomeando a si mesmo: fora" '80202 3 -' \
  "$(WHO=usuario-chave ct iam.amazonaws.com CreateAccessKey '{"userName": "dev"}')"
check "usuário IAM com nome que começa igual (dev e dev2): é outro usuário, nível 8" '100332 8 T1098.001' \
  "$(WHO=usuario-chave ct iam.amazonaws.com CreateAccessKey '{"userName": "dev2"}')"
check "sessão do IAM Identity Center cria chave para um usuário: nível 8" '100332 8 T1098.001' \
  "$(WHO=sso ct iam.amazonaws.com CreateAccessKey '{"userName": "dev"}')"
check "criar chave para outro usuário, negado: fica com o Wazuh" '80250 5 -' \
  "$(WHO=sso ERROR=AccessDenied ct iam.amazonaws.com CreateAccessKey '{"userName": "dev"}')"
check "política inline posta num usuário: nível 7" '100333 7 T1098.003' \
  "$(iam_policy PutUserPolicy "$(statement '{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')")"
check "política inline posta num papel (comum na infraestrutura como código): fora" '80202 3 -' \
  "$(iam_policy PutRolePolicy "$(statement '{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')")"
check "política inline de administrador num grupo: a 100306 vale (nível 12)" '100306 12 T1098.003' \
  "$(iam_policy PutGroupPolicy "$admin")"
check "MFA de um usuário desativado: nível 10" '100334 10 T1556.006' \
  "$(ct iam.amazonaws.com DeactivateMFADevice '{"userName": "ops", "serialNumber": "arn:aws:iam::'"$ACCOUNT_A"':mfa/ops"}')"
check "MFA desativado pela root: nível 12 (vale sobre a da root, 100324)" '100335 12 T1556.006' \
  "$(WHO=root ct iam.amazonaws.com DeactivateMFADevice '{"serialNumber": "arn:aws:iam::'"$ACCOUNT_A"':mfa/root-account-mfa-device"}')"
check "MFA ativado: fora" '80202 3 -' \
  "$(ct iam.amazonaws.com EnableMFADevice '{"userName": "ops", "serialNumber": "arn:aws:iam::'"$ACCOUNT_A"':mfa/ops"}')"
check "desativar MFA, negado: fica com o Wazuh" '80250 5 -' \
  "$(ERROR=AccessDenied ct iam.amazonaws.com DeactivateMFADevice '{"userName": "ops", "serialNumber": "arn:aws:iam::'"$ACCOUNT_A"':mfa/ops"}')"
check "provedor SAML criado: nível 10" '100336 10 T1484.002' \
  "$(ct iam.amazonaws.com CreateSAMLProvider '{"name": "idp-exemplo", "sAMLMetadataDocument": "<metadados>"}')"
check "metadados do provedor SAML trocados: nível 10" '100336 10 T1484.002' \
  "$(ct iam.amazonaws.com UpdateSAMLProvider '{"sAMLProviderArn": "arn:aws:iam::'"$ACCOUNT_A"':saml-provider/idp-exemplo"}')"
check "provedor SAML apagado: fora" '80202 3 -' \
  "$(ct iam.amazonaws.com DeleteSAMLProvider '{"sAMLProviderArn": "arn:aws:iam::'"$ACCOUNT_A"':saml-provider/idp-exemplo"}')"
run_cases

echo "== Regras do consenso: KMS, bloqueio de acesso público do S3 e user data (100337 a 100340)"
check "chave do KMS agendada para exclusão (fora da lista do Wazuh): nível 10" '100337 10 T1485' \
  "$(ct kms.amazonaws.com ScheduleKeyDeletion '{"keyId": "0exemplo-0000", "pendingWindowInDays": 7}')"
check "chave do KMS desligada: nível 10" '100337 10 T1485' "$(ct kms.amazonaws.com DisableKey '{"keyId": "0exemplo-0000"}')"
check "exclusão da chave cancelada: fora" '80200 0 -' "$(ct kms.amazonaws.com CancelKeyDeletion '{"keyId": "0exemplo-0000"}')"
check "agendar a exclusão, negado: fora" '80200 0 -' \
  "$(ERROR=AccessDeniedException ct kms.amazonaws.com ScheduleKeyDeletion '{"keyId": "0exemplo-0000", "pendingWindowInDays": 7}')"
check "bloqueio de acesso público da conta apagado: nível 10" '100338 10 T1562' \
  "$(ct s3.amazonaws.com DeleteAccountPublicAccessBlock '{"Host": "'"$ACCOUNT_A"'.s3-control.sa-east-1.amazonaws.com"}')"
check "bloqueio da conta com uma opção em false: nível 10" '100338 10 T1562' \
  "$(ct s3.amazonaws.com PutAccountPublicAccessBlock '{"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": true}}')"
check "bloqueio da conta todo ligado: fora" '80200 0 -' \
  "$(ct s3.amazonaws.com PutAccountPublicAccessBlock '{"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}')"
check "bloqueio de um bucket apagado: nível 7" '100339 7 T1562' \
  "$(ct s3.amazonaws.com DeleteBucketPublicAccessBlock '{"bucketName": "dados", "Host": "dados.s3.amazonaws.com", "publicAccessBlock": ""}')"
check "bloqueio de um bucket afrouxado: nível 7" '100339 7 T1562' \
  "$(ct s3.amazonaws.com PutBucketPublicAccessBlock '{"PublicAccessBlockConfiguration": {"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/", "RestrictPublicBuckets": false, "BlockPublicPolicy": true, "BlockPublicAcls": true, "IgnorePublicAcls": true}, "bucketName": "dados", "Host": "dados.s3.amazonaws.com", "publicAccessBlock": ""}')"
check "bloqueio de um bucket todo ligado (o que a infraestrutura como código faz): fora" '80200 0 -' \
  "$(ct s3.amazonaws.com PutBucketPublicAccessBlock '{"PublicAccessBlockConfiguration": {"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/", "RestrictPublicBuckets": true, "BlockPublicPolicy": true, "BlockPublicAcls": true, "IgnorePublicAcls": true}, "bucketName": "dados", "Host": "dados.s3.amazonaws.com", "publicAccessBlock": ""}')"
check "user data de instância trocado: nível 10" '100340 10 T1059' \
  "$(ct ec2.amazonaws.com ModifyInstanceAttribute '{"instanceId": "i-0exemplo", "userData": "<sensitiveDataRemoved>"}')"
check "tipo de instância trocado: fora" '80202 3 -' \
  "$(ct ec2.amazonaws.com ModifyInstanceAttribute '{"instanceId": "i-0exemplo", "instanceType": {"value": "t3.large"}}')"
run_cases

echo "== Regras do consenso: Bedrock, um evento (100345 a 100348)"
check "chave AKIA pede a liberação de um modelo: nível 12" '100345 12 T1496' \
  "$(WHO=usuario-chave READ_ONLY=true ct bedrock.amazonaws.com GetFoundationModelAvailability '{"modelId": "exemplo.modelo-v1:0"}')"
check "chave AKIA preenche o caso de uso do modelo: nível 12" '100345 12 T1496' \
  "$(WHO=usuario-chave ct bedrock.amazonaws.com PutUseCaseForModelAccess '{"formData": "exemplo"}')"
check "chave de API do Bedrock (sem accessKeyId) aceita o acordo do modelo: nível 12" '100345 12 T1496' \
  "$(WHO=chave-api EXTRA=', "additionalEventData": {"callWithBearerToken": true}' ct bedrock.amazonaws.com CreateFoundationModelAgreement '{"modelId": "exemplo.modelo-v1:0", "offerToken": "x"}')"
check "credencial temporária tirada da chave (GetSessionToken, fora do console) pede a liberação: nível 12" '100345 12 T1496' \
  "$(WHO=usuario-sessao ct bedrock.amazonaws.com PutUseCaseForModelAccess '{"formData": "exemplo"}')"
check "usuário federado (GetFederationToken) aceita o acordo do modelo: nível 12" '100345 12 T1496' \
  "$(WHO=federado ct bedrock.amazonaws.com CreateFoundationModelAgreement '{"modelId": "exemplo.modelo-v1:0", "offerToken": "x"}')"
check "o mesmo usuário pela sessão do console (sessionCredentialFromConsole): fora" '80200 0 -' \
  "$(WHO=usuario-console READ_ONLY=true ct bedrock.amazonaws.com GetFoundationModelAvailability '{"modelId": "exemplo.modelo-v1:0"}')"
check "pedido negado com a credencial temporária: fora" '80200 0 -' \
  "$(WHO=usuario-sessao ERROR=AccessDeniedException ct bedrock.amazonaws.com PutUseCaseForModelAccess '{"formData": "exemplo"}')"
check "a sessão do IAM Identity Center no console: fora" '80200 0 -' \
  "$(WHO=sso ct bedrock.amazonaws.com PutUseCaseForModelAccess '{"formData": "exemplo"}')"
check "registro das invocações do Bedrock apagado: nível 10" '100346 10 T1562.008' \
  "$(ct bedrock.amazonaws.com DeleteModelInvocationLoggingConfiguration "$NONE")"
check "registro das invocações do Bedrock posto: fora" '80200 0 -' \
  "$(ct bedrock.amazonaws.com PutModelInvocationLoggingConfiguration '{"loggingConfig": {"textDataDeliveryEnabled": true}}')"
check "guardrail do Bedrock apagado: nível 7" '100347 7 T1562.001' \
  "$(ct bedrock.amazonaws.com DeleteGuardrail '{"guardrailIdentifier": "gr-exemplo"}')"
check "chave de API do Bedrock criada: nível 8" '100348 8 T1098.001' \
  "$(ct iam.amazonaws.com CreateServiceSpecificCredential '{"userName": "BedrockAPIKey-exemplo", "serviceName": "bedrock.amazonaws.com", "credentialAgeDays": 36500}')"
check "credencial específica de outro serviço (CodeCommit): fora" '80200 0 -' \
  "$(ct iam.amazonaws.com CreateServiceSpecificCredential '{"userName": "dev", "serviceName": "codecommit.amazonaws.com"}')"
run_cases

# Uma sessão do logtest por chamada: as contagens valem só dentro dela. As identidades variam pelo WHO e a conta pelo
# ACCOUNT; cada leitura é de um segredo (ou parâmetro) diferente, salvo quando o caso diz o contrário.
secret_reads() { # <n> [segredos distintos, em ciclo]
  local i
  for ((i = 0; i < $1; i++)); do
    READ_ONLY=true ct secretsmanager.amazonaws.com GetSecretValue "{\"secretId\": \"app/segredo-$((i % ${2:-$1}))\"}"
  done
}
parameter_reads() { # <n> [true|false]: o withDecryption
  local i
  for ((i = 0; i < $1; i++)); do
    READ_ONLY=true ct ssm.amazonaws.com GetParameter "{\"name\": \"/app/parametro-$i\", \"withDecryption\": ${2:-true}}"
  done
}
invocations() { # <n>
  local i
  for ((i = 0; i < $1; i++)); do READ_ONLY=true ct bedrock.amazonaws.com InvokeModel '{"modelId": "exemplo.modelo-v1:0"}'; done
}
mass_secrets="100342 10 T1555"
mass_parameters="100344 10 T1555"
bedrock_volume="100350 10 T1496"

echo "== Regras do consenso: segredos lidos em massa (100341 a 100344, contagem de 10 e de 20 em 300 s)"
out=$(WHO=usuario-chave secret_reads 9 | logtest_levels)
expect "9 segredos diferentes pela mesma chave: só a base, abaixo do corte (nível 3)" "9 100341" \
  "$(count "100341 3 -" "$out") $(rules_in "$out")"
out=$(WHO=usuario-chave secret_reads 10 | logtest_levels)
expect "o 10º segredo diferente em 5 min alerta: nível 10, T1555" "$mass_secrets" "$(tail -n 1 <<<"$out")"
out=$(WHO=usuario-chave secret_reads 30 | logtest_levels)
expect "30 segredos diferentes: um alerta a cada 10 (a contagem recomeça)" 3 "$(count "$mass_secrets" "$out")"
out=$(WHO=usuario-chave secret_reads 40 1 | logtest_levels)
expect "o mesmo segredo lido 40 vezes: nunca conta" "100341" "$(rules_in "$out")"
# O different_field não conta segredos distintos (semântica documentada no XML, na arquitetura e no SC-0029): 9
# leituras de um segredo e 1 de outro já completam a contagem, e o laço num segredo com um segundo a cada 10 leituras
# alerta a cada vez.
out=$({ WHO=usuario-chave secret_reads 9 1; WHO=usuario-chave secret_reads 2 2 | tail -n 1; } | logtest_levels)
expect "9 leituras de um segredo e 1 de outro: alerta (2 segredos bastam)" "$mass_secrets" "$(tail -n 1 <<<"$out")"
out=$(for _ in 1 2 3; do WHO=usuario-chave secret_reads 9 1; WHO=usuario-chave secret_reads 2 2 | tail -n 1; done | logtest_levels)
expect "laço de 9 + 1, três vezes: um alerta a cada volta" 3 "$(count "$mass_secrets" "$out")"
out=$(WHO=usuario-chave secret_reads 17 2 | logtest_levels)
expect "dois segredos alternados, 17 leituras: sem contagem" "100341" "$(rules_in "$out")"
out=$(WHO=usuario-chave secret_reads 18 2 | logtest_levels)
expect "dois segredos alternados: alerta na 18ª leitura" "$mass_secrets" "$(tail -n 1 <<<"$out")"
out=$(WHO=sso secret_reads 10 | logtest_levels)
expect "sessão do IAM Identity Center: conta" 1 "$(count "$mass_secrets" "$out")"
out=$(WHO=usuario-console secret_reads 10 | logtest_levels)
expect "usuário IAM pelo console: conta" 1 "$(count "$mass_secrets" "$out")"
out=$(WHO=papel-instancia secret_reads 20 | logtest_levels)
expect "papel de instância (carga de trabalho): fora, nem a base" "80200" "$(rules_in "$out")"
out=$(WHO=sessao FROM=$NODE_IP secret_reads 3 | logtest_levels)
expect "o papel de leitura do nó: segue silenciado (100200)" "100200" "$(rules_in "$out")"
out=$({ WHO=usuario-chave secret_reads 5; WHO=ops secret_reads 5; } | logtest_levels)
expect "5 + 5 de identidades diferentes: sem contagem" "100341" "$(rules_in "$out")"
out=$({ WHO=usuario-chave secret_reads 5; ACCOUNT=$ACCOUNT_B WHO=usuario-chave secret_reads 5; } | logtest_levels)
expect "5 + 5 da mesma identidade em contas diferentes: sem contagem" "100341" "$(rules_in "$out")"
out=$(WHO=usuario-chave ERROR=AccessDeniedException secret_reads 12 | logtest_levels)
expect "leituras negadas: fora" "80200" "$(rules_in "$out")"
out=$(WHO=usuario-chave-servico secret_reads 1 | logtest_levels)
expect "leitura feita por um serviço da AWS em nome de alguém: fora" "80200" "$(rules_in "$out")"
out=$(WHO=usuario-chave parameter_reads 19 | logtest_levels)
expect "19 parâmetros cifrados: só a base" "19 100343" "$(count "100343 3 -" "$out") $(rules_in "$out")"
out=$(WHO=usuario-chave parameter_reads 20 | logtest_levels)
expect "o 20º parâmetro cifrado em 5 min alerta: nível 10, T1555" "$mass_parameters" "$(tail -n 1 <<<"$out")"
out=$(WHO=usuario-chave parameter_reads 25 false | logtest_levels)
expect "parâmetros lidos sem decifrar: fora" "80200" "$(rules_in "$out")"
out=$(WHO=papel-instancia parameter_reads 25 | logtest_levels)
expect "papel de instância lendo parâmetros cifrados: fora" "80200" "$(rules_in "$out")"
out=$({ WHO=usuario-chave parameter_reads 10; ACCOUNT=$ACCOUNT_B WHO=usuario-chave parameter_reads 10; } | logtest_levels)
expect "10 + 10 em contas diferentes: sem contagem" "100343" "$(rules_in "$out")"

echo "== Regras do consenso: invocações do Bedrock com credencial de usuário fora do console (100349 e 100350, 200 em 600 s)"
out=$(WHO=usuario-chave invocations 199 | logtest_levels)
expect "199 invocações pela mesma chave AKIA: só a base, abaixo do corte" "199 100349" \
  "$(count "100349 3 -" "$out") $(rules_in "$out")"
out=$(WHO=usuario-chave invocations 200 | logtest_levels)
expect "a 200ª alerta: nível 10, T1496" "$bedrock_volume" "$(tail -n 1 <<<"$out")"
out=$(WHO=chave-api EXTRA=', "additionalEventData": {"callWithBearerToken": true}' invocations 200 | logtest_levels)
expect "chave de API do Bedrock (sem accessKeyId): conta" 1 "$(count "$bedrock_volume" "$out")"
out=$(WHO=usuario-sessao invocations 200 | logtest_levels)
expect "credencial temporária tirada da chave (GetSessionToken, fora do console): conta" 1 "$(count "$bedrock_volume" "$out")"
out=$(WHO=federado invocations 200 | logtest_levels)
expect "usuário federado (GetFederationToken): conta" 1 "$(count "$bedrock_volume" "$out")"
out=$(WHO=usuario-console invocations 200 | logtest_levels)
expect "o usuário pela sessão do console (sessionCredentialFromConsole): fora" "80200" "$(rules_in "$out")"
out=$(WHO=papel-instancia invocations 200 | logtest_levels)
expect "papel de instância: fora" "80200" "$(rules_in "$out")"
out=$({ WHO=usuario-chave invocations 100; ACCOUNT=$ACCOUNT_B WHO=usuario-chave invocations 100; } | logtest_levels)
expect "100 + 100 em contas diferentes: sem contagem" "100349" "$(rules_in "$out")"
out=$({ WHO=usuario-chave invocations 100; WHO=ops invocations 100; } | logtest_levels)
expect "100 + 100 de usuários diferentes: sem contagem" "100349" "$(rules_in "$out")"
out=$(WHO=usuario-chave ERROR=ValidationException invocations 3 | logtest_levels)
expect "invocação com erro (a sondagem com parâmetro inválido): fora" "80200" "$(rules_in "$out")"


echo "== Regras críticas: o papel de leitura do nó não gera ruído"
for call in 's3.amazonaws.com GetBucketPolicy {"bucketName": "dados"}' 'guardduty.amazonaws.com GetDetector {"detectorId": "d0"}' \
  'ec2.amazonaws.com DescribeSecurityGroups {}' 'wafv2.amazonaws.com GetWebACL {"name": "painel"}' \
  'cloudtrail.amazonaws.com GetEventSelectors {"trailName": "trilha"}'; do
  read -r service event parameters <<<"$call"
  check "o nó lê $event pelo IP dele: nível 0" '100200 0 -' "$(WHO=sessao FROM=$NODE_IP READ_ONLY=true ct "$service" "$event" "$parameters")"
done
check "o nó entra no papel pelo IP dele: nível 0" '100201 0 -' \
  "$(reader_event web "$NODE_IP" sts.amazonaws.com AssumeRoleWithWebIdentity "$assume")"
check "a sessão do nó, de outro IP, tenta apagar a trilha (negado): a do papel" '100202 12 T1078.004' \
  "$(WHO=sessao FROM=$ATTACKER_IP ERROR=AccessDenied ct cloudtrail.amazonaws.com DeleteTrail '{"name": "trilha"}')"
check "a sessão do nó abre um bucket ao público e consegue (a negação da pilha quebrada): não é silenciada" '100314 12 T1530,T1537' \
  "$(WHO=sessao FROM=$NODE_IP bucket_policy '{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')"
check "o mesmo, de outro IP: empate no nível 12 com a 100202, vale a crítica (o arquivo dela vem antes)" '100314 12 T1530,T1537' \
  "$(WHO=sessao FROM=$ATTACKER_IP bucket_policy '{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::dados/*"}')"
run_cases

echo "== Papel de leitura sem o IP do nó no node.conf: só as regras de alteração"
docker cp "$work/rules-sem-ip/verax_reader_rules.xml" "$NAME:/var/ossec/etc/rules/verax_reader_rules.xml"
check "leitura do nó: fora das regras do papel" '80200 0 -' \
  "$(reader_event sessao "$NODE_IP" s3.amazonaws.com GetObject '{"bucketName":"trilha"}')"
check "a sessão de outro IP: sem o IP do nó, nenhum nível 12" '80200 0 -' \
  "$(reader_event sessao "$ATTACKER_IP" s3.amazonaws.com GetObject '{"bucketName":"trilha"}')"
check "a alteração do papel continua" '100204 5 -' \
  "$(reader_event usuario "$CUSTOMER_IP" iam.amazonaws.com UpdateAssumeRolePolicy "$role")"
run_cases

echo "== Guarda de versão: as mães das regras do papel são a cadeia do CloudTrail do Wazuh"
# As regras da cadeia (as de grupo aws_cloudtrail, sem as de frequência) e as mães declaradas no modelo, menos a base
# do módulo (80200). Uma versão nova do Wazuh com outra regra nessa cadeia derruba o teste até o modelo ser revisto.
chain=$(docker exec "$NAME" cat /var/ossec/ruleset/rules/0350-amazon_rules.xml | awk '
  /<rule id=/ { match($0, /id="[0-9]+"/); id = substr($0, RSTART + 4, RLENGTH - 5); frequency = ($0 ~ /frequency=/) }
  /<group>.*aws_cloudtrail/ && !frequency { print id }' | sort -u | paste -sd' ' -)
template=config/manager/rules/verax_reader_rules.xml.tmpl
parents=$(grep -oE '<if_sid>[^<]+' "$template" | sort -u)
expect "as seis regras com as mesmas mães" '6 1' "$(grep -c '<if_sid>' "$template") $(grep -c . <<<"$parents")"
expect "as mães são a base do módulo e a cadeia do CloudTrail" "$chain" \
  "$(tr ',' '\n' <<<"${parents//<if_sid>/}" | tr -d ' ' | grep -vx 80200 | sort -u | paste -sd' ' -)"

echo "== Guarda de versão: as regras críticas são filhas da mesma cadeia ou de outra regra crítica"
# Cada regra crítica tem as mesmas mães das regras do papel (conferidas acima) ou refina uma regra crítica de antes
# no arquivo (o Wazuh só aceita mãe já carregada). Uma mãe fora disso derruba o teste.
critical=config/manager/rules/verax_aws_critical_rules.xml
critical_ids=$(grep -oE '<rule id="[0-9]+"' "$critical" | grep -oE '[0-9]+')
expect "os IDs são da faixa 100300 a 100399, sem repetição" "" \
  "$(grep -vxE '1003[0-9]{2}' <<<"$critical_ids"; sort <<<"$critical_ids" | uniq -d)"
unexpected=$(awk -v chain="${parents//<if_sid>/}" '
  /<rule id=/ { if (current != "") seen[current] = 1; match($0, /id="[0-9]+"/); current = substr($0, RSTART + 4, RLENGTH - 5) }
  /<if_sid>/ {
    value = $0; sub(/.*<if_sid>/, "", value); sub(/<\/if_sid>.*/, "", value)
    if (value != chain && !(value in seen)) print value
  }' "$critical")
expect "toda mãe é a cadeia ou uma regra crítica já declarada" "" "$unexpected"

echo "== Guarda das contagens do consenso (os números documentados no arquivo e na arquitetura)"
expect "as três contagens, com o nível, a quantidade e a janela documentados, sem ignore" \
  '<rule id="100342" level="10" frequency="10" timeframe="300"> <rule id="100344" level="10" frequency="20" timeframe="300"> <rule id="100350" level="10" frequency="200" timeframe="600">' \
  "$(grep -oE '<rule id="[0-9]+"[^>]*frequency=[^>]*>' "$critical" | sort | paste -sd' ' -)"
expect "as mães das contagens são as três bases" \
  "<if_matched_sid>100341</if_matched_sid> <if_matched_sid>100343</if_matched_sid> <if_matched_sid>100349</if_matched_sid>" \
  "$(grep -oE '<if_matched_sid>[^<]+</if_matched_sid>' "$critical" | sort | paste -sd' ' -)"
expect "cada contagem só soma eventos da mesma conta e da mesma identidade" "3 3" \
  "$(grep -c '<same_field>aws.aws_account_id</same_field>' "$critical") $(grep -c '<same_field>aws.userIdentity.arn</same_field>' "$critical")"
expect "as bases ficam abaixo do corte dos alertas do nó (log_alert_level 5)" \
  '<rule id="100341" level="3"> <rule id="100343" level="3"> <rule id="100349" level="3">' \
  "$(grep -oE '<rule id="1003(41|43|49)"[^>]*>' "$critical" | sort | paste -sd' ' -)"

# --- logs das aplicações pelo CloudWatch Logs (verax_app_rules.xml) e injeção barrada pelo WAF (verax_aws_waf_rules.xml) ---

# O `location` com que o módulo aws-s3 entrega o que lê (o do CloudWatch Logs e o dos buckets).
CLOUDWATCH=Wazuh-AWS
# Por evento, "<regra> <nível> <MITRE> <alerta|sem-alerta>", com o `location` dado; "nenhuma - - sem-alerta" quando
# nenhuma regra casa. Só a fase 3 conta: o campo `level` de uma linha em JSON aparece decodificado na fase 2.
logtest_at() { # <location>
  docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest -l "$1" 2>&1 | awk '
    function flush() {
      if (started) print (rule == "" ? "nenhuma" : rule), (level == "" ? "-" : level), (mitre == "" ? "-" : mitre), (alert ? "alerta" : "sem-alerta")
      rule = ""; level = ""; mitre = ""; alert = 0; phase3 = 0
    }
    /\*\*Phase 1:/ { flush(); started = 1 }
    /\*\*Phase 3:/ { phase3 = 1 }
    phase3 && /^[[:space:]]+id: / { rule = $2 }
    phase3 && /^[[:space:]]+level: / { level = $2 }
    phase3 && /^[[:space:]]+mitre\.id: / { mitre = substr($0, index($0, ": ") + 2); gsub(/ /, "", mitre) }
    /^\*\*Alert to be generated/ { alert = 1 }
    END { flush() }' | tr -d "'[]"
}
# Como o run_cases, com o `location` dado e sem a coluna do alerta (o ignore das regras de SQL cala a repetição).
run_cases_at() { # <location>
  local out index=0 entry
  out=$(for entry in "${cases[@]}"; do printf '%s\n' "${entry##*|}"; done | logtest_at "$1" | cut -d' ' -f1-3)
  for entry in "${cases[@]}"; do
    index=$((index + 1))
    IFS='|' read -r description expected _ <<<"$entry"
    expect "$description" "$expected" "$(sed -n "${index}p" <<<"$out")"
  done
  cases=()
}
repeat_line() { # <n> <linha>
  local i
  for ((i = 0; i < $1; i++)); do printf '%s\n' "$2"; done
}

sql='100500 12 T1190'
column='100501 12 T1190'
mysql_json="{\"level\":50,\"msg\":\"falha na consulta\",\"err\":{\"type\":\"Error\",\"message\":\"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1'' at line 1\",\"code\":\"ER_PARSE_ERROR\",\"errno\":1064}}"

echo "== Logs das aplicações (CloudWatch Logs): erro de SQL (100500 e 100501)"
check "MySQL, em JSON: ER_PARSE_ERROR e a mensagem do servidor" "$sql" "$mysql_json"
check "MySQL, em texto: só o código" "$sql" '2026-11-01T10:00:00.000Z ERROR Error: ER_PARSE_ERROR: consulta recusada'
check "MySQL: XPATH syntax error (injeção baseada em erro, extractvalue)" "$sql" \
  "{\"level\":\"error\",\"msg\":\"Error: XPATH syntax error: '~5.7.44'\",\"code\":\"ER_UNKNOWN_ERROR\"}"
check "MySQL: UNION com número diferente de colunas" "$sql" \
  'Error: The used SELECT statements have a different number of columns'
check "PostgreSQL, em JSON (aspas escapadas)" "$sql" \
  "{\"level\":\"error\",\"msg\":\"error: syntax error at or near \\\"OR\\\"\",\"code\":\"42601\"}"
check "PostgreSQL: aspa sem fim" "$sql" "error: unterminated quoted string at or near \"' LIMIT 1\""
check "SQL Server: aspa sem fim" "$sql" "{\"level\":\"error\",\"msg\":\"Unclosed quotation mark after the character string ''.\"}"
check "Oracle: ORA-01756" "$sql" 'ORA-01756: quoted string not properly terminated'
check "MySQL, em JSON: ER_BAD_FIELD_ERROR" "$column" \
  "{\"level\":\"error\",\"err\":{\"code\":\"ER_BAD_FIELD_ERROR\",\"message\":\"Unknown column 'nome_x' in 'where clause'\"}}"
check "MySQL, em texto: coluna desconhecida na ordenação" "$column" "Error: Unknown column 'abc' in 'order clause'"
check "PostgreSQL, em JSON: a coluna não existe" "$column" "{\"level\":\"error\",\"msg\":\"column \\\"senha\\\" does not exist\"}"
check "PostgreSQL, em texto: a coluna não existe" "$column" 'ERROR:  column "senha" does not exist at character 8'
check "JSON inválido (SyntaxError) não é erro de SQL: a regra genérica do Wazuh" '1002 2 -' \
  '{"level":"error","msg":"SyntaxError: Unexpected token } in JSON at position 1"}'
check "conexão recusada pelo banco não é erro de SQL" '1002 2 -' '{"level":"error","msg":"Error: connect ECONNREFUSED 10.0.0.5:3306"}'
check "a palavra coluna solta, sem o formato da mensagem do banco" '1002 2 -' '{"level":"error","msg":"Unknown column in report"}'
check "uma consulta que deu certo, com SQL no log" 'nenhuma - -' "{\"level\":\"info\",\"msg\":\"consulta ok\",\"sql\":\"select * from t where syntax = 'x'\"}"
check "um evento de bucket com a mesma frase segue a cadeia da AWS (80200)" '80200 0 -' \
  "$(printf '{"integration": "aws", "aws": {"log_info": {"aws_account_alias": "", "log_file": "AWSLogs/%s/CloudTrail/sa-east-1/2026/11/01/t.json.gz", "s3bucket": "trilha-%s"}, "eventVersion": "1.08", "userIdentity": {"type": "IAMUser", "accountId": "%s", "userName": "dev"}, "eventTime": "2026-11-01T10:00:00Z", "eventSource": "rds-data.amazonaws.com", "eventName": "ExecuteStatement", "awsRegion": "sa-east-1", "sourceIPAddress": "%s", "errorCode": "BadRequestException", "errorMessage": "You have an error in your SQL syntax", "eventType": "AwsApiCall", "recipientAccountId": "%s", "source": "cloudtrail", "aws_account_id": "%s"}}' \
    "$ACCOUNT_A" "$ACCOUNT_A" "$ACCOUNT_A" "$CUSTOMER_IP" "$ACCOUNT_A" "$ACCOUNT_A")"
run_cases_at "$CLOUDWATCH"
check "a mesma linha de outro location (o arquivo de um agente): não casa" '1002 2 -' "$mysql_json"
run_cases_at /var/log/app/app.log
out=$(repeat_line 2 "$mysql_json" | logtest_at "$CLOUDWATCH")
expect "o ignore de 60 s: o segundo erro seguido casa e não vira alerta" "$sql alerta|$sql sem-alerta" "$(paste -sd'|' - <<<"$out")"

echo "== Logs das aplicações: rejeições não tratadas (100502 e 100503) e o Redis sem memória (100504)"
rejection='{"level":"error","event":"unhandledRejection","reason":"Error: timeout"}'
out=$({ repeat_line 2 "$rejection"; printf '%s\n' \
  "[UnhandledPromiseRejection: This error originated either by throwing inside of an async function] { code: 'ERR_UNHANDLED_REJECTION' }" \
  'Unhandled promise rejection: Error: timeout'; } | logtest_at "$CLOUDWATCH")
expect "4 rejeições em 10 min, de escritas diferentes: cada uma na 100502, nada mais" "100502" "$(rules_in "$out")"
expect "a 100502 fica abaixo do corte dos alertas do nó (log_alert_level 5)" "3 5" \
  "$(grep -oE '<rule id="100502" level="[0-9]+"' config/manager/rules/verax_app_rules.xml | grep -oE '[0-9]+"$' | tr -d '"') $alert_level"
out=$(repeat_line 10 "$rejection" | logtest_at "$CLOUDWATCH")
expect "a quinta vira a rajada: nível 10, sem MITRE" "100503 10 - alerta" "$(sed -n 5p <<<"$out")"
expect "a décima casa de novo dentro do ignore de 10 min: sem alerta" "100503 10 - sem-alerta" "$(sed -n 10p <<<"$out")"
out=$(printf '%s\n' "{\"level\":\"error\",\"msg\":\"ReplyError: OOM command not allowed when used memory > 'maxmemory'.\"}" \
  '{"level":"warn","msg":"Redis memory usage high: 90%"}' | logtest_at "$CLOUDWATCH")
expect "o Redis sem memória: nível 10; o aviso de memória alta, não" "100504 10 - alerta|nenhuma - - sem-alerta" \
  "$(paste -sd'|' - <<<"$out")"

echo "== Injeção barrada pelo WAF (100510 a 100512)"
# Um registro do WAF com a lista de grupos e os detalhes da regra que barrou, como o módulo o entrega.
waf_event() { # <conta> <ip> <ruleGroupList> <terminatingRuleMatchDetails> [ação]
  printf '{"integration": "aws", "aws": {"log_info": {"aws_account_alias": "", "log_file": "AWSLogs/%s/WAFLogs/sa-east-1/painel/2026/11/01/10/00/w.log.gz", "s3bucket": "aws-waf-logs-%s"}, "timestamp": 1793527200000, "formatVersion": 1, "webaclId": "arn:aws:wafv2:sa-east-1:%s:regional/webacl/painel/0000", "terminatingRuleId": "regra-do-cliente", "terminatingRuleType": "MANAGED_RULE_GROUP", "action": "%s", "terminatingRuleMatchDetails": %s, "httpSourceName": "ALB", "httpSourceId": "%s-app/painel/0000", "ruleGroupList": %s, "rateBasedRuleList": [], "nonTerminatingMatchingRules": [], "httpRequest": {"clientIp": "%s", "country": "BR", "headers": {"Host": "app.exemplo"}, "uri": "/api/v2/lookup", "args": "id=1", "httpVersion": "HTTP/1.1", "httpMethod": "GET", "requestId": "1-0000"}, "source": "waf"}}\n' \
    "$1" "$1" "$1" "${5:-BLOCK}" "$4" "$1" "$3" "$2"
}
terminated_by() { # <grupo> <regra>: o grupo de regras com a regra que barrou
  printf '[{"ruleGroupId": "AWS#%s", "terminatingRule": {"ruleId": "%s", "action": "BLOCK", "ruleMatchDetails": null}, "nonTerminatingMatchingRules": [], "excludedRules": null}]' "$1" "$2"
}
SQLI_DETAILS='[{"conditionType": "SQL_INJECTION", "sensitivityLevel": "LOW", "location": "QUERY_STRING", "matchedData": ["1", "or", "1"]}]'
sqli_block() { waf_event "$1" "$2" "$(terminated_by AWSManagedRulesSQLiRuleSet SQLi_QUERYARGUMENTS)" "$SQLI_DETAILS"; } # <conta> <ip>
injection='100510 8 T1190'
# Um IP por caso: na mesma sessão, cinco bloqueios de injeção do mesmo IP já seriam a rajada (100512).
check "o grupo de injeção de SQL da AWS barrou: nível 8, T1190" "$injection" "$(sqli_block "$ACCOUNT_A" 198.51.100.1)"
check "o padrão estendido do mesmo grupo, sem os detalhes" "$injection" \
  "$(waf_event "$ACCOUNT_A" 198.51.100.2 "$(terminated_by AWSManagedRulesSQLiRuleSet SQLiExtendedPatterns_BODY)" '[]')"
check "o XSS do grupo comum da AWS" "$injection" \
  "$(waf_event "$ACCOUNT_A" 198.51.100.3 "$(terminated_by AWSManagedRulesCommonRuleSet CrossSiteScripting_BODY)" '[]')"
check "a inspeção de injeção de SQL do próprio cliente (sem grupo)" '100511 8 T1190' \
  "$(waf_event "$ACCOUNT_A" 198.51.100.4 '[]' "$SQLI_DETAILS")"
check "a inspeção de XSS do próprio cliente" '100511 8 T1190' \
  "$(waf_event "$ACCOUNT_A" 198.51.100.5 '[]' '[{"conditionType": "XSS", "location": "BODY", "matchedData": ["<", "script"]}]')"
check "outro grupo da AWS barrou (entradas ruins conhecidas): o bloqueio do Wazuh" '80442 3 -' \
  "$(waf_event "$ACCOUNT_A" "$ATTACKER_IP" "$(terminated_by AWSManagedRulesKnownBadInputsRuleSet Log4JRCE_QUERYSTRING)" '[]')"
check "a injeção só contada, com o bloqueio de outra regra: o bloqueio do Wazuh" '80442 3 -' \
  "$(waf_event "$ACCOUNT_A" "$ATTACKER_IP" '[{"ruleGroupId": "AWS#AWSManagedRulesSQLiRuleSet", "terminatingRule": null, "nonTerminatingMatchingRules": [{"ruleId": "SQLi_BODY", "action": "COUNT"}], "excludedRules": null}]' '[]')"
check "a requisição liberada: a do Wazuh (que o módulo nem entrega no nó)" '80441 0 -' \
  "$(waf_event "$ACCOUNT_A" "$ATTACKER_IP" "$(terminated_by AWSManagedRulesSQLiRuleSet SQLi_BODY)" "$SQLI_DETAILS" ALLOW)"
run_cases_at "$CLOUDWATCH"
OTHER_ATTACKER=203.0.113.51
out=$(for _ in 1 2 3 4 5; do sqli_block "$ACCOUNT_A" "$ATTACKER_IP"; done | logtest_at "$CLOUDWATCH")
expect "4 bloqueios de injeção do mesmo IP não passam da 100510" "$injection alerta" "$(sed -n 4p <<<"$out")"
expect "o quinto em 10 min, da mesma Web ACL e do mesmo IP: nível 12" "100512 12 T1190 alerta" "$(sed -n 5p <<<"$out")"
out=$({ for _ in 1 2 3 4; do sqli_block "$ACCOUNT_A" "$ATTACKER_IP"; done
  for _ in 1 2 3 4; do sqli_block "$ACCOUNT_A" "$OTHER_ATTACKER"; done; } | logtest_at "$CLOUDWATCH")
expect "4 + 4 de IPs diferentes: sem a rajada" "100510" "$(rules_in "$out")"
out=$({ for _ in 1 2 3 4; do sqli_block "$ACCOUNT_A" "$ATTACKER_IP"; done
  for _ in 1 2 3 4; do sqli_block "$ACCOUNT_B" "$ATTACKER_IP"; done; } | logtest_at "$CLOUDWATCH")
expect "4 + 4 do mesmo IP em Web ACLs de contas diferentes: sem a rajada" "100510" "$(rules_in "$out")"
out=$({ for _ in 1 2 3 4; do sqli_block "$ACCOUNT_A" "$ATTACKER_IP"; done; repeat 4 waf_block "$ACCOUNT_A"; } | logtest_at "$CLOUDWATCH")
expect "o bloqueio de injeção não soma para a rajada genérica: 4 + 4 sem a 80443" "100510 80442" "$(rules_in "$out")"

echo "== Guarda das regras das aplicações e do WAF"
app_rules=config/manager/rules/verax_app_rules.xml
waf_rules=config/manager/rules/verax_aws_waf_rules.xml
app_ids=$(grep -oE '<rule id="[0-9]+"' "$app_rules" | grep -oE '[0-9]+')
waf_ids=$(grep -oE '<rule id="[0-9]+"' "$waf_rules" | grep -oE '[0-9]+')
expect "as das aplicações são da faixa 100500 a 100509, sem repetição" "" \
  "$(grep -vxE '10050[0-9]' <<<"$app_ids"; sort <<<"$app_ids" | uniq -d)"
expect "as do WAF são da faixa 100510 a 100519, sem repetição" "" \
  "$(grep -vxE '10051[0-9]' <<<"$waf_ids"; sort <<<"$waf_ids" | uniq -d)"
expect "nenhuma das duas sobrescreve regra do Wazuh" "0 0" "$(grep -c 'overwrite=' "$app_rules") $(grep -c 'overwrite=' "$waf_rules")"
expect "toda raiz das aplicações exige o location do módulo; a rajada é filha da 100502" "4 4 <if_matched_sid>100502</if_matched_sid>" \
  "$(grep -c '<match type="pcre2">' "$app_rules") $(grep -c '<location>^Wazuh-AWS\$</location>' "$app_rules") $(grep -oE '<if(_matched)?_sid>[^<]+</if(_matched)?_sid>' "$app_rules")"
expect "as do WAF são filhas só do bloqueio (80442) ou do grupo das duas" "<if_matched_group>verax_waf_injection</if_matched_group> <if_sid>80442</if_sid> 2" \
  "$(grep -oE '<if(_matched)?_(sid|group)>[^<]+</if(_matched)?_(sid|group)>' "$waf_rules" | sort -u | paste -sd' ' -) $(grep -c '<group>.*verax_waf_injection' "$waf_rules")"

echo "== Tamanho dos padrões (o XML do Wazuh recusa o conteúdo de um elemento com 2.048 caracteres ou mais)"
expect "nenhum padrão das regras locais passa de 2.047 caracteres" "" \
  "$(grep -noE '>[^<]{2048,}<' config/manager/rules/*.xml config/manager/rules/*.tmpl | cut -d: -f1,2)"

if ((failures > 0)); then
  echo "$failures verificação(ões) falharam."
  exit 1
fi
echo "Correlações da AWS separadas por conta, regras dos flow logs nos limites documentados e regras do papel de leitura, críticas, das aplicações e do WAF no nível certo."
