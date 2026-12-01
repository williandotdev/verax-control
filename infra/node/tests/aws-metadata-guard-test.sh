#!/bin/bash
# Testa a guarda do metadata da EC2 do nó na AWS (bin/aws-metadata-guard.sh) num espaço de nomes de rede próprio, sem
# tocar nas regras da máquina: no CI, `sudo unshare -n bash tests/aws-metadata-guard-test.sh`; localmente, num contêiner
# com NET_ADMIN e o iptables instalado. Cenários: antes do Docker (sem DOCKER-USER), de novo com tudo já no lugar
# (idempotente), só o worker alcança o metadata (o IP fixo dele, só no TCP 80; nenhuma exceção do DNS, que na EC2 fica em
# outro endereço), o IPv6 (fd00:ec2::254) sem exceção nenhuma quando há ip6tables, a troca do conteúdo da cadeia numa
# transação só (a guarda da VM própria, que usa a mesma cadeia, vira a da AWS) e nenhuma regra da guarda dos nós da GCP
# (VERAX-METADATA). E o IP do worker é o mesmo do compose.yaml e do metadata-guard.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

failures=0
expect() { # <descrição> <esperado (regex)> <obtido>
  if [[ $3 =~ ^($2)$ ]]; then
    printf 'ok     %s\n' "$1"
  else
    printf 'FALHA  %s (esperado %s, obtido %s)\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

chain_order() { "$1" -S VERAX-IMDS | grep '^-A' | sed 's/^-A VERAX-IMDS //' | tr '\n' ';'; }
user_rules() { "$1" -S DOCKER-USER | grep '^-A' | tr '\n' ';'; }

expected_order='-s 172.30.53.10/32 -p tcp -m tcp --dport 80 -j RETURN;-j DROP;'
ipv6=false
if command -v ip6tables >/dev/null && ip6tables -S >/dev/null 2>&1; then ipv6=true; fi

echo "== O IP do worker é o do compose.yaml e o da guarda dos nós da GCP"
expect "o mesmo WORKER_IP" 1 "$(grep -cx 'WORKER_IP=172.30.53.10' bin/aws-metadata-guard.sh)"
expect "o worker com esse IP no compose.yaml" 1 "$(grep -c 'ipv4_address: 172.30.53.10' compose.yaml)"
expect "e no metadata-guard.sh" 1 "$(grep -cx 'WORKER_IP=172.30.53.10' bin/metadata-guard.sh)"

echo "== Antes do Docker: sem DOCKER-USER"
expect "DOCKER-USER ainda não existe" 1 "$(iptables -S DOCKER-USER >/dev/null 2>&1 && echo 0 || echo 1)"
bash bin/aws-metadata-guard.sh
expect "cadeia com o worker (só o TCP 80) e o DROP, sem a exceção do DNS" "$expected_order" "$(chain_order iptables)"
expect "um salto no DOCKER-USER, sem filtro de origem" '-A DOCKER-USER -d 169.254.169.254/32 -j VERAX-IMDS;' \
  "$(user_rules iptables)"
if $ipv6; then
  expect "IPv6: só o DROP, nem o worker" '-j DROP;' "$(chain_order ip6tables)"
  expect "IPv6: o salto para o metadata da EC2" '-A DOCKER-USER -d fd00:ec2::254/128 -j VERAX-IMDS;' \
    "$(user_rules ip6tables)"
else
  echo 'aviso  sem ip6tables neste ambiente: a parte do IPv6 não foi conferida'
fi
expect "nada da guarda dos nós da GCP" 0 "$(iptables -S | grep -c VERAX-METADATA || true)"

echo "== O Docker subiu (RETURN no fim do DOCKER-USER) e a partida reaplica a guarda"
iptables -A DOCKER-USER -j RETURN
bash bin/aws-metadata-guard.sh
expect "mesmas regras" "$expected_order" "$(chain_order iptables)"
expect "um salto só, antes do RETURN do Docker" '-A DOCKER-USER -d 169.254.169.254/32 -j VERAX-IMDS;-A DOCKER-USER -j RETURN;' \
  "$(user_rules iptables)"

echo "== Troca atômica: a cadeia em uso é esvaziada e preenchida num commit"
# A guarda da VM própria (a mesma cadeia, sem o worker) e uma exceção posta à mão: as duas somem com o resto.
bash bin/vm-metadata-guard.sh
expect "a guarda da VM própria (sem o worker) no lugar" '-p udp -m udp --dport 53 -j RETURN;-p tcp -m tcp --dport 53 -j RETURN;-j DROP;' \
  "$(chain_order iptables)"
iptables -I VERAX-IMDS 1 -s 192.0.2.1 -j RETURN
bash bin/aws-metadata-guard.sh
expect "a da AWS volta inteira, sem a exceção posta à mão nem a do DNS" "$expected_order" "$(chain_order iptables)"
expect "um salto só" 1 "$(iptables -S DOCKER-USER | grep -c 'VERAX-IMDS' || true)"
expect "nenhum -F, -A ou -D solto no iptables (só na transação do restore)" 0 \
  "$(grep -cE '^\s*ip6?tables -(F|A|D) "?[$]chain' bin/aws-metadata-guard.sh || true)"

if ((failures > 0)); then
  echo "$failures verificação(ões) falharam." >&2
  exit 1
fi
echo "Guarda do metadata da EC2: todas as verificações passaram."
