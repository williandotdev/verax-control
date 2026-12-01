#!/bin/bash
# Guarda do servidor de metadados da EC2 para os contêineres do nó na AWS (NODE_PLATFORM=aws, a EC2 da Verax;
# docs/runbooks/no-na-aws.md). O metadata da instância (169.254.169.254 e, pelo IPv6, fd00:ec2::254) entrega a credencial
# do papel da instância, que entra no papel de leitura de cada cliente. Como no metadata-guard.sh dos nós da GCP, só o
# worker fala com ele: pelo IPv4 e só na porta do metadata (80; o IMDSv2, com o limite de saltos 2 na instância, para a
# resposta do token passar pela rede do Docker). A API (exposta pelo túnel), o cloudflared, o banco e o manager e o
# indexer do Wazuh (que processam log de fora) ficam sem acesso: uma falha num deles não vira a credencial da instância.
# Sem a exceção do DNS da guarda da GCP: na EC2, o DNS da VPC responde em outro endereço (169.254.169.253), que a guarda
# não toca. O host continua com acesso (o verax-install.sh lê a região e o SSM por ele): a regra está na cadeia
# DOCKER-USER, que só vê o tráfego que sai dos contêineres.
#
# Roda como root, duas vezes: pelo verax-aws-metadata-guard.service, antes de o Docker subir (as regras não sobrevivem a
# um reboot, e o Docker recriaria os contêineres com `restart` antes de qualquer guarda), e de novo no `start.sh up`,
# que só reafirma. Idempotente. O conteúdo da cadeia entra numa transação só do iptables-restore (esvaziar e preencher
# num commit): com contêineres no ar, não há instante em que a cadeia esteja vazia. Com o ip6tables na EC2, o mesmo para
# o IPv6, sem exceção nenhuma (o worker usa o IPv4). A cadeia é a mesma da guarda da VM própria (VERAX-IMDS): uma troca
# de plataforma refaz o conteúdo dela.
set -euo pipefail

# O IP fixo do worker na rede dos contêineres: o mesmo do compose.yaml e do metadata-guard.sh (o teste confere).
WORKER_IP=172.30.53.10
chain=VERAX-IMDS

# O Docker, ao subir, só acrescenta o RETURN dele no fim do DOCKER-USER e nunca mexe no que já está na cadeia.
iptables -N DOCKER-USER 2>/dev/null || true
iptables-restore --noflush <<EOF
*filter
:$chain - [0:0]
-F $chain
-A $chain -s $WORKER_IP -p tcp --dport 80 -j RETURN
-A $chain -j DROP
COMMIT
EOF
iptables -C DOCKER-USER -d 169.254.169.254 -j "$chain" 2>/dev/null ||
  iptables -I DOCKER-USER 1 -d 169.254.169.254 -j "$chain"

if command -v ip6tables >/dev/null && ip6tables -S >/dev/null 2>&1; then
  ip6tables -N DOCKER-USER 2>/dev/null || true
  ip6tables-restore --noflush <<EOF
*filter
:$chain - [0:0]
-F $chain
-A $chain -j DROP
COMMIT
EOF
  ip6tables -C DOCKER-USER -d fd00:ec2::254 -j "$chain" 2>/dev/null ||
    ip6tables -I DOCKER-USER 1 -d fd00:ec2::254 -j "$chain"
fi
