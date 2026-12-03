#!/bin/bash
# Primeiro boot da VM do plano de controle (Amazon Linux 2023): Docker, o plugin do compose (versão fixa, conferida
# pelo sha256 publicado na própria release) e a pasta da aplicação. Nenhum segredo passa por aqui: o deploy
# (app/deploy.sh, pelo Run Command) lê a configuração do SSM.
set -euo pipefail

COMPOSE_VERSION=v2.32.4

dnf install -y docker
systemctl enable --now docker

mkdir -p /usr/local/lib/docker/cli-plugins
cd /tmp
base="https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}"
curl -fsSL --retry 5 -o docker-compose-linux-x86_64 "$base/docker-compose-linux-x86_64"
curl -fsSL --retry 5 -o docker-compose-linux-x86_64.sha256 "$base/docker-compose-linux-x86_64.sha256"
sha256sum -c docker-compose-linux-x86_64.sha256
install -m 0755 docker-compose-linux-x86_64 /usr/local/lib/docker/cli-plugins/docker-compose
rm -f docker-compose-linux-x86_64 docker-compose-linux-x86_64.sha256

mkdir -p /opt/verax-cp /var/lib/verax-cp/pg /var/lib/verax-cp/caddy
chmod 0750 /opt/verax-cp /var/lib/verax-cp

# 2 GB de swap: o Postgres e três Node dividem 2 GB.
if ! swapon --show | grep -q /swapfile; then
  dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >>/etc/fstab
fi
