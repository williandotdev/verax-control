#!/bin/bash
# Instala o SSM Agent na VM do nó, no primeiro boot (cloud-init). É por ele que os operadores entram na VM (Session
# Manager) e rodam a instalação e as atualizações do nó (Run Command), sem SSH e sem porta aberta. A AMI oficial do
# Debian não traz o agente.
#
# O pacote vem do bucket oficial da AWS na região, por HTTPS, e só é instalado se a assinatura fechar com a chave
# pública fixada no módulo (ssm-agent.asc, a da documentação "Verifying the signature of SSM Agent"), conferida antes
# pela impressão digital publicada pela AWS. A chave vence em 25/11/2027: antes disso, troque o arquivo pela nova.
#
#   verax-ssm-agent.sh <região>
set -euo pipefail

FINGERPRINT=1C5B395CBE5E74E2F1CA21592784DBF388D19D46
KEY_FILE=/usr/local/share/verax/ssm-agent.asc

region=${1:-}
[[ $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || {
  echo "Região inválida: $region" >&2
  exit 2
}

if systemctl is-active --quiet amazon-ssm-agent 2>/dev/null; then
  exit 0
fi

# Repete um comando até 5 vezes, com 20 s entre as tentativas (a rede pode demorar no primeiro boot).
retry() {
  local attempt=1
  until "$@"; do
    if [ "$attempt" -ge 5 ]; then
      return 1
    fi
    attempt=$((attempt + 1))
    sleep 20
  done
}

apt_install() {
  apt-get -o DPkg::Lock::Timeout=120 update -qq &&
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -qq "$@" >/dev/null
}

missing=()
command -v curl >/dev/null || missing+=(curl)
command -v gpg >/dev/null || missing+=(gnupg)
if ((${#missing[@]})); then retry apt_install "${missing[@]}"; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base="https://s3.$region.amazonaws.com/amazon-ssm-$region/latest/debian_amd64"
retry curl -fsS --proto '=https' --max-time 300 -o "$work/amazon-ssm-agent.deb" "$base/amazon-ssm-agent.deb"
retry curl -fsS --proto '=https' --max-time 60 -o "$work/amazon-ssm-agent.deb.sig" "$base/amazon-ssm-agent.deb.sig"

export GNUPGHOME=$work/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$KEY_FILE"
fingerprint=$(gpg --batch --with-colons --fingerprint | awk -F: '$1 == "fpr" { print $10; exit }')
if [ "$fingerprint" != "$FINGERPRINT" ]; then
  echo "A chave do SSM Agent tem outra impressão digital ($fingerprint): o agente não foi instalado." >&2
  exit 1
fi
# VALIDSIG traz, no último campo, a impressão digital da chave primária que assinou.
status=$(gpg --batch --status-fd 1 --verify "$work/amazon-ssm-agent.deb.sig" "$work/amazon-ssm-agent.deb" 2>/dev/null || true)
if ! awk -v fpr="$FINGERPRINT" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && $NF == fpr { found = 1 } END { exit !found }' <<<"$status"; then
  echo 'A assinatura do pacote do SSM Agent não confere: o agente não foi instalado.' >&2
  exit 1
fi

dpkg -i "$work/amazon-ssm-agent.deb" >/dev/null
systemctl enable --now amazon-ssm-agent
echo 'SSM Agent instalado (assinatura conferida).'
