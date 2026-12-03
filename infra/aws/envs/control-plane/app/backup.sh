#!/bin/bash
# Dump diário do banco do plano de controle para o S3 (verax-cp-backup.timer, 05:45 UTC). O papel da VM só grava em db/; a
# restauração é feita por um operador (README). O bucket guarda 90 dias.
set -euo pipefail

cd /opt/verax-cp
region=$(TOKEN=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60') &&
  curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
account=$(aws sts get-caller-identity --query Account --output text)
key="db/$(date -u +%Y/%m/%d)/verax-cp-$(date -u +%Y%m%dT%H%M%SZ).dump"

umask 077
out=$(mktemp /var/lib/verax-cp/backup.XXXXXX)
trap 'rm -f "$out"' EXIT
docker compose exec -T db pg_dump -U verax_cp -d verax_cp -Fc -Z 6 >"$out"
[ -s "$out" ] || {
  echo "Dump vazio" >&2
  exit 1
}
sum=$(sha256sum "$out" | cut -d' ' -f1)
aws s3 cp "$out" "s3://verax-cp-backups-$account/$key" --region "$region" --metadata "sha256=$sum" --only-show-errors
echo "backup gravado: $key ($(stat -c %s "$out") bytes, sha256 $sum)"
