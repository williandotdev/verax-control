#!/bin/bash
# Backup diário do banco do nó (verax-backup.timer): dump no formato do pg_dump, enviado ao bucket de backups com a
# identidade da VM (ela só cria e lê objetos; não apaga nada no bucket, onde a retenção é do próprio bucket). As
# cópias locais ficam 2 dias, para uma restauração rápida sem baixar.
# Fora da GCP (NODE_PLATFORM=vm, a VM própria do cliente, e NODE_PLATFORM=aws, o nó na AWS), o dump fica na VM por
# BACKUP_RETENTION_DAYS dias (padrão 7; de 1 a 365). Na VM própria não há bucket. No nó na AWS, com BACKUP_BUCKET, cada
# dump vai também para s3://<bucket>/<nó>/postgres/, com o papel da instância (que só grava em <bucket>/<nó>/; o <nó> é
# o último segmento do prefixo do SSM, /verax/nodes/<nó>) e o AWS CLI do host. A cifra é a padrão do bucket (SSE-KMS):
# o envio não escolhe outra. O envio que falha deixa o dump na VM e sai com erro (o journal do verax-backup mostra o
# motivo).
set -euo pipefail
umask 077

# shellcheck source=/dev/null
source /etc/verax/node.conf

dir=/var/lib/verax/backups
mkdir -p "$dir"
file="$dir/verax-$(date -u +%Y%m%dT%H%M%SZ).dump"

docker compose --project-directory /opt/verax -f /opt/verax/compose.yaml --env-file /etc/verax/images.env \
  exec -T postgres pg_dump -U verax -d verax --format=custom >"$file"
if [[ ${NODE_PLATFORM:-gcp} == vm || ${NODE_PLATFORM:-gcp} == aws ]]; then
  retention=${BACKUP_RETENTION_DAYS:-7}
  if [[ ! $retention =~ ^[1-9][0-9]{0,2}$ ]] || ((retention > 365)); then
    echo 'AVISO: BACKUP_RETENTION_DAYS inválido em /etc/verax/node.conf (use de 1 a 365): valendo 7 dias.' >&2
    retention=7
  fi
  find "$dir" -name 'verax-*.dump' -mtime +"$retention" -delete
  echo "Backup local: $(basename "$file") (guardado por $retention dias em $dir)."
  if [[ $NODE_PLATFORM == vm || -z ${BACKUP_BUCKET:-} ]]; then exit 0; fi
  # O bucket, a região e o prefixo do SSM nos formatos do install.sh: fora deles, nada é enviado (o dump fica na VM), e
  # o erro aparece.
  node=${AWS_SSM_PREFIX:-}
  if [[ ! $BACKUP_BUCKET =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ || $BACKUP_BUCKET == *..* ||
    ! ${AWS_NODE_REGION:-} =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ||
    ! $node =~ ^(/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}){1,8}$ ]]; then
    echo 'ERRO: BACKUP_BUCKET, AWS_NODE_REGION ou AWS_SSM_PREFIX inválido em /etc/verax/node.conf: o backup ficou só na VM.' >&2
    exit 1
  fi
  target=s3://$BACKUP_BUCKET/${node##*/}/postgres/
  # O AWS CLI do apt (/usr/bin) ou, sem ele, o do snap, que o PATH do systemd não traz.
  PATH=$PATH:/snap/bin
  if ! aws s3 cp --only-show-errors --region "$AWS_NODE_REGION" "$file" "$target$(basename "$file")"; then
    echo "ERRO: o backup $(basename "$file") não chegou a $target (fica só na VM, em $dir)." >&2
    exit 1
  fi
  echo "Backup enviado: $target$(basename "$file")"
  exit 0
fi
gcloud storage cp --quiet "$file" "gs://$BACKUP_BUCKET/postgres/$(basename "$file")"
find "$dir" -name 'verax-*.dump' -mtime +2 -delete
echo "Backup enviado: $(basename "$file")"
