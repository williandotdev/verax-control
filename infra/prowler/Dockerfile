# Prowler agendado do Verax Control (T4.7): a imagem oficial, fixada por digest (o Dependabot propõe as
# atualizações), mais o entrypoint que roda conta a conta e envia o OCSF ao S3. Na tarefa Fargate roda com sistema
# de arquivos só leitura e /tmp como único diretório gravável (HOME=/tmp).
FROM prowlercloud/prowler:5.55.0@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f

COPY --chown=root:root --chmod=0555 entrypoint.py /opt/verax/entrypoint.py

USER prowler
ENV HOME=/tmp TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/home/prowler/.venv/bin/python", "/opt/verax/entrypoint.py"]
