# Prowler agendado do Verax Control (T4.7): a imagem oficial, fixada por digest (o Dependabot propõe as
# atualizações), mais o entrypoint que roda conta a conta e envia o OCSF ao S3. Na tarefa Fargate roda com sistema
# de arquivos só leitura e /tmp como único diretório gravável (HOME=/tmp).
FROM prowlercloud/prowler:5.52.0@sha256:1d3e989a48ef5d7b41def7c17a1828dc4d9d7b6302e479ce854e473fc0ed8d7f

COPY --chown=root:root --chmod=0555 entrypoint.py /opt/verax/entrypoint.py

USER prowler
ENV HOME=/tmp TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/home/prowler/.venv/bin/python", "/opt/verax/entrypoint.py"]
