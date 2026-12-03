# Plano de controle na AWS (`envs/control-plane`)

O plano de controle (cp-public em `conta.veraxsistemas.com.br`, cp-admin com o console em `admin.veraxsistemas.com.br`
e o cp-worker só na rede interna) numa VM da conta Verax Plataforma, com o Postgres no lugar do Firestore. Substitui o
Cloud Run na saída da GCP (02/12/2026).

## O que o Terraform cria

- VM Amazon Linux 2023 (`t3.small`, IMDSv2 com salto 1, disco cifrado, snapshot diário guardado por 7 dias), IP fixo e
  só 80/443 de entrada; operadores entram pelo Session Manager.
- Repositório do ECR `verax-control-plane/control-plane` (tags imutáveis, 15 guardadas).
- Bucket `verax-cp-backups-<conta>` para o dump diário (90 dias), que a VM só grava.
- Papel da VM: lê só `/verax-cp/*` no SSM, baixa só a imagem do plano e grava só em `db/` no bucket.

## Implantação

1. `terraform -chdir=infra/aws/envs/control-plane init -backend-config=bucket=verax-tfstate-<conta>` e
   `apply -var account_id=<conta>`.
2. Parâmetros no SSM (`/verax-cp/db-password` e `/verax-cp/{comum,public,admin,worker}/<VARIÁVEL>`, um valor por
   linha); a lista das variáveis está na PR do código (`CP_PLATFORM=aws`).
3. Copiar `app/` para `/opt/verax-cp` (Run Command), instalar o timer do backup e rodar `deploy.sh <tag> --so-env`.
4. Importar os documentos exportados do Firestore (comando na PR do código) e rodar `deploy.sh <tag>`.
5. DNS: `conta` e `admin` em registros A para o IP fixo, DNS only. O Caddy emite os certificados no primeiro acesso.
6. Recadastrar o aplicativo autenticador das contas do console (`cadastro-responsavel --novo` no contêiner cp-admin): a
   chave antiga do TOTP ficou no Secret Manager da GCP.

## Restauração

`aws s3 cp s3://verax-cp-backups-<conta>/db/<data>/<arquivo>.dump -` para a VM e `pg_restore --clean -d verax_cp` no
contêiner `db`, com a pilha do plano parada.
