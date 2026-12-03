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

## Frota (Promover para a frota) e entrada única em qualquer cliente

1. `envs/nodes`: `apply -var-file=<tfvars privado> -var control_plane_account_id=<conta Plataforma>` cria o documento
   `verax-node-update` e o papel `verax-fleet-operator`.
2. Aqui: `apply -var account_id=<conta> -var servers_account_id=<conta Servidores> -var
fleet_panel_distribution_id=<distribuição dos painéis> -var fleet_demo_distribution_id=<distribuição da demonstração>`
   cria o papel `verax-cp-fleet` e a permissão do host de assumi-lo.
3. SSM: `/verax-cp/fleet-servers-account` (a conta Servidores) e, no grupo do cp-worker,
   `/verax-cp/worker/FLEET_AWS_CREDENTIALS_FILE=/run/verax-fleet/credentials`, `FLEET_PANEL_BUCKET`,
   `FLEET_PANEL_DISTRIBUTION`, `FLEET_DEMO_BUCKET` e `FLEET_DEMO_DISTRIBUTION`.
4. Na VM: copiar `app/` de novo, instalar e ligar `verax-cp-fleet-credentials.timer` (como o do backup) e rodar
   `deploy.sh <tag>` (o cp-worker passa a montar `/var/lib/verax-cp/fleet`, só leitura).
5. Entrada única: no SSM do cp-admin, `SSO_REDIRECT_URIS` com o retorno de cada nó
   (`https://api-<slug>.veraxsistemas.com.br/v1/auth/sso/callback`, separados por vírgula); em cada nó na AWS,
   `/verax/nodes/<slug>/config/sso-issuer` (`https://admin.veraxsistemas.com.br`) e `config/sso-public-key` (o `x` do
   `https://admin.veraxsistemas.com.br/sso/jwks`); vale no próximo `--atualizar` do nó (a versão com esta mudança). A
   conta de suporte da Verax de cada nó precisa ter feito o primeiro acesso (senha definitiva e MFA do painel).
