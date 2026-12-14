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
- Papel `verax-cp-deployer` do workflow `plano-controle.yml` (seção abaixo).

## Implantação

1. `terraform -chdir=infra/aws/envs/control-plane init -backend-config=bucket=verax-tfstate-<conta>` e
   `apply -var account_id=<conta>`.
2. Parâmetros no SSM (`/verax-cp/db-password` e `/verax-cp/{comum,public,admin,worker}/<VARIÁVEL>`, um valor por
   linha); a lista das variáveis está na PR do código (`CP_PLATFORM=aws`). `OWNER_PRINCIPALS` (os e-mails dos
   responsáveis, separados por vírgula) vai nos dois papéis, com a mesma lista: `/verax-cp/admin/OWNER_PRINCIPALS`
   (quem entra no console) e `/verax-cp/worker/OWNER_PRINCIPALS` (o `actor` que o console manda em toda operação do
   responsável tem de estar nela). Sem a do worker, o cp-worker não sobe; com uma pessoa só na do admin, o console
   abre e o cp-worker recusa as operações dela ("O cp-worker recusou o console"; no log do cp-worker,
   `worker_caller_refused` com `reason: actor_not_owner`).
3. Copiar `app/` para `/opt/verax-cp` (Run Command), instalar o timer do backup e rodar `deploy.sh <tag> --so-env`.
4. Importar os documentos exportados do Firestore (comando na PR do código) e rodar `deploy.sh <tag>`.
5. DNS: `conta` e `admin` em registros A para o IP fixo, DNS only. O Caddy emite os certificados no primeiro acesso.
6. Recadastrar o aplicativo autenticador das contas do console (`cadastro-responsavel --novo` no contêiner cp-admin): a
   chave antiga do TOTP ficou no Secret Manager da GCP.

## Implantação contínua (`plano-controle.yml`)

A cada merge na `main` que mexa no plano de controle (ou à mão, em Actions), o workflow `Plano de controle` constrói a
imagem sem credencial nenhuma, publica no ECR com a tag do commit (12 caracteres; numa execução repetida, vai a imagem
já publicada), atesta o digest e roda o `/opt/verax-cp/deploy.sh <tag>` da VM pelo Run Command
(`scripts/cp-deploy-ssm.sh`, que manda o `scripts/cp-deploy-vm.sh`). A versão só conta como no ar quando cp-public,
cp-admin e cp-worker estão com a imagem nova e o HEALTHCHECK da imagem saudável; depois, o `/health` de
`conta.veraxsistemas.com.br` e `admin.veraxsistemas.com.br`. Se um dos dois falhar, o `deploy.sh` roda de novo com a tag
que estava no ar (lida do `.env` antes), e o resumo da execução diz o que aconteceu. Os arquivos de `app/` continuam
copiados à mão (passo 3): o workflow só troca a versão.

O papel `verax-cp-deployer` (`deployer.tf`) só aceita o token do GitHub deste repositório e do dono (pelos IDs), do
environment `control-plane`, da `main` e do arquivo `plano-controle.yml` (o provedor OIDC é o da conta, criado em
`envs/release`). A política: `ecr:GetAuthorizationToken`; o envio (`BatchCheckLayerAvailability`,
`InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`, `PutImage`) e o `DescribeImages`, só no repositório
do plano; `ssm:SendCommand` só no documento `AWS-RunShellScript` e só na VM do plano; `ssm:GetCommandInvocation` e
`ssm:ListCommandInvocations`. Não lê o SSM nem assume outro papel.

Para ligar:

1. `terraform -chdir=infra/aws/envs/control-plane apply -var account_id=<conta>` (com as variáveis da frota, se
   houver) cria o papel.
2. `terraform -chdir=infra/aws/envs/control-plane output github_environment` dá as três variáveis do environment
   `control-plane` do GitHub (Settings, Environments; nenhuma é segredo):
   - `AWS_CP_DEPLOY_ROLE_ARN`: o ARN do `verax-cp-deployer`;
   - `CP_ECR_REPOSITORY`: o endereço do repositório do ECR (`<conta>.dkr.ecr.us-east-1.amazonaws.com/verax-control-plane/control-plane`);
   - `CP_INSTANCE_ID`: o ID da VM.
3. As variáveis antigas da GCP no mesmo environment (`GCP_*`, `CP_IMAGES_REPOSITORY`, `CP_PUBLIC_SERVICE`,
   `CP_WORKER_SERVICE`, `CP_ADMIN_SERVICE`, `CP_TERRAFORM_JOB`) não são mais lidas por este workflow e podem sair.

Sem as três variáveis, o workflow só avisa e não implanta nada.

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

## Sincronização do nó na AWS (`aws_identity`)

O nó na AWS se identifica com o papel da instância: manda a assinatura de um `sts:GetCallerIdentity`, e o cp-worker a
manda à STS (`sts.us-east-1.amazonaws.com`, HTTPS de saída, sem credencial nem permissão do plano de controle). Para
ligar, um parâmetro no grupo do cp-worker e `deploy.sh <tag>`:

- `/verax-cp/worker/NODE_SYNC_AWS_ACCOUNT_ID`: a conta Servidores (12 dígitos), a única aceita no ARN que a STS
  devolve.

Sem ele, o nó na AWS recebe 503 a cada chamada (no log do cp-worker, `node_sync_aws_unavailable` com `reason:
disabled`); os nós da GCP e as VMs dos clientes não mudam.
