# Nó na AWS (EC2 da Verax)

O nó gerenciado de cliente pode rodar numa EC2 da conta "Verax Servidores" (us-east-1), no lugar de uma VM da GCP. É o
mesmo pacote do nó no modo `NODE_PLATFORM=aws` (decisão de 30/11/2026). Em quase tudo, ele é a VM própria do cliente
(`NODE_PLATFORM=vm`): os segredos ficam num cofre local, as entradas do primeiro acesso vêm de arquivos, nada fala com a
GCP e não há atualizador automático. Mudam duas coisas:

- **A AWS dos clientes é lida sem chave.** A credencial do nó é o papel da instância da EC2
  (`/verax/nodes/verax-node-<nome>`), e o worker entra no papel de leitura de cada conta
  (`/verax/verax-control-reader`) com `sts:AssumeRole` e o ExternalId do nó. Ninguém cola chave da AWS no painel.
- **A instalação lê a configuração do SSM Parameter Store**, num prefixo por nó. O plano de controle não participa da
  instalação: não há registro, código de instalação nem entrega da senha pelo console. Depois de instalado, no modo
  cliente, o nó sincroniza com o plano de controle (desde 14/12/2026) com o papel da instância (seção 9).

|                             | Nó na GCP                         | VM própria do cliente            | Nó na AWS (este guia)                                 |
| --------------------------- | --------------------------------- | -------------------------------- | ----------------------------------------------------- |
| Configuração                | Terraform e metadados da VM       | Registro no plano de controle    | SSM Parameter Store (`--aws <prefixo>`)               |
| Segredos de fora            | Secret Manager                    | Cofre local (`/etc/verax/vault`) | Cofre local, escrito a partir do SSM                  |
| Leitura da AWS              | Papel sem chave (token do Google) | Chave do usuário IAM colada      | Papel sem chave (papel da instância + ExternalId)     |
| Leitura da GCP              | Conta de serviço da VM            | Chave da conta de serviço colada | Chave da conta de serviço colada (como na VM própria) |
| Metadata nos contêineres    | Só o worker                       | Nenhum                           | Só o worker (TCP 80 do IMDS)                          |
| Backup                      | Bucket do GCS                     | Só local                         | Local e, com `backup-bucket`, no S3 (cifra do bucket) |
| Atualização                 | Atualizador da frota              | `verax-install.sh --atualizar`   | `verax-install.sh --atualizar` (a versão vem do SSM)  |
| Sincronização com o console | Sim                               | Sim (chave do nó)                | Não                                                   |

## 1. A EC2

- **Sistema:** a AMI oficial do Debian 12 (bookworm), x86_64, o mesmo sistema dos nós da GCP. O instalador instala o
  Docker Engine do repositório oficial da Docker, o `jq` e o AWS CLI (o pacote `awscli` do Debian 12 é o AWS CLI v2;
  sem ele no apt, o snap `aws-cli`, se a máquina tiver o snap).
- **Porte:** o do perfil `standard` (com o Wazuh) é o porte P dos nós de cliente: 2 vCPU, 8 GB de memória e 60 GB de
  disco onde fica `/var/lib` (por exemplo, `m6i.large` ou `t3.large`, com o volume raiz de 60 GB). O M e o G dobram o
  anterior (parâmetro `config/size`). O instalador confere com a mesma folga da VM própria. O perfil `lean` (sem o
  Wazuh) não tem mínimo.
- **IMDSv2 com o limite de saltos 2.** O worker busca a credencial do papel da instância no metadata de dentro da rede do
  Docker, um salto a mais que o host: com o limite padrão (1), a resposta do token do IMDSv2 nunca chega ao contêiner, e
  toda conta fica com `metadata_unavailable`. Na criação (`MetadataOptions`) ou depois:

  ```bash
  aws ec2 modify-instance-metadata-options --instance-id <id da instância> \
    --http-endpoint enabled --http-tokens required --http-put-response-hop-limit 2
  ```

  `--http-tokens required` desliga o IMDSv1. O endereço IPv6 do metadata pode ficar desligado (a guarda o bloqueia de
  qualquer jeito).

- **Perfil da instância** com o papel do nó (seção 2). É ele que o node.conf chama de `AWS_NODE_ROLE_ARN`; na partida,
  o worker confere que a credencial da EC2 é a desse papel e diz no log se não for.
- **Rede:** nenhuma porta de entrada (o painel chega à API pelo túnel do Cloudflare; o acesso de quem opera é pelo SSM
  Session Manager). A saída precisa alcançar o GitHub e o GHCR (o release e as imagens), o Docker Hub, o Cloudflare
  (443 e 7844), o STS (o regional de cada cliente e o de us-east-1), o SSM, o S3 e as APIs que o nó lê. Um IP de saída
  fixo (Elastic IP ou o NAT) é o `egress-ips` do nó: a pilha de cada cliente nega o que vier de fora dele.
- **Swap:** desligado ou cifrado, como na VM própria (na memória ficam a chave do cofre e as sessões).

## 2. O papel da instância

O papel `arn:aws:iam::<conta da Verax>:role/verax/nodes/verax-node-<nome>` (o caminho `/verax/nodes/` e o prefixo
`verax-node-` são conferidos pelo nó), com a confiança só do `ec2.amazonaws.com`, e só estas permissões. O `<nome>` é o
mesmo nos três lugares: o papel, o prefixo do SSM (`/verax/nodes/<nome>`) e a pasta do nó no bucket de backups.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EntrarNoPapelDeLeituraDosClientes",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::*:role/verax/verax-control-reader",
      "Condition": { "StringEquals": { "sts:ExternalId": "<o external-id do nó>" } }
    },
    {
      "Sid": "LerAConfiguracaoDoNo",
      "Effect": "Allow",
      "Action": "ssm:GetParameter*",
      "Resource": [
        "arn:aws:ssm:us-east-1:<conta da Verax>:parameter/verax/nodes/<nome>",
        "arn:aws:ssm:us-east-1:<conta da Verax>:parameter/verax/nodes/<nome>/*"
      ]
    },
    {
      "Sid": "EnviarOsBackups",
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::<bucket de backups>/<nome>/*"
    }
  ]
}
```

- O `sts:AssumeRole` só com o ExternalId do nó: o papel não entra no de leitura de cliente nenhum com outro valor. O
  instalador lê o SSM com `ssm:GetParametersByPath` (o `ssm:GetParameter*` o inclui).
- **As chaves do KMS.** Os parâmetros `SecureString` com a chave gerenciada pela AWS (`alias/aws/ssm`) não pedem nada a
  mais: a política da chave já permite o uso pelo SSM na conta. Com uma chave própria, o papel precisa de `kms:Decrypt`
  nela, com a condição `kms:ViaService` = `ssm.us-east-1.amazonaws.com`. O bucket de backups cifra com a chave padrão
  dele (SSE-KMS), e o nó não escolhe a cifra (o `aws s3 cp` vai sem `--sse`); com a chave gerenciada `aws/s3`, nada a
  mais; com uma chave própria, o papel precisa de `kms:GenerateDataKey` e `kms:Decrypt` nela pelo S3
  (`kms:ViaService` = `s3.us-east-1.amazonaws.com`): o dump passa de 8 MB e vai em partes, e o fim do envio em partes
  com SSE-KMS decifra a chave de dados.
- O `s3:PutObject` só existe com o `backup-bucket` e vale para o envio em partes. O nó não lê, não apaga e não aborta
  envio (`GetObject`, `DeleteObject` e `AbortMultipartUpload` ficam de fora): no bucket, uma regra de ciclo de vida
  apaga os envios em partes incompletos.
- Nada de `ssm:PutParameter`: o nó não escreve no SSM. Nenhuma outra permissão: a leitura dos clientes é toda pelo papel
  de leitura de cada conta.
- O papel é de um nó só (um cliente): o ExternalId, a pasta no bucket e o IP de saída são dele.

## 3. A configuração no SSM Parameter Store

Um prefixo por nó, por exemplo `/verax/nodes/cliente-demo-a` (de 1 a 8 segmentos de letras, números, `_`, `.` e `-`;
fora dos nomes que a AWS reserva, `/aws` e `/ssm`). Embaixo dele, só estes nomes: `config/<nome>` do tipo `String` e
`secret/<nome>` do tipo `SecureString`. Um nome desconhecido, um segredo guardado como `String` ou um valor fora do
formato param a instalação antes de gravar qualquer coisa. Os valores nunca aparecem na saída do instalador.

| Parâmetro                        | Obrigatório                                             | Vira                                                        | Formato                                                               |
| -------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------- | --------------------------------------------------------------------- |
| `config/release`                 | sim                                                     | a versão que o nó roda (o instalador tem de ser dela)       | `node-vX.Y.Z`                                                         |
| `config/tenant-name`             | sim                                                     | o nome do cliente (`/etc/verax/customer/verax-tenant-name`) | 1 a 120 caracteres, sem quebra de linha                               |
| `config/admin-email`             | sim                                                     | o administrador do cliente (`verax-admin-email`)            | e-mail                                                                |
| `config/support-email`           | sim                                                     | a conta de suporte da Verax (`verax-support-email`)         | e-mail, diferente do do administrador                                 |
| `config/web-origin`              | sim                                                     | `WEB_ORIGIN`                                                | `https://<host>`                                                      |
| `config/api-origin`              | sim                                                     | `API_ORIGIN`                                                | `https://<host>`, diferente do painel                                 |
| `config/external-id`             | sim                                                     | `AWS_READER_EXTERNAL_ID`                                    | 16 a 64 letras, números e hífen, começando por letra ou número        |
| `config/role-arn`                | sim                                                     | `AWS_NODE_ROLE_ARN`                                         | `arn:aws:iam::<conta>:role/verax/nodes/verax-node-<nome>`             |
| `config/plan`                    | sim                                                     | `PLAN`                                                      | `essencial`, `profissional` ou `enterprise`                           |
| `config/plan-max-cloud-accounts` | só no enterprise                                        | `PLAN_MAX_CLOUD_ACCOUNTS`                                   | inteiro                                                               |
| `config/plan-max-users`          | só no enterprise                                        | `PLAN_MAX_USERS`                                            | inteiro                                                               |
| `config/plan-monthly-gib`        | só no enterprise                                        | `PLAN_MONTHLY_GIB`                                          | inteiro                                                               |
| `config/plan-history-days`       | só no enterprise                                        | `PLAN_HISTORY_DAYS`                                         | inteiro                                                               |
| `config/node-profile`            | não (`standard`)                                        | `NODE_PROFILE`                                              | `standard` ou `lean`                                                  |
| `config/size`                    | não (`P`)                                               | o porte mínimo que o instalador confere (só no `standard`)  | `P`, `M` ou `G`                                                       |
| `config/sync-sources`            | não (`wazuh,cloudflare,gcp`; no lean, `cloudflare,gcp`) | `SYNC_SOURCES`                                              | `wazuh`, `cloudflare` e `gcp`, sem repetir (`wazuh` só no `standard`) |
| `config/egress-ips`              | não                                                     | `NODE_EGRESS_IPS`                                           | de 1 a 4 IPv4 com `/32`, separados por vírgula                        |
| `config/mail-from`               | com o SMTP                                              | `MAIL_FROM` (sem ele, `nao-responda@<host do painel>`)      | e-mail                                                                |
| `config/smtp-host`               | junto com os outros do SMTP                             | `SMTP_HOST` (e `MAIL_TRANSPORT=smtp`)                       | nome de host                                                          |
| `config/smtp-port`               | junto com os outros do SMTP                             | `SMTP_PORT`                                                 | 1 a 65535                                                             |
| `config/smtp-user`               | junto com os outros do SMTP                             | `SMTP_USER`                                                 | usuário da caixa de envio                                             |
| `config/turnstile-site-key`      | junto com o secreto                                     | `TURNSTILE_SITE_KEY`                                        | a chave do site do widget                                             |
| `config/backup-bucket`           | não                                                     | `BACKUP_BUCKET` (o envio ao S3)                             | nome de bucket do S3                                                  |
| `config/backup-retention-days`   | não (7)                                                 | `BACKUP_RETENTION_DAYS` (os dumps locais)                   | 1 a 365                                                               |
| `config/sso-issuer`              | junto com a chave (a Verax só entra no nó com as duas)  | `SSO_ISSUER` (e `SSO_CLIENT_ID=verax-siem`)                 | a origem https do console                                             |
| `config/sso-public-key`          | junto com a origem                                      | `SSO_PUBLIC_KEY`                                            | o `x` da chave do console (43 caracteres em base64url)                |
| `secret/cloudflare-tunnel-token` | sim                                                     | `/etc/verax/vault/cloudflare-tunnel-token`                  | o token do túnel do Cloudflare                                        |
| `secret/smtp-password`           | junto com os outros do SMTP                             | `/etc/verax/vault/smtp-password`                            | ASCII visível, sem aspa simples, até 256                              |
| `secret/turnstile-secret-key`    | junto com a chave do site                               | `/etc/verax/vault/turnstile-secret-key`                     | ASCII visível, sem aspa simples, até 256                              |

Além do que vem do SSM, o node.conf sai sempre com `NODE_PLATFORM=aws`, `AWS_SSM_PREFIX` (o prefixo), `AWS_NODE_REGION`
(a região da EC2), `IMAGES_REPOSITORY` (o do manifesto assinado), `CREDENTIALS_VAULT=true`, `WAZUH_AGENTS=false` e
`CUSTOMER_MODE=true` (o primeiro acesso). A chave do cofre de credenciais nasce na própria EC2
(`/etc/verax/vault/credentials-key`) e nunca sai dela.

Para gravar, de uma máquina com acesso de escrita ao SSM (nunca da própria EC2):

```bash
p=/verax/nodes/cliente-demo-a
aws ssm put-parameter --name "$p/config/release" --type String --value node-vX.Y.Z --overwrite
aws ssm put-parameter --name "$p/config/external-id" --type String --value "$(openssl rand -hex 24)"
aws ssm put-parameter --name "$p/secret/cloudflare-tunnel-token" --type SecureString --key-id <chave> --value file://token.txt
```

O ExternalId é um valor aleatório por nó (o exemplo dá 48 caracteres hexadecimais). Não é segredo (o painel o mostra
para a pilha do cliente), mas não pode ser reaproveitado entre nós.

## 4. Instalar

Pelo SSM Session Manager (ou um Run Command `AWS-RunShellScript`), como root, com a versão e o SHA-256 do instalador
tirados do manifesto assinado da versão (o campo `installer`):

```bash
curl -fsSLo verax-install.sh https://github.com/williandotdev/verax-control/releases/download/<versão>/verax-install.sh \
  && echo "<sha256 do instalador>  verax-install.sh" | sha256sum -c - \
  && sudo bash verax-install.sh --aws /verax/nodes/<nome>
```

O instalador confere o sistema, instala o `jq`, o AWS CLI e o Docker, lê a região (do `AWS_REGION` de quem roda ou do
metadata da instância, pelo IMDSv2), lê e confere o SSM, confere a assinatura do manifesto e o pacote como na VM
própria, grava o cofre local, as entradas do primeiro acesso e o node.conf, roda o `install.sh` e espera o nó, o Wazuh,
o primeiro acesso e o túnel. A versão do instalador tem de ser a do `config/release`. Nada que vem do SSM vai para a
saída nem para argumento de comando.

**O primeiro acesso.** O `verax-customer-bootstrap` cria o administrador do cliente, com uma senha temporária, e a
conta de suporte da Verax, **sem senha** (desde 04/12/2026). Sem plano de controle para recebê-la, a senha do
administrador fica num arquivo só de root, e o instalador diz onde:

```bash
sudo jq -r .password /var/lib/verax/enrollment/admin-bootstrap.json     # entregue ao cliente por um canal seguro
sudo shred -u /var/lib/verax/enrollment/admin-bootstrap.json
```

A senha vale 72 horas, e o primeiro login pede a troca e o MFA. Uma senha nova (a anterior se perdeu ou venceu):
`sudo BOOTSTRAP_RENEW_ADMIN_PASSWORD=true /opt/verax/bin/start.sh customer-bootstrap`, e o arquivo aparece de novo. A
saída do Session Manager pode ir para um log: nunca copie a senha para o terminal de outra forma.

**A Verax entra pelo Admin master.** A conta de suporte da Verax (o `config/support-email`) entra só pelo **Entrar com o
Admin master** do login do painel, com o e-mail, a senha e o código do console (decisão de 04/12/2026: o Admin master
entra em qualquer cliente, sem cadastro local no nó). Ela não tem senha nem MFA no painel: o login com e-mail e senha
dela é recusado dizendo para usar o Admin master, e a sessão aberta pelo console vale sem troca de senha nem MFA do
painel. Para isso o nó precisa da entrada única: `config/sso-issuer` e `config/sso-public-key` no SSM (o
`SSO_CLIENT_ID` sai sempre `verax-siem`) e o retorno do nó (`<config/api-origin>/v1/auth/sso/callback`) na lista
`SSO_REDIRECT_URIS` do console. Sem elas, a Verax não entra no nó. Num nó de uma versão anterior, a conta de suporte que
já existe (com a senha temporária, vencida ou não) passa a entrar pela entrada única sem ajuste, e a senha dela deixa de
abrir o painel: apague o arquivo que sobrou, se ainda existir
(`sudo shred -u /var/lib/verax/enrollment/support-bootstrap.json`). O `BOOTSTRAP_RENEW_SUPPORT_PASSWORD=true` não
existe mais (o bootstrap o recusa dizendo por onde a conta entra).

O console só aceita um login recente para entrar no nó: com o login no console de mais de 15 minutos, o painel pede para
sair do console e entrar de novo. Sem `config/sso-issuer` e `config/sso-public-key`, o `verax-customer-bootstrap` avisa
a cada partida, no journal: "a Verax não entra neste nó até as linhas SSO_*".

**Emergência: o console fora do ar.** Apague `config/sso-issuer` e `config/sso-public-key` do SSM e rode de novo
`sudo bash verax-install.sh --aws <prefixo>` (com o instalador da versão do SSM): o node.conf sai sem as linhas `SSO_*`,
o nó reinicia, as sessões abertas pelo console caem, e a conta de suporte volta a ter o login com senha do painel. No
login do painel, **Esqueci minha senha** com o `config/support-email`: o link vai para esse e-mail (só com o SMTP do nó,
`config/smtp-*`; sem ele, não há caminho de emergência). Defina a senha, entre e cadastre o MFA do painel. Uma conta com o
MFA marcado sem segredo (desbloqueada à mão) não completa o login com senha: o MFA dela precisa ser desmarcado no banco,
só com o OK do responsável. **Para voltar**, grave de novo os dois parâmetros e rode o instalador: a conta volta a ser só
pelo console, a senha da emergência deixa de abrir o painel e as sessões de senha dela caem.

## 5. Atualizar e reconfigurar

**Atualizar a versão:** grave a versão nova em `<prefixo>/config/release`, baixe o instalador dessa versão (o mesmo
comando, com o SHA-256 dela) e rode `sudo bash verax-install.sh --atualizar` (o prefixo vem do node.conf; com
`--aws <prefixo> --atualizar`, ele tem de ser o mesmo). O instalador recusa uma versão que não seja a do SSM e uma mais
velha que a instalada, faz o backup do banco antes e roda o `install.sh` sem tocar no node.conf nem no cofre.

**Mudar a configuração** (o plano, o e-mail, o token do túnel trocado): mude os parâmetros e rode de novo
`sudo bash verax-install.sh --aws <prefixo>` com o instalador da versão do SSM. Ele relê o SSM inteiro, reescreve o
node.conf, o cofre local e as entradas do primeiro acesso e reinicia o nó; as contas que já existem não mudam, e nenhuma
senha nova sai sem o pedido. O instalador recusa um prefixo diferente do que instalou o nó (a configuração de outro
cliente nunca cai num nó instalado).

## 6. A AWS dos clientes

- **O worker** entra no papel `arn:aws:iam::<conta do cliente>:role/verax/verax-control-reader` com a credencial do papel
  da instância (a cadeia padrão do SDK, que no worker só alcança o metadata da EC2: a configuração recusa qualquer
  variável `AWS_*` que viria antes dele), o ExternalId do nó, a sessão `verax-control-worker` e 1 hora (o máximo de uma
  sessão encadeada). Uma sessão por conta, renovada 5 minutos antes de vencer. O STS é o da região da conta; se o
  cliente o desligou, o de us-east-1, com o aviso `region_disabled`. A conferência da conexão, o inventário, a
  descoberta e a coleta pela API são os mesmos da GCP.
- **O Wazuh** recebe as sessões no arquivo `sessions` da pasta dele, como na VM própria: o `verax-aws-token.timer` (a
  cada 10 minutos) roda o CLI `aws-sessions --assume-role` dentro do worker (`docker compose exec`, com o heap
  limitado a 128 MB), na sessão `verax-control-wazuh`. O host confere cada linha (com a validade de cada sessão) e
  troca o arquivo de uma vez; o botocore do manager pede a sessão nova perto do vencimento pelo ajudante
  `aws-session.py` (`credential_process`), e uma leitura que passa de 1 hora não morre com a sessão vencida.
- **Leitura que termina com erro a cada execução:** a fonte aparece como "Parada" com o motivo `run_failing` e o
  worker registra `fonte da AWS: a leitura do Wazuh termina com erro a cada execução` no log. O erro em si fica no
  registro do manager: as linhas `wazuh-modulesd:aws-s3` com `Returned exit code` em `/var/ossec/logs/ossec.log`,
  dentro do contêiner `wazuh.manager`.
- **A pilha do cliente** confia no papel do nó (`Principal` = `AWS_NODE_ROLE_ARN`) com a condição `sts:ExternalId` igual
  ao do nó. O painel mostra os dois valores; o template novo do papel de leitura é de outra entrega.
- **Erros na conta:** `trust_denied` (a pilha ainda não existe, não confia neste papel ou pede outro ExternalId; ou o
  papel do nó perdeu o `sts:AssumeRole`), `metadata_unavailable` (o worker não alcançou a credencial da instância:
  confira o limite de saltos 2, o perfil da instância e a guarda), `token_invalid` (a AWS recusou a credencial do nó;
  ela se renova sozinha).
- **Regiões opt-in:** a entrada no STS de uma região opt-in do cliente é assinada com a credencial da conta da Verax, que
  precisa ter a região habilitada. Para um cliente numa região assim, habilite-a na conta da Verax.

## 7. A guarda do metadata

O `verax-aws-metadata-guard.service` aplica o `aws-metadata-guard.sh` antes de o Docker subir, e o `start.sh up` de novo
a cada partida: na cadeia `VERAX-IMDS` do `DOCKER-USER`, só o worker (`172.30.53.10`) alcança `169.254.169.254`, e só no
TCP 80; o IPv6 do metadata (`fd00:ec2::254`) fica fechado para todos os contêineres. A API, o túnel, o banco, o manager
e o indexer do Wazuh nunca chegam à credencial da instância. O host continua com acesso. Para conferir:
`sudo iptables -S VERAX-IMDS` (a exceção do worker e o `DROP`) e, no fim do `wazuh-up`, o próprio `start.sh` confere que
o manager e o indexer não alcançam o metadata.

## 8. Backups

O `verax-backup.timer` faz o dump do banco todo dia em `/var/lib/verax/backups`, guardado por `backup-retention-days`
dias (7 por padrão). Com o `backup-bucket`, cada dump vai também para `s3://<bucket>/<nome>/postgres/` (o `<nome>` é o
último segmento do prefixo do SSM, a pasta em que o papel da instância grava), pelo AWS CLI do host e o papel da
instância, com a cifra padrão do bucket (SSE-KMS; o envio não passa `--sse`). Um envio que falha deixa o dump local e
sai com erro (o journal do `verax-backup` mostra o motivo). No bucket: Block Public Access, versionamento e as regras de
ciclo de vida da retenção e dos envios em partes incompletos (o nó não apaga nada lá).

Só o banco vai para o bucket: nunca o indexer nem os volumes do Wazuh, nem numa migração para a EC2 (a Verax não guarda
log bruto do cliente; o roteiro da migração, só com o banco e os segredos, está em `docs/runbooks/no-verax.md`, "Migração
e restauração de um nó").

## 9. O que não existe no nó na AWS

O estado do nó nos guest attributes, a célula, o Cloudflare por OAuth (vale o token colado), a fonte `gcp` com a
identidade do Google (a GCP é lida com a chave colada), a contribuição para a inteligência compartilhada (o nó só recebe
a lista) e os agentes do Wazuh nas instâncias do cliente.

A sincronização com o plano de controle existe desde 14/12/2026 (a versão do nó com `aws_identity`): o worker assina
com o papel da instância um `sts:GetCallerIdentity` que o plano de controle manda à AWS. O plano de controle aceita só
a conta Servidores (`/verax-cp/worker/NODE_SYNC_AWS_ACCOUNT_ID`) e o papel `verax-node-<slug>` de um cliente com o mesmo
slug, na infraestrutura da Verax. Sem esse parâmetro no cp-worker, a sincronização do nó na AWS recebe 503 e o nó tenta
de novo a cada chamada. No log do worker do nó, "sincronização com o plano de controle" mostra cada chamada; no do
cp-worker, `node_sync_aws_unavailable` (a STS fora do ar ou o parâmetro faltando) e `node_sync_refused` com o motivo
(`aws_refused_<código>`, `aws_account`, `aws_role`, `unknown_node_role` (nenhum cliente com o slug do papel),
`hosting_mismatch`, `tenant_not_eligible`, `platform_mismatch`).

## 10. Onde olhar

- `journalctl -u verax-node -u verax-wazuh -u verax-customer-bootstrap`: a partida e o primeiro acesso.
- `journalctl -u verax-aws-token`: as sessões do Wazuh (só as contagens e os códigos, como `trust_denied=1`).
- `journalctl -u verax-backup`: os backups.
- O log do worker (`docker compose -p verax logs worker`): "papel da instância conferido" na partida, ou o erro com os
  dois ARNs (nenhum é segredo) quando a credencial da EC2 não é a do `AWS_NODE_ROLE_ARN`.
