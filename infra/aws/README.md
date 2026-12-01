# Infraestrutura da Verax na AWS

A Verax saiu da GCP para a AWS em 30/11/2026 (a conta de faturamento da GCP ficou inadimplente). Tudo fica na região
**us-east-1**, numa organização com uma conta por função:

| Conta                | O que tem                                                                                  |
| -------------------- | ------------------------------------------------------------------------------------------ |
| Gestão (principal)   | Só faturamento, acessos (IAM Identity Center) e a trilha do CloudTrail da organização      |
| **Verax Plataforma** | A chave de release do nó (`envs/release`); depois, o painel, o site e o plano de controle  |
| **Verax Servidores** | Os nós dos clientes (`envs/nodes`): um servidor por cliente, que lê a conta AWS do cliente |

Separar as contas não custa nada (a fatura e os créditos ficam juntos na principal) e é a única fronteira de verdade na
AWS: a conta dos nós, em que o papel de leitura de cada cliente confia, não divide nada com o site nem com o painel.

Nenhum ID de conta entra no repositório: cada ambiente recebe o dele por `-var account_id=…` (ou num tfvars fora do
repositório), e o nome do bucket de estado por `terraform init -backend-config=bucket=…`. O provider para no `plan` se
o perfil apontar para outra conta (`allowed_account_ids`).

## Ambientes

- **`envs/release`** (Plataforma): a chave do KMS que assina o manifesto de cada versão do nó e o papel do workflow
  `Versão do nó`, que só assina o digest. Roteiro: `docs/runbooks/versao-no.md`.
- **`envs/nodes`** (Servidores): a VPC só de saída (duas sub-redes públicas, sem NAT, o grupo padrão sem regras e o
  registro do tráfego por 1 ano), a chave `alias/verax-nodes` (discos, backups do banco e registro), o bucket dos
  backups do banco (35 dias), o snapshot diário dos discos (7 dias) e um nó por cliente (`modules/node`). O mapa `nodes`
  (o slug e o ExternalId de cada cliente) fica num tfvars fora do repositório.

## O nó de um cliente (`modules/node`)

- **VM:** Debian 12 oficial (a mesma base do nó na GCP), `t3.large` (8 GB, o perfil com o Wazuh; as imagens do nó ainda
  são só x86_64), disco gp3 de 60 GB cifrado com a chave dos nós, protegida contra exclusão. Só IMDSv2, com salto 2
  (o worker, num contêiner, chega às credenciais da VM; o guarda de metadados do nó bloqueia os outros contêineres).
- **Rede:** nenhuma porta de entrada. Na saída, só HTTPS, HTTP (o apt), o túnel do Cloudflare (7844), SMTP e NTP. O IP
  público é um IP fixo (Elastic IP), que vai na pilha do cliente (`NodeEgressIps`): a VM pode ser recriada sem trocar o
  IP.
- **Papel (`/verax/nodes/verax-node-<slug>`):** entra no papel de leitura do cliente (`/verax/verax-control-reader`, em
  qualquer conta) **só com o ExternalId do nó**, lê só a própria configuração no Parameter Store (`/verax/nodes/<slug>/`)
  e só grava o próprio backup (`<slug>/` no bucket). O ARN dele vai na pilha do cliente (`NodeRoleArn`); o papel tem
  `prevent_destroy`, porque um papel recriado ganha outro ID interno e a confiança do cliente deixa de valer.
- **Acesso dos operadores:** pelo SSM (Session Manager e Run Command), sem SSH. A AMI do Debian não traz o SSM Agent: o
  primeiro boot o instala do bucket oficial da AWS e só se a assinatura fechar com a chave pública fixada em
  `modules/node/ssm-agent.asc` (impressão digital `1C5B 395C BE5E 74E2 F1CA 2159 2784 DBF3 88D1 9D46`, a da
  documentação da AWS). **A chave vence em 25/11/2027:** troque o arquivo antes.
- **Boot:** o mesmo script do nó na GCP (`boot.sh.tftpl`: a pasta dos dados, 2 GB de swap cifrado e o kernel para o
  Wazuh), a cada boot, pela unidade `verax-boot.service`. Nenhum segredo passa pelos dados de usuário da VM: a
  instalação do nó é feita depois, pelo Run Command (`docs/runbooks/no-na-aws.md`).

## Aplicar

```bash
cd infra/aws/envs/nodes
export AWS_PROFILE=PERFIL_DA_CONTA_SERVIDORES
terraform init -backend-config="bucket=BUCKET_DE_ESTADO_DA_CONTA"
terraform plan -var-file=CAMINHO/FORA/DO/REPOSITORIO/nodes.tfvars
terraform apply -var-file=CAMINHO/FORA/DO/REPOSITORIO/nodes.tfvars
terraform output nodes   # NodeRoleArn e NodeEgressIps de cada cliente, para a pilha dele
```

O ExternalId de um nó novo: `printf 'vx-%s\n' "$(openssl rand -hex 16)"`. Não é segredo, mas é único por nó (a variável
recusa dois iguais).
