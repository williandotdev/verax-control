# O nó de um cliente na AWS (conta Verax Servidores): a VM (EC2), o papel dela, o IP de saída fixo e o grupo de
# segurança. A VM roda o pacote do nó (infra/node) na plataforma `aws`: sem metadados da GCP, com a configuração no
# Parameter Store, e entra na conta do cliente pelo AssumeRole com o ExternalId do nó (docs/runbooks/no-na-aws.md).

terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.71.0"
    }
  }
}
