# Os nós dos clientes na AWS (conta Verax Servidores): a rede só de saída, a chave KMS dos nós, o bucket dos backups do
# banco, o snapshot diário dos discos e um nó por cliente (modules/node). Substitui o projeto dos nós na GCP
# (infra/gcp/envs/nodes-platform e envs/tenant). Roteiro: docs/runbooks/no-na-aws.md.

terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.71.0"
    }
  }

  # Estado no bucket de estado da conta (criado à parte, com versões, cifragem e só TLS), com lock nativo do S3. O
  # nome do bucket vem no `terraform init -backend-config=bucket=…`: o ID da conta não entra no repositório.
  backend "s3" {
    key          = "nodes/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region = var.region
  # Um perfil apontado para a conta errada para no `plan`, antes de criar qualquer coisa.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      project    = "verax-control"
      component  = "nodes"
      managed-by = "terraform"
    }
  }
}
