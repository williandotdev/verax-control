# Chave de release do nó na AWS: a chave do KMS que assina o manifesto de cada versão do nó, e a única identidade que
# pode usá-la, o workflow `Versão do nó` (.github/workflows/versao-no.yml) no environment `release` do GitHub, que exige
# aprovação. Substitui a chave do Cloud KMS (infra/gcp/envs/release) na saída da GCP; a pública da chave antiga continua
# no pacote do nó (infra/node/keys) enquanto houver nó instalado com ela.
#
# Fica na conta Verax Plataforma, com estado próprio, separada da conta dos nós (Verax Servidores): quem comprometer um
# nó não assina uma versão. Roteiro: docs/runbooks/versao-no.md.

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
    key          = "release/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region = var.region
  # Um perfil apontado para a conta errada para no `plan`, antes de criar qualquer coisa.
  allowed_account_ids = [var.account_id]

  # Etiquetas em todos os recursos que aceitam: dá para achar tudo o que o Terraform criou no console.
  default_tags {
    tags = {
      project    = "verax-control"
      component  = "release"
      managed-by = "terraform"
    }
  }
}
