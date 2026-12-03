# Plano de controle (cp-public, cp-admin e cp-worker) e o console do responsável na AWS: uma VM na conta Verax
# Plataforma com o Postgres e os três papéis em contêineres, atrás do Caddy (conta. e admin.veraxsistemas.com.br).
# Substitui o Cloud Run e o Firestore na saída da GCP. Roteiro: README.md desta pasta.

terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.71.0"
    }
  }

  # Estado no bucket de estado da conta (o mesmo de envs/release), com lock nativo do S3. O nome do bucket vem no
  # `terraform init -backend-config=bucket=…`: o ID da conta não entra no repositório.
  backend "s3" {
    key          = "control-plane/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  # us-east-1, como o resto da conta (o estado, os painéis e a release).
  region = "us-east-1"
  # Um perfil apontado para a conta errada para no `plan`, antes de criar qualquer coisa.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      project    = "verax-control"
      component  = "control-plane"
      managed-by = "terraform"
    }
  }
}
