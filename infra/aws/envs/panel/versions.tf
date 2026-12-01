# Painéis dos clientes na AWS: um bucket privado com uma pasta por cliente (sites/<cliente>/) atrás de uma distribuição
# da CloudFront em *.control.veraxsistemas.com.br, com o certificado do ACM e as duas funções que fazem o que o Firebase
# Hosting fazia (o cliente pelo endereço, as rotas da aplicação, os cabeçalhos e a CSP de cada cliente). Substitui o
# Firebase Hosting na saída da GCP.
#
# Fica na conta Verax Plataforma, com estado próprio. O conteúdo de cada pasta não passa pelo Terraform: quem publica é o
# scripts/panel-deploy-s3.mjs, com o bundle da versão do nó do cliente. Roteiro: docs/runbooks/painel-na-aws.md.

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
    key          = "panel/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  # us-east-1: a CloudFront só aceita certificado do ACM desta região, e o bucket fica junto (a CloudFront guarda os
  # arquivos perto de quem acessa; a origem só é lida quando o cache não tem).
  region = "us-east-1"
  # Um perfil apontado para a conta errada para no `plan`, antes de criar qualquer coisa.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      project    = "verax-control"
      component  = "panel"
      managed-by = "terraform"
    }
  }
}
