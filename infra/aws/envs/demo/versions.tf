# Demonstração comercial do painel na AWS (control.veraxsistemas.com.br): um bucket privado atrás de uma distribuição
# da CloudFront, com o certificado do ACM, a função das rotas da aplicação e os cabeçalhos de segurança do build da
# demonstração. Substitui o site verax-control-demo do Firebase Hosting na saída da GCP. A demonstração não tem API nem
# dado de cliente: tudo é simulado no navegador.
#
# Fica na conta Verax Plataforma, com estado próprio. O conteúdo não passa pelo Terraform: quem publica é o
# scripts/demo-deploy-s3.sh (o workflow painel.yml, com o papel deste ambiente).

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
    key          = "demo/terraform.tfstate"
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
      component  = "demo"
      managed-by = "terraform"
    }
  }
}
