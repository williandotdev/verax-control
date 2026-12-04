variable "account_id" {
  description = "ID da conta Verax Plataforma (só para conferir o perfil; não fica no repositório)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id precisa ter 12 dígitos."
  }
}

variable "region" {
  description = "Região da AWS."
  type        = string
  default     = "us-east-1"
}

variable "instance_type" {
  description = "Tipo da VM. A t3.small (2 GB, com 2 GB de swap) cabe os três papéis (Node) e o Postgres com os poucos documentos do plano."
  type        = string
  default     = "t3.small"
}

variable "disk_gb" {
  description = "Disco da VM (sistema, imagens e os dados do Postgres)."
  type        = number
  default     = 20
}

variable "availability_zone" {
  description = "Zona da VM (a sub-rede padrão dela, na VPC padrão da conta)."
  type        = string
  default     = "us-east-1a"
}

variable "servers_account_id" {
  description = "ID da conta Verax Servidores (os nós), para o papel da frota assumir o operador dela. Vazio: sem frota."
  type        = string
  default     = ""

  validation {
    condition     = var.servers_account_id == "" || can(regex("^[0-9]{12}$", var.servers_account_id))
    error_message = "servers_account_id precisa ter 12 dígitos (ou ficar vazio)."
  }
}

variable "fleet_panel_distribution_id" {
  description = "Id da distribuição da CloudFront dos painéis (envs/panel). Vazio: sem frota."
  type        = string
  default     = ""

  validation {
    condition     = var.fleet_panel_distribution_id == "" || can(regex("^[A-Z0-9]{8,32}$", var.fleet_panel_distribution_id))
    error_message = "Id de distribuição da CloudFront inválido."
  }
}

variable "fleet_demo_distribution_id" {
  description = "Id da distribuição da CloudFront da demonstração (envs/demo). Vazio: a demonstração fica fora da frota."
  type        = string
  default     = ""

  validation {
    condition     = var.fleet_demo_distribution_id == "" || can(regex("^[A-Z0-9]{8,32}$", var.fleet_demo_distribution_id))
    error_message = "Id de distribuição da CloudFront inválido."
  }
}

variable "github_repository" {
  description = "Repositório do GitHub pelo nome (dono/nome), como aparece no `job_workflow_ref` do token OIDC. Só o workflow de implantação, na main, assume o papel verax-cp-deployer."
  type        = string
  default     = "williandotdev/verax-control"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "Use o formato dono/nome."
  }
}

variable "github_owner_id" {
  description = "ID numérico do dono do repositório no GitHub (claim `repository_owner_id`). Nome de conta muda e pode ser reaproveitado; o ID não."
  type        = string
  default     = "92734416"

  validation {
    condition     = can(regex("^[0-9]{1,20}$", var.github_owner_id))
    error_message = "Só dígitos."
  }
}

variable "github_repository_id" {
  description = "ID numérico do repositório no GitHub (claim `repository_id`). Um repositório recriado com o mesmo nome tem outro ID e não entra."
  type        = string
  default     = "1441377752"

  validation {
    condition     = can(regex("^[0-9]{1,20}$", var.github_repository_id))
    error_message = "Só dígitos."
  }
}

variable "github_environment" {
  description = "Environment do GitHub que implanta o plano de controle (o do plano-controle.yml), restrito à branch main no GitHub."
  type        = string
  default     = "control-plane"

  validation {
    # O de assinatura (release) só assina a versão do nó; o do painel só publica a demonstração.
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.github_environment)) && !contains(["release", "painel"], var.github_environment)
    error_message = "Use o environment do plano-controle.yml (o padrão é control-plane), nunca o release nem o painel."
  }
}

variable "github_workflow" {
  description = "Arquivo do workflow que implanta, em .github/workflows/."
  type        = string
  default     = "plano-controle.yml"

  validation {
    condition     = can(regex("^[a-z0-9-]+\\.ya?ml$", var.github_workflow))
    error_message = "Use só o nome do arquivo (ex.: plano-controle.yml)."
  }
}
