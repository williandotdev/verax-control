variable "account_id" {
  description = "ID da conta da AWS onde fica a chave de release (a conta Verax Plataforma). Nunca a conta dos nós. Vem no `-var` ou num tfvars fora do repositório."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "ID de conta da AWS: 12 dígitos."
  }
}

variable "region" {
  description = "Região da chave. Assinar é uma chamada pequena por versão: a região não pesa no custo nem no tempo."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "Use uma região da AWS (ex.: us-east-1)."
  }
}

variable "github_repository" {
  description = "Repositório do GitHub pelo nome (dono/nome), como aparece no `job_workflow_ref` do token OIDC. Só o workflow deste arquivo, na main, assina."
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
  description = "Environment do GitHub que assina. Configure-o no GitHub com aprovação obrigatória e só a branch main (docs/runbooks/versao-no.md)."
  type        = string
  default     = "release"

  validation {
    # Os environments que já existem fazem outras coisas e não pedem aprovação: nenhum deles pode assinar.
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.github_environment)) && !contains(["imagens", "painel", "control-plane"], var.github_environment)
    error_message = "Use um environment só para a assinatura (o padrão é release), nunca imagens, painel ou control-plane."
  }
}

variable "github_workflow" {
  description = "Arquivo do workflow que assina, em .github/workflows/."
  type        = string
  default     = "versao-no.yml"

  validation {
    condition     = can(regex("^[a-z0-9-]+\\.ya?ml$", var.github_workflow))
    error_message = "Use só o nome do arquivo (ex.: versao-no.yml)."
  }
}
