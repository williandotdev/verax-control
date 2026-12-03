variable "account_id" {
  description = "ID da conta da AWS da demonstração (a conta Verax Plataforma). Vem no `-var` ou num tfvars fora do repositório."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "ID de conta da AWS: 12 dígitos."
  }
}

variable "github_repository" {
  description = "Repositório do GitHub pelo nome (dono/nome), como aparece no `job_workflow_ref` do token OIDC. Só o workflow deste arquivo, na main, publica."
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
  description = "Environment do GitHub que publica a demonstração (o do painel.yml), restrito à branch main no GitHub."
  type        = string
  default     = "painel"

  validation {
    # O de assinatura (release) não publica nada além da versão do nó.
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.github_environment)) && var.github_environment != "release"
    error_message = "Use o environment do painel.yml (o padrão é painel), nunca o release."
  }
}

variable "github_workflow" {
  description = "Arquivo do workflow que publica, em .github/workflows/."
  type        = string
  default     = "painel.yml"

  validation {
    condition     = can(regex("^[a-z0-9-]+\\.ya?ml$", var.github_workflow))
    error_message = "Use só o nome do arquivo (ex.: painel.yml)."
  }
}
