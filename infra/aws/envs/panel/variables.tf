variable "account_id" {
  description = "ID da conta da AWS dos painéis (a conta Verax Plataforma). Vem no `-var` ou num tfvars fora do repositório."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "ID de conta da AWS: 12 dígitos."
  }
}

variable "noncurrent_version_days" {
  description = "Dias em que o bucket guarda a versão anterior de um arquivo trocado ou apagado por um deploy. A volta de versão é publicar o bundle anterior de novo; a cópia no bucket é a rede de segurança."
  type        = number
  default     = 30
  nullable    = false

  validation {
    condition     = var.noncurrent_version_days >= 1 && var.noncurrent_version_days <= 365 && floor(var.noncurrent_version_days) == var.noncurrent_version_days
    error_message = "Um número inteiro de dias, de 1 a 365."
  }
}
