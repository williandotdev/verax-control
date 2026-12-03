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
