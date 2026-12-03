variable "account_id" {
  description = "ID da conta dos nós (Verax Servidores). Vem no `-var` ou num tfvars fora do repositório."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "ID de conta da AWS: 12 dígitos."
  }
}

variable "region" {
  description = "Região dos nós."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "Use uma região da AWS (ex.: us-east-1)."
  }
}

variable "vpc_cidr" {
  description = "Faixa da VPC dos nós (/16). As sub-redes públicas são as duas primeiras /24."
  type        = string
  default     = "10.40.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && endswith(var.vpc_cidr, "/16")
    error_message = "Use uma faixa /16 (ex.: 10.40.0.0/16)."
  }
}

variable "availability_zones" {
  description = "As duas zonas das sub-redes dos nós, fixas: uma zona nova na região não muda a rede."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]

  validation {
    condition     = length(var.availability_zones) == 2 && alltrue([for zone in var.availability_zones : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9][a-z]$", zone))])
    error_message = "Informe duas zonas da região (ex.: us-east-1a e us-east-1b)."
  }
}

variable "nodes" {
  description = "Os nós, um por cliente, pelo slug (minúsculas, números e hífen). O ExternalId de cada um vai na pilha do cliente; o tfvars com os slugs e os ExternalIds fica fora do repositório."
  type = map(object({
    external_id  = string
    machine_type = optional(string, "t3.large")
    disk_gb      = optional(number, 60)
    # Qual das duas sub-redes (0 ou 1, uma por zona de disponibilidade).
    subnet = optional(number, 0)
  }))
  default = {}

  validation {
    condition     = alltrue([for slug in keys(var.nodes) : can(regex("^[a-z0-9][a-z0-9-]{0,39}$", slug))])
    error_message = "O slug de cada nó: de 1 a 40 caracteres, minúsculas, números e hífen."
  }

  validation {
    condition     = alltrue([for node in values(var.nodes) : contains([0, 1], node.subnet)])
    error_message = "A sub-rede de cada nó é 0 ou 1."
  }

  validation {
    condition     = length(distinct([for node in values(var.nodes) : node.external_id])) == length(var.nodes)
    error_message = "Cada nó tem o próprio ExternalId: dois nós com o mesmo valor entrariam no papel um do outro."
  }
}

variable "control_plane_account_id" {
  description = "ID da conta Verax Plataforma (o plano de controle), cujo papel verax-cp-fleet assume o operador da frota (fleet.tf). Vazio: sem frota."
  type        = string
  default     = ""

  validation {
    condition     = var.control_plane_account_id == "" || can(regex("^[0-9]{12}$", var.control_plane_account_id))
    error_message = "control_plane_account_id precisa ter 12 dígitos (ou ficar vazio)."
  }
}

variable "github_repository" {
  description = "O repositório dos releases do nó (dono/repositório), de onde o documento verax-node-update baixa o instalador."
  type        = string
  default     = "williandotdev/verax-control"

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$", var.github_repository))
    error_message = "Use dono/repositório."
  }
}
