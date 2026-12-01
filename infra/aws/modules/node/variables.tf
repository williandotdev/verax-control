variable "slug" {
  description = "Identificador do cliente (minúsculas, números e hífen): nomeia a VM (vx-<slug>), o papel (verax-node-<slug>) e o prefixo do Parameter Store (/verax/nodes/<slug>/)."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,39}$", var.slug))
    error_message = "Use de 1 a 40 caracteres: minúsculas, números e hífen, começando por letra ou número."
  }
}

variable "account_id" {
  description = "ID da conta dos nós (Verax Servidores)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "ID de conta da AWS: 12 dígitos."
  }
}

variable "region" {
  description = "Região da VM e do Parameter Store."
  type        = string
}

variable "vpc_id" {
  description = "VPC dos nós."
  type        = string
}

variable "subnet_id" {
  description = "Sub-rede pública da VM (só saída: nenhuma porta de entrada é aberta)."
  type        = string
}

variable "kms_key_arn" {
  description = "Chave KMS dos nós: cifra o disco da VM e os backups do banco."
  type        = string
}

variable "backup_bucket" {
  description = "Bucket dos backups do banco dos nós. O nó só grava no prefixo dele (<slug>/)."
  type        = string
}

variable "external_id" {
  description = "ExternalId do nó: vai na pilha do cliente (parâmetro ExternalId) e na condição do papel do nó. Não é segredo; impede que outro nó use o papel do cliente (confused deputy). De 16 a 64 caracteres."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{15,63}$", var.external_id))
    error_message = "ExternalId: de 16 a 64 caracteres (letras, números e hífen), começando por letra ou número."
  }
}

variable "machine_type" {
  description = "Tipo da VM. O perfil standard (com o Wazuh) precisa de 8 GB. As imagens do nó ainda são só x86_64 (sem Graviton por enquanto)."
  type        = string
  default     = "t3.large"

  validation {
    condition     = contains(["t3.large", "t3a.large", "t3.xlarge", "m7i.large", "m7a.large"], var.machine_type)
    error_message = "Use um tipo x86_64 com 8 GB ou mais: t3.large, t3a.large, t3.xlarge, m7i.large ou m7a.large."
  }
}

variable "disk_gb" {
  description = "Tamanho do disco (sistema, banco e dados do Wazuh), em GB. Cresce sem recriar a VM."
  type        = number
  default     = 60

  validation {
    condition     = var.disk_gb >= 40 && var.disk_gb <= 500 && floor(var.disk_gb) == var.disk_gb
    error_message = "De 40 a 500 GB, inteiro."
  }
}

variable "node_profile" {
  description = "Perfil do nó: standard (nó de cliente, com o Wazuh)."
  type        = string
  default     = "standard"

  validation {
    condition     = contains(["standard"], var.node_profile)
    error_message = "Na AWS, só o perfil standard."
  }
}
