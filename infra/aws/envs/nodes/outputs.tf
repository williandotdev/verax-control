output "nodes" {
  description = "Por nó: os valores da pilha do cliente (NodeRoleArn e NodeEgressIps), a VM e o prefixo da configuração no Parameter Store."
  value = {
    for slug, node in module.node : slug => {
      node_role_arn   = node.role_arn
      node_egress_ips = node.egress_ip
      instance_id     = node.instance_id
      ssm_prefix      = node.ssm_prefix
    }
  }
}

output "backup_bucket" {
  description = "O bucket dos backups do banco dos nós (o BACKUP_BUCKET da configuração de cada nó)."
  value       = module.backups.id
}
