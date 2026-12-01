output "role_arn" {
  description = "O ARN do papel do nó: o parâmetro NodeRoleArn da pilha de cada cliente."
  value       = aws_iam_role.node.arn
}

output "egress_ip" {
  description = "O IP de saída fixo do nó, com /32: o parâmetro NodeEgressIps da pilha de cada cliente."
  value       = "${aws_eip.node.public_ip}/32"
}

output "instance_id" {
  description = "A VM do nó (para o Session Manager e o Run Command)."
  value       = aws_instance.node.id
}

output "ssm_prefix" {
  description = "O prefixo da configuração do nó no Parameter Store."
  value       = local.ssm_prefix
}
