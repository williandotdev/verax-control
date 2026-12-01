output "github_environment" {
  description = "Variáveis do environment de assinatura no GitHub (docs/runbooks/versao-no.md): o papel que o workflow assume e a chave que assina."
  value = {
    RELEASE_AWS_ROLE_ARN = aws_iam_role.signer.arn
    RELEASE_AWS_KEY_ARN  = aws_kms_key.node_manifest.arn
  }
}

output "release_public_key_file" {
  description = "Onde a pública da chave entra no repositório (por PR, antes da primeira versão assinada com ela)."
  value       = "infra/node/keys/release-node-manifest-aws-v1.pem"
}

output "release_public_key_pem" {
  description = "A pública da chave (PEM), o conteúdo de release_public_key_file."
  value       = data.aws_kms_public_key.node_manifest.public_key_pem
}
