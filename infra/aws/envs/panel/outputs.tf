output "certificate_validation_records" {
  description = "Registros de validação do certificado no ACM: crie cada um no Cloudflare (CNAME, sem proxy) antes do apply completo (docs/runbooks/painel-na-aws.md)."
  value = [
    for option in aws_acm_certificate.panel.domain_validation_options : {
      name  = option.resource_record_name
      type  = option.resource_record_type
      value = option.resource_record_value
    }
  ]
}

output "distribution_domain_name" {
  description = "Destino do CNAME de cada painel no Cloudflare: <cliente>.control.veraxsistemas.com.br aponta para este nome, sem proxy."
  value       = aws_cloudfront_distribution.panel.domain_name
}

output "deploy_args" {
  description = "Os argumentos da AWS para o scripts/panel-deploy-s3.mjs (o bucket, a distribuição e a função que o deploy confere)."
  value       = "--bucket ${aws_s3_bucket.panel.bucket} --distribution ${aws_cloudfront_distribution.panel.id} --function ${aws_cloudfront_function.viewer_response.name}"
}
