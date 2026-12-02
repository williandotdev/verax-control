output "certificate_validation_records" {
  description = "Registros de validação do certificado no ACM: crie cada um no Cloudflare (CNAME, sem proxy) antes do apply completo."
  value = [
    for option in aws_acm_certificate.demo.domain_validation_options : {
      name  = option.resource_record_name
      type  = option.resource_record_type
      value = option.resource_record_value
    }
  ]
}

output "distribution_domain_name" {
  description = "Destino do CNAME de control.veraxsistemas.com.br no Cloudflare, sem proxy."
  value       = aws_cloudfront_distribution.demo.domain_name
}

output "deploy_role_arn" {
  description = "Papel que o painel.yml assume (variável AWS_DEMO_ROLE_ARN do environment painel)."
  value       = aws_iam_role.deployer.arn
}

output "deploy_args" {
  description = "Os argumentos do scripts/demo-deploy-s3.sh: o bucket e a distribuição."
  value       = "${aws_s3_bucket.demo.bucket} ${aws_cloudfront_distribution.demo.id}"
}
