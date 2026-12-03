# A demonstração na CloudFront: o bucket privado que só a distribuição dela lê (OAC com sigv4 e o AWS:SourceArn), a
# distribuição só em control.veraxsistemas.com.br, só HTTPS com TLS 1.2, a função das rotas e os cabeçalhos do build
# (headers.json) em todo caminho, e o papel do workflow painel.yml preso ao repositório, à main e ao environment.
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_s3_bucket" {
    defaults = {
      id                          = "verax-demo-111111111111"
      arn                         = "arn:aws:s3:::verax-demo-111111111111"
      bucket_regional_domain_name = "verax-demo-111111111111.s3.us-east-1.amazonaws.com"
    }
  }

  mock_resource "aws_acm_certificate" {
    defaults = {
      arn = "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-4000-8000-000000000000"
    }
  }

  mock_resource "aws_cloudfront_distribution" {
    defaults = {
      id          = "E1A2B3C4D5E6F7"
      arn         = "arn:aws:cloudfront::111111111111:distribution/E1A2B3C4D5E6F7"
      domain_name = "d111111abcdef8.cloudfront.net"
    }
  }

  mock_resource "aws_cloudfront_function" {
    defaults = {
      arn = "arn:aws:cloudfront::111111111111:function/verax-demo-viewer-request"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/verax/verax-demo-deployer"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }

  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    }
  }
}

variables {
  account_id = "111111111111"
}

run "demonstracao" {
  command = apply

  assert {
    condition     = aws_s3_bucket_public_access_block.demo.block_public_acls && aws_s3_bucket_public_access_block.demo.block_public_policy && aws_s3_bucket_public_access_block.demo.ignore_public_acls && aws_s3_bucket_public_access_block.demo.restrict_public_buckets
    error_message = "O bucket da demonstração não pode ter acesso público."
  }

  assert {
    condition     = aws_cloudfront_distribution.demo.aliases == toset(["control.veraxsistemas.com.br"])
    error_message = "A distribuição serve só o endereço da demonstração."
  }

  assert {
    condition     = one(aws_cloudfront_distribution.demo.viewer_certificate).minimum_protocol_version == "TLSv1.2_2021" && one(aws_cloudfront_distribution.demo.viewer_certificate).ssl_support_method == "sni-only"
    error_message = "Só HTTPS por SNI, com TLS 1.2 no mínimo."
  }

  assert {
    condition     = one(aws_cloudfront_distribution.demo.default_cache_behavior).viewer_protocol_policy == "redirect-to-https" && one(aws_cloudfront_distribution.demo.default_cache_behavior).response_headers_policy_id == aws_cloudfront_response_headers_policy.demo.id
    error_message = "Todo pedido vai para HTTPS e recebe os cabeçalhos do build."
  }

  assert {
    condition     = aws_cloudfront_origin_access_control.demo.signing_behavior == "always" && aws_cloudfront_origin_access_control.demo.signing_protocol == "sigv4"
    error_message = "A distribuição lê o bucket só pelo OAC assinado."
  }

  assert {
    condition     = one(one(aws_cloudfront_response_headers_policy.demo.security_headers_config).content_security_policy).content_security_policy == jsondecode(file("${path.module}/headers.json"))["Content-Security-Policy"]
    error_message = "A CSP da distribuição é a do build (headers.json)."
  }

  assert {
    condition     = one(one(aws_cloudfront_response_headers_policy.demo.security_headers_config).strict_transport_security).access_control_max_age_sec == 63072000 && one(one(aws_cloudfront_response_headers_policy.demo.security_headers_config).strict_transport_security).include_subdomains
    error_message = "O HSTS é o do build: dois anos, com os subdomínios."
  }

  assert {
    condition     = local.github_token_conditions["token.actions.githubusercontent.com:environment"] == "painel" && local.github_token_conditions["token.actions.githubusercontent.com:ref"] == "refs/heads/main" && local.github_token_conditions["token.actions.githubusercontent.com:job_workflow_ref"] == "williandotdev/verax-control/.github/workflows/painel.yml@refs/heads/main"
    error_message = "Só o painel.yml, na main e no environment painel, assume o papel."
  }
}

run "environment_de_assinatura_recusado" {
  command = plan

  variables {
    github_environment = "release"
  }

  expect_failures = [var.github_environment]
}
