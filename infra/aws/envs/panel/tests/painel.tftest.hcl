# Os painéis na CloudFront: o bucket privado (sem acesso público, sem ACL, com versões, cifrado e só com TLS) que só a
# distribuição dos painéis lê (OAC com sigv4 e a política com o AWS:SourceArn dela, só em sites/), a distribuição em
# *.control.veraxsistemas.com.br com o certificado do ACM, só HTTPS, TLS 1.2 no mínimo e as duas funções em todo
# caminho, o cache que respeita o arquivo e não passa nada do pedido ao S3, e o que as variáveis recusam.
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_s3_bucket" {
    defaults = {
      id                          = "verax-panel-111111111111"
      arn                         = "arn:aws:s3:::verax-panel-111111111111"
      bucket_regional_domain_name = "verax-panel-111111111111.s3.us-east-1.amazonaws.com"
    }
  }

  mock_resource "aws_acm_certificate" {
    defaults = {
      arn = "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-4000-8000-000000000000"
      domain_validation_options = [
        {
          domain_name           = "*.control.veraxsistemas.com.br"
          resource_record_name  = "_exemplo.control.veraxsistemas.com.br."
          resource_record_type  = "CNAME"
          resource_record_value = "_exemplo.acm-validations.aws."
        }
      ]
    }
  }

  mock_resource "aws_cloudfront_origin_access_control" {
    defaults = {
      id = "E2OACEXEMPLO1"
    }
  }

  mock_resource "aws_cloudfront_cache_policy" {
    defaults = {
      id = "00000000-0000-4000-8000-0000000000aa"
    }
  }

  mock_resource "aws_cloudfront_distribution" {
    defaults = {
      id          = "E1A2B3C4D5E6F7"
      arn         = "arn:aws:cloudfront::111111111111:distribution/E1A2B3C4D5E6F7"
      domain_name = "d111111abcdef8.cloudfront.net"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

override_resource {
  target = aws_cloudfront_function.viewer_request
  values = {
    arn = "arn:aws:cloudfront::111111111111:function/verax-panel-viewer-request"
  }
}

override_resource {
  target = aws_cloudfront_function.viewer_response
  values = {
    arn = "arn:aws:cloudfront::111111111111:function/verax-panel-viewer-response"
  }
}

variables {
  account_id = "111111111111"
}

run "bucket_privado" {
  command = apply

  assert {
    condition     = aws_s3_bucket.panel.bucket == "verax-panel-111111111111"
    error_message = "O bucket leva o ID da conta no nome (único, sem o ID no repositório)."
  }

  assert {
    condition = (
      aws_s3_bucket_public_access_block.panel.block_public_acls &&
      aws_s3_bucket_public_access_block.panel.block_public_policy &&
      aws_s3_bucket_public_access_block.panel.ignore_public_acls &&
      aws_s3_bucket_public_access_block.panel.restrict_public_buckets
    )
    error_message = "Nenhum acesso público: as quatro travas do bloqueio de acesso público ligadas."
  }

  assert {
    condition     = one(aws_s3_bucket_ownership_controls.panel.rule).object_ownership == "BucketOwnerEnforced"
    error_message = "ACL desligada (BucketOwnerEnforced): o acesso é só pela política."
  }

  assert {
    condition     = one(aws_s3_bucket_versioning.panel.versioning_configuration).status == "Enabled"
    error_message = "Versões ligadas: o que o deploy troca ou apaga fica como versão anterior."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.panel.rule).apply_server_side_encryption_by_default).sse_algorithm == "AES256"
    error_message = "Cifragem padrão do bucket ligada."
  }

  assert {
    condition = (
      one(aws_s3_bucket_lifecycle_configuration.panel.rule).status == "Enabled" &&
      one(one(aws_s3_bucket_lifecycle_configuration.panel.rule).noncurrent_version_expiration).noncurrent_days == 30 &&
      one(one(aws_s3_bucket_lifecycle_configuration.panel.rule).expiration).expired_object_delete_marker &&
      one(one(aws_s3_bucket_lifecycle_configuration.panel.rule).abort_incomplete_multipart_upload).days_after_initiation == 1
    )
    error_message = "As versões anteriores somem depois de 30 dias, com os marcadores de exclusão e os envios pela metade."
  }
}

run "so_a_distribuicao_dos_paineis_le" {
  command = apply

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.panel_bucket.statement : s
      if s.sid == "SoADistribuicaoDosPaineisLe" && s.effect == "Allow" &&
      toset(s.actions) == toset(["s3:GetObject"]) &&
      toset(s.resources) == toset(["arn:aws:s3:::verax-panel-111111111111/sites/*"]) &&
      one(s.principals).type == "Service" && toset(one(s.principals).identifiers) == toset(["cloudfront.amazonaws.com"]) &&
      one(s.condition).test == "StringEquals" && one(s.condition).variable == "AWS:SourceArn" &&
      toset(one(s.condition).values) == toset([aws_cloudfront_distribution.panel.arn])
    ]) == 1
    error_message = "Só a distribuição dos painéis (AWS:SourceArn) lê, só objetos, e só em sites/."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.panel_bucket.statement : s
      if s.effect == "Deny" && toset(s.actions) == toset(["s3:*"]) &&
      toset(s.resources) == toset(["arn:aws:s3:::verax-panel-111111111111", "arn:aws:s3:::verax-panel-111111111111/*"]) &&
      toset(one(s.principals).identifiers) == toset(["*"]) &&
      one(s.condition).test == "Bool" && one(s.condition).variable == "aws:SecureTransport" &&
      toset(one(s.condition).values) == toset(["false"])
    ]) == 1
    error_message = "Ninguém fala com o bucket sem TLS."
  }

  assert {
    condition     = length(data.aws_iam_policy_document.panel_bucket.statement) == 2
    error_message = "A política do bucket tem só a leitura da distribuição e a trava do TLS."
  }

  assert {
    condition     = aws_s3_bucket_policy.panel.policy == data.aws_iam_policy_document.panel_bucket.json
    error_message = "A política aplicada ao bucket é a do documento conferido aqui."
  }

  assert {
    condition = (
      aws_cloudfront_origin_access_control.panel.origin_access_control_origin_type == "s3" &&
      aws_cloudfront_origin_access_control.panel.signing_behavior == "always" &&
      aws_cloudfront_origin_access_control.panel.signing_protocol == "sigv4"
    )
    error_message = "O OAC assina todo pedido ao S3 com sigv4."
  }

  assert {
    condition = (
      length(aws_cloudfront_distribution.panel.origin) == 1 &&
      one(aws_cloudfront_distribution.panel.origin).origin_access_control_id == aws_cloudfront_origin_access_control.panel.id &&
      one(aws_cloudfront_distribution.panel.origin).domain_name == "verax-panel-111111111111.s3.us-east-1.amazonaws.com" &&
      length(one(aws_cloudfront_distribution.panel.origin).s3_origin_config) == 0 &&
      length(one(aws_cloudfront_distribution.panel.origin).custom_origin_config) == 0
    )
    error_message = "Uma origem só, o bucket dos painéis pelo endereço regional, lido pelo OAC (sem OAI nem site público)."
  }
}

run "distribuicao" {
  command = apply

  assert {
    condition     = aws_cloudfront_distribution.panel.aliases == toset(["*.control.veraxsistemas.com.br"])
    error_message = "A distribuição atende só os painéis de cliente (*.control.veraxsistemas.com.br)."
  }

  assert {
    condition = (
      one(aws_cloudfront_distribution.panel.viewer_certificate).acm_certificate_arn == aws_acm_certificate_validation.panel.certificate_arn &&
      one(aws_cloudfront_distribution.panel.viewer_certificate).ssl_support_method == "sni-only" &&
      one(aws_cloudfront_distribution.panel.viewer_certificate).minimum_protocol_version == "TLSv1.2_2021" &&
      one(aws_cloudfront_distribution.panel.viewer_certificate).cloudfront_default_certificate != true
    )
    error_message = "O certificado validado do ACM, por SNI, com TLS 1.2 (política 2021) no mínimo."
  }

  assert {
    condition = (
      one(aws_cloudfront_distribution.panel.default_cache_behavior).viewer_protocol_policy == "redirect-to-https" &&
      toset(one(aws_cloudfront_distribution.panel.default_cache_behavior).allowed_methods) == toset(["GET", "HEAD"]) &&
      toset(one(aws_cloudfront_distribution.panel.default_cache_behavior).cached_methods) == toset(["GET", "HEAD"]) &&
      one(aws_cloudfront_distribution.panel.default_cache_behavior).compress &&
      one(aws_cloudfront_distribution.panel.default_cache_behavior).cache_policy_id == aws_cloudfront_cache_policy.panel.id
    )
    error_message = "HTTP vira HTTPS, só leitura (GET e HEAD), compressão ligada e o cache dos painéis."
  }

  assert {
    condition = toset([
      for f in one(aws_cloudfront_distribution.panel.default_cache_behavior).function_association : "${f.event_type} ${f.function_arn}"
      ]) == toset([
      "viewer-request ${aws_cloudfront_function.viewer_request.arn}",
      "viewer-response ${aws_cloudfront_function.viewer_response.arn}",
    ])
    error_message = "As duas funções na distribuição: a viewer-request (cliente, rotas e prefixo) e a viewer-response (cabeçalhos)."
  }

  assert {
    condition     = length(aws_cloudfront_distribution.panel.ordered_cache_behavior) == 0
    error_message = "Nenhum outro comportamento de cache: as duas funções valem para todo caminho."
  }

  assert {
    condition = (
      aws_cloudfront_distribution.panel.enabled &&
      aws_cloudfront_distribution.panel.is_ipv6_enabled &&
      aws_cloudfront_distribution.panel.price_class == "PriceClass_All" &&
      aws_cloudfront_distribution.panel.http_version == "http2and3"
    )
    error_message = "Ligada, com IPv6, HTTP/3 e todas as regiões (inclui a América do Sul)."
  }

  assert {
    condition = (
      aws_cloudfront_cache_policy.panel.min_ttl == 0 &&
      aws_cloudfront_cache_policy.panel.default_ttl == 0 &&
      aws_cloudfront_cache_policy.panel.max_ttl == 31536000
    )
    error_message = "O cache respeita o Cache-Control do arquivo: no-cache revalida sempre (mínimo 0), /assets/ fica até um ano."
  }

  assert {
    condition = (
      one(one(aws_cloudfront_cache_policy.panel.parameters_in_cache_key_and_forwarded_to_origin).cookies_config).cookie_behavior == "none" &&
      one(one(aws_cloudfront_cache_policy.panel.parameters_in_cache_key_and_forwarded_to_origin).headers_config).header_behavior == "none" &&
      one(one(aws_cloudfront_cache_policy.panel.parameters_in_cache_key_and_forwarded_to_origin).query_strings_config).query_string_behavior == "none"
    )
    error_message = "Nem cookie, nem cabeçalho, nem query string entram na chave ou chegam ao S3 (a chave é o caminho já prefixado com o cliente)."
  }

  assert {
    condition     = output.distribution_domain_name == "d111111abcdef8.cloudfront.net"
    error_message = "A saída dá o destino do CNAME de cada painel."
  }

  assert {
    condition     = output.deploy_args == "--bucket verax-panel-111111111111 --distribution E1A2B3C4D5E6F7 --function verax-panel-viewer-response"
    error_message = "A saída dá os argumentos do deploy (scripts/panel-deploy-s3.mjs)."
  }
}

run "funcoes" {
  command = apply

  assert {
    condition = (
      aws_cloudfront_function.viewer_request.runtime == "cloudfront-js-2.0" &&
      aws_cloudfront_function.viewer_response.runtime == "cloudfront-js-2.0" &&
      aws_cloudfront_function.viewer_request.publish &&
      aws_cloudfront_function.viewer_response.publish
    )
    error_message = "As duas funções no runtime cloudfront-js-2.0, publicadas (só a publicada entra na distribuição)."
  }

  assert {
    condition = (
      aws_cloudfront_function.viewer_request.code == file("${path.module}/functions/viewer-request.js") &&
      aws_cloudfront_function.viewer_response.code == file("${path.module}/functions/viewer-response.js")
    )
    error_message = "O código publicado é o dos arquivos testados (scripts/panel-cloudfront-function.test.mjs)."
  }

  assert {
    condition = (
      strcontains(aws_cloudfront_function.viewer_request.code, "\nvar PANEL_DOMAIN = 'control.veraxsistemas.com.br';\n") &&
      strcontains(aws_cloudfront_function.viewer_response.code, "\nvar PANEL_DOMAIN = 'control.veraxsistemas.com.br';\n") &&
      strcontains(aws_cloudfront_function.viewer_response.code, "\nvar HEADER_RULES = [{")
    )
    error_message = "As funções tiram o cliente do mesmo domínio do certificado e da distribuição, e a viewer-response tem as regras geradas."
  }
}

run "certificado" {
  command = apply

  assert {
    condition = (
      aws_acm_certificate.panel.domain_name == "*.control.veraxsistemas.com.br" &&
      aws_acm_certificate.panel.validation_method == "DNS" &&
      one(aws_acm_certificate.panel.options).certificate_transparency_logging_preference == "ENABLED"
    )
    error_message = "Um certificado curinga do domínio dos painéis, validado por DNS, nos logs de transparência."
  }

  assert {
    condition     = aws_acm_certificate_validation.panel.certificate_arn == aws_acm_certificate.panel.arn
    error_message = "A distribuição só sobe com este certificado já emitido."
  }

  assert {
    condition = output.certificate_validation_records == [{
      name  = "_exemplo.control.veraxsistemas.com.br."
      type  = "CNAME"
      value = "_exemplo.acm-validations.aws."
    }]
    error_message = "A saída dá o registro de validação para criar no Cloudflare."
  }
}

run "conta_invalida" {
  command = plan

  variables {
    account_id = "conta-errada"
  }

  expect_failures = [var.account_id]
}

run "retencao_zero" {
  command = plan

  variables {
    noncurrent_version_days = 0
  }

  expect_failures = [var.noncurrent_version_days]
}

run "retencao_fracionada" {
  command = plan

  variables {
    noncurrent_version_days = 1.5
  }

  expect_failures = [var.noncurrent_version_days]
}
