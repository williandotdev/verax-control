locals {
  # O endereço da demonstração (DEMO_DOMAIN em .github/workflows/painel.yml e DEMO_HOST na função viewer-request).
  demo_domain = "control.veraxsistemas.com.br"
  # O ID da conta deixa o nome único sem entrar no repositório.
  bucket_name = "verax-demo-${var.account_id}"
  origin_id   = "demo-s3"

  # Os cabeçalhos de segurança do build da demonstração (firebaseHostingConfig em apps/web/src/hosting.ts, com a API na
  # própria origem), sem o Cache-Control, que vai em cada arquivo pelo deploy. O teste
  # apps/web/src/hosting-demo-aws.test.ts confere este arquivo com o build: se a CSP mudar, o teste aponta.
  headers = jsondecode(file("${path.module}/headers.json"))
  # O HSTS vai escrito por extenso na política (o Checkov, CKV_AWS_259, só lê valor literal); a precondição da política
  # para o plano se o build mudar o cabeçalho.
  hsts = "max-age=63072000; includeSubDomains"

  github_owner   = split("/", var.github_repository)[0]
  github_name    = split("/", var.github_repository)[1]
  github_subject = "repo:${local.github_owner}@${var.github_owner_id}/${local.github_name}@${var.github_repository_id}:environment:${var.github_environment}"
  github_token_conditions = {
    "token.actions.githubusercontent.com:aud"                 = "sts.amazonaws.com"
    "token.actions.githubusercontent.com:sub"                 = local.github_subject
    "token.actions.githubusercontent.com:repository_owner_id" = var.github_owner_id
    "token.actions.githubusercontent.com:repository_id"       = var.github_repository_id
    "token.actions.githubusercontent.com:environment"         = var.github_environment
    "token.actions.githubusercontent.com:ref"                 = "refs/heads/main"
    "token.actions.githubusercontent.com:job_workflow_ref"    = "${var.github_repository}/.github/workflows/${var.github_workflow}@refs/heads/main"
  }
}

# ---------------------------------------------------------------------------------------------------------------------
# Bucket: os arquivos do build da demonstração, lidos só pela distribuição.

resource "aws_s3_bucket" "demo" {
  #checkov:skip=CKV_AWS_18:O conteúdo é o bundle público da demonstração; quem grava é o deploy (CloudTrail registra a gestão), e o acesso de quem lê passa pela CloudFront.
  #checkov:skip=CKV_AWS_144:O bucket se refaz do build da main a cada publicação: uma cópia em outra região não acrescenta nada.
  #checkov:skip=CKV_AWS_145:SSE-S3 basta: o conteúdo é o bundle público da demonstração, sem dado de cliente.
  #checkov:skip=CKV2_AWS_62:Ninguém reage a evento do bucket: o deploy publica e invalida o cache na mesma execução.
  bucket = local.bucket_name
}

resource "aws_s3_bucket_ownership_controls" "demo" {
  bucket = aws_s3_bucket.demo.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket = aws_s3_bucket.demo.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "demo" {
  bucket = aws_s3_bucket.demo.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Exceção à regra AWS-0132 do Trivy (chave própria do KMS), pelo mesmo motivo do CKV_AWS_145 no bucket.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "demo" {
  bucket = aws_s3_bucket.demo.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# O deploy apaga o que não é da versão publicada: a cópia fica como versão anterior por 30 dias e depois some.
resource "aws_s3_bucket_lifecycle_configuration" "demo" {
  bucket = aws_s3_bucket.demo.id

  rule {
    id     = "versoes-anteriores"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    expiration {
      expired_object_delete_marker = true
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.demo]
}

# Só a distribuição da demonstração lê (o AWS:SourceArn é o dela, assinado pelo OAC); ninguém fala com o bucket sem TLS.
data "aws_iam_policy_document" "demo_bucket" {
  statement {
    sid       = "SoADistribuicaoDaDemonstracaoLe"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.demo.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.demo.arn]
    }
  }

  statement {
    sid       = "SoComTLS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.demo.arn, "${aws_s3_bucket.demo.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "demo" {
  bucket = aws_s3_bucket.demo.id
  policy = data.aws_iam_policy_document.demo_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.demo]
}

# ---------------------------------------------------------------------------------------------------------------------
# Certificado: control.veraxsistemas.com.br no ACM de us-east-1, validado por DNS. O DNS fica no Cloudflare: o registro
# de validação (saída certificate_validation_records) é criado à mão, e o ACM o renova enquanto o registro existir.

resource "aws_acm_certificate" "demo" {
  domain_name       = local.demo_domain
  validation_method = "DNS"

  options {
    certificate_transparency_logging_preference = "ENABLED"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Espera o ACM emitir o certificado (depois do registro de validação no Cloudflare). Sem ele, a distribuição não sobe.
resource "aws_acm_certificate_validation" "demo" {
  certificate_arn = aws_acm_certificate.demo.arn
}

# ---------------------------------------------------------------------------------------------------------------------
# CloudFront

resource "aws_cloudfront_origin_access_control" "demo" {
  name                              = "verax-demo"
  description                       = "Verax Control - a distribuicao da demonstracao le o bucket dela"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

# O cache respeita o Cache-Control de cada arquivo (gravado pelo deploy): no-cache é revalidado na origem, e os de
# /assets/ (com hash no nome) ficam até um ano. A chave é só o caminho.
resource "aws_cloudfront_cache_policy" "demo" {
  name        = "verax-demo"
  comment     = "Verax Control - demonstracao: Cache-Control do arquivo, chave so pelo caminho"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 31536000

  parameters_in_cache_key_and_forwarded_to_origin {
    enable_accept_encoding_brotli = true
    enable_accept_encoding_gzip   = true

    cookies_config {
      cookie_behavior = "none"
    }

    headers_config {
      header_behavior = "none"
    }

    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

# Os cabeçalhos que o Firebase Hosting punha (headers.json): a demonstração tem uma CSP só, então cabe numa policy fixa.
resource "aws_cloudfront_response_headers_policy" "demo" {
  #checkov:skip=CKV_AWS_259:O HSTS tem 2 anos e includeSubDomains, como no build; o preload (que a regra exige) inscreveria veraxsistemas.com.br inteiro na lista de pré-carga dos navegadores, uma decisão do domínio, não da demonstração.
  name    = "verax-demo"
  comment = "Verax Control - demonstracao: cabecalhos de seguranca do build"

  security_headers_config {
    content_security_policy {
      content_security_policy = local.headers["Content-Security-Policy"]
      override                = true
    }

    content_type_options {
      override = true
    }

    frame_options {
      frame_option = local.headers["X-Frame-Options"]
      override     = true
    }

    referrer_policy {
      referrer_policy = local.headers["Referrer-Policy"]
      override        = true
    }

    strict_transport_security {
      access_control_max_age_sec = 63072000
      include_subdomains         = true
      preload                    = false
      override                   = true
    }
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = local.headers["Permissions-Policy"]
      override = true
    }

    items {
      header   = "Cross-Origin-Opener-Policy"
      value    = local.headers["Cross-Origin-Opener-Policy"]
      override = true
    }
  }

  lifecycle {
    precondition {
      condition     = local.headers["Strict-Transport-Security"] == local.hsts
      error_message = "O HSTS do headers.json mudou: atualize o strict_transport_security desta política e local.hsts."
    }
  }
}

resource "aws_cloudfront_function" "viewer_request" {
  name    = "verax-demo-viewer-request"
  runtime = "cloudfront-js-2.0"
  comment = "Verax Control - demonstracao: so o endereco dela, rotas para o index.html"
  publish = true
  code    = file("${path.module}/functions/viewer-request.js")
}

# Exceção à regra AWS-0011 do Trivy (WAF na distribuição), pelo mesmo motivo do CKV_AWS_68 abaixo.
#trivy:ignore:AWS-0011
resource "aws_cloudfront_distribution" "demo" {
  #checkov:skip=CKV_AWS_68:Só conteúdo estático e público, sem API nem dado: a demonstração simula tudo no navegador.
  #checkov:skip=CKV2_AWS_47:Sem WAF (CKV_AWS_68), não há regra de Log4j a configurar; a origem é o S3, sem Java.
  #checkov:skip=CKV_AWS_86:Site estático e público, sem dado de cliente; o log padrão (v1) pediria ACL num bucket de logs.
  #checkov:skip=CKV_AWS_310:Uma origem só (o S3 de us-east-1); o conteúdo se refaz do build da main.
  #checkov:skip=CKV_AWS_374:Sem restrição geográfica: a demonstração é pública.
  enabled         = true
  comment         = "Verax Control - demonstracao (control.veraxsistemas.com.br)"
  aliases         = [local.demo_domain]
  is_ipv6_enabled = true
  http_version    = "http2and3"
  price_class     = "PriceClass_All"

  default_root_object = "index.html"

  origin {
    origin_id                = local.origin_id
    domain_name              = aws_s3_bucket.demo.bucket_regional_domain_name
    origin_access_control_id = aws_cloudfront_origin_access_control.demo.id
  }

  default_cache_behavior {
    target_origin_id           = local.origin_id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    cache_policy_id            = aws_cloudfront_cache_policy.demo.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.demo.id

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.viewer_request.arn
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.demo.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

# ---------------------------------------------------------------------------------------------------------------------
# Quem publica: o workflow painel.yml, no environment painel, na main, pelo OIDC do GitHub (o provedor da conta, criado
# em envs/release). Só grava e apaga no bucket da demonstração e invalida o cache da distribuição dela.

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "deployer_trust" {
  statement {
    sid     = "SoOWorkflowDoPainel"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }

    dynamic "condition" {
      for_each = local.github_token_conditions
      content {
        test     = "StringEquals"
        variable = condition.key
        values   = [condition.value]
      }
    }
  }
}

resource "aws_iam_role" "deployer" {
  name                 = "verax-demo-deployer"
  path                 = "/verax/"
  description          = "Publicacao da demonstracao do painel (GitHub Actions, environment painel)"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.deployer_trust.json
}

data "aws_iam_policy_document" "deployer" {
  statement {
    sid       = "ListarOBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.demo.arn]
  }

  statement {
    sid       = "GravarEApagarOsArquivos"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.demo.arn}/*"]
  }

  statement {
    sid       = "InvalidarOCache"
    effect    = "Allow"
    actions   = ["cloudfront:CreateInvalidation", "cloudfront:GetInvalidation"]
    resources = [aws_cloudfront_distribution.demo.arn]
  }
}

resource "aws_iam_role_policy" "deployer" {
  name   = "publicar-a-demonstracao"
  role   = aws_iam_role.deployer.id
  policy = data.aws_iam_policy_document.deployer.json
}
