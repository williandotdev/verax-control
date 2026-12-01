locals {
  # O domínio dos painéis (PANEL_DOMAIN em apps/web/src/lib/tenant-address.ts, o mesmo das duas funções): cada cliente
  # em <cliente>.control.veraxsistemas.com.br, todos nesta distribuição. A demonstração, no domínio sem cliente, fica
  # de fora.
  panel_domain = "control.veraxsistemas.com.br"
  # O ID da conta deixa o nome único sem entrar no repositório.
  bucket_name = "verax-panel-${var.account_id}"
  origin_id   = "paineis-s3"
}

# ---------------------------------------------------------------------------------------------------------------------
# Bucket: os arquivos de cada painel em sites/<cliente>/, lidos só pela distribuição.

resource "aws_s3_bucket" "panel" {
  #checkov:skip=CKV_AWS_18:O conteúdo é o bundle público do painel; quem grava é o deploy (CloudTrail registra a gestão), e o acesso de quem lê passa pela CloudFront.
  #checkov:skip=CKV_AWS_144:O bucket se refaz do bundle de cada versão (asset do release no GitHub): uma cópia em outra região não acrescenta nada.
  #checkov:skip=CKV_AWS_145:SSE-S3 basta: o conteúdo é o bundle público do painel, sem dado de cliente; SSE-KMS só traria custo por pedido e a política da chave para a CloudFront.
  #checkov:skip=CKV2_AWS_62:Ninguém reage a evento do bucket: o deploy publica e invalida o cache na mesma execução.
  bucket = local.bucket_name
}

resource "aws_s3_bucket_ownership_controls" "panel" {
  bucket = aws_s3_bucket.panel.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "panel" {
  bucket = aws_s3_bucket.panel.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "panel" {
  bucket = aws_s3_bucket.panel.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Exceção à regra AWS-0132 do Trivy (chave própria do KMS), pelo mesmo motivo do CKV_AWS_145 no bucket: o conteúdo é o
# bundle público do painel, sem dado de cliente, e SSE-KMS só traria custo por pedido e a política da chave para a
# CloudFront.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "panel" {
  bucket = aws_s3_bucket.panel.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# O deploy apaga da pasta do cliente o que não é da versão publicada: a cópia fica como versão anterior pelos dias de
# var.noncurrent_version_days e depois some, junto com o marcador de exclusão que sobrar.
resource "aws_s3_bucket_lifecycle_configuration" "panel" {
  bucket = aws_s3_bucket.panel.id

  rule {
    id     = "versoes-anteriores"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_days
    }

    expiration {
      expired_object_delete_marker = true
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.panel]
}

# Só a distribuição dos painéis lê, e só em sites/ (o AWS:SourceArn é o da distribuição, assinado pelo OAC); ninguém
# fala com o bucket sem TLS.
data "aws_iam_policy_document" "panel_bucket" {
  statement {
    sid       = "SoADistribuicaoDosPaineisLe"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.panel.arn}/sites/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.panel.arn]
    }
  }

  statement {
    sid       = "SoComTLS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.panel.arn, "${aws_s3_bucket.panel.arn}/*"]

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

resource "aws_s3_bucket_policy" "panel" {
  bucket = aws_s3_bucket.panel.id
  policy = data.aws_iam_policy_document.panel_bucket.json

  # O bloqueio de acesso público vem antes: a política nunca existe sem ele.
  depends_on = [aws_s3_bucket_public_access_block.panel]
}

# ---------------------------------------------------------------------------------------------------------------------
# Certificado: *.control.veraxsistemas.com.br no ACM de us-east-1, validado por DNS. O DNS do domínio fica no
# Cloudflare: o registro de validação (saída certificate_validation_records) é criado à mão, e o ACM o renova sozinho
# enquanto o registro existir.

resource "aws_acm_certificate" "panel" {
  #checkov:skip=CKV2_AWS_71:Um certificado curinga é o desenho: uma distribuição para todos os painéis, um cliente por subdomínio, sem emitir certificado por cliente.
  domain_name       = "*.${local.panel_domain}"
  validation_method = "DNS"

  options {
    certificate_transparency_logging_preference = "ENABLED"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Espera o ACM emitir o certificado (depois do registro de validação no Cloudflare). Sem ele, a distribuição não sobe.
resource "aws_acm_certificate_validation" "panel" {
  certificate_arn = aws_acm_certificate.panel.arn
}

# ---------------------------------------------------------------------------------------------------------------------
# CloudFront

resource "aws_cloudfront_origin_access_control" "panel" {
  name                              = "verax-paineis"
  description                       = "Verax Control - a distribuicao dos paineis le o bucket dos paineis"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

# O cache respeita o Cache-Control de cada arquivo (gravado pelo deploy): no-cache é revalidado na origem a cada pedido,
# e os de /assets/ (com hash no nome) ficam até um ano. A chave é só o caminho, que a viewer-request já prefixou com o
# cliente; nem cookie, nem cabeçalho, nem query string chegam ao S3.
resource "aws_cloudfront_cache_policy" "panel" {
  name        = "verax-paineis"
  comment     = "Verax Control - paineis: Cache-Control do arquivo, chave so pelo caminho"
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

resource "aws_cloudfront_function" "viewer_request" {
  name    = "verax-panel-viewer-request"
  runtime = "cloudfront-js-2.0"
  comment = "Verax Control - paineis: cliente pelo Host, rotas para o index.html e prefixo sites/cliente"
  publish = true
  code    = file("${path.module}/functions/viewer-request.js")
}

resource "aws_cloudfront_function" "viewer_response" {
  name    = "verax-panel-viewer-response"
  runtime = "cloudfront-js-2.0"
  comment = "Verax Control - paineis: cabecalhos de seguranca e cache do build unico, CSP do cliente"
  publish = true
  code    = file("${path.module}/functions/viewer-response.js")
}

# Exceção à regra AWS-0011 do Trivy (WAF na distribuição), pelo mesmo motivo do CKV_AWS_68 abaixo.
#trivy:ignore:AWS-0011
resource "aws_cloudfront_distribution" "panel" {
  #checkov:skip=CKV_AWS_68:Só conteúdo estático e público (o bundle do painel); a API de cada cliente, onde estão os dados, tem a proteção dela (Cloudflare e o próprio nó).
  #checkov:skip=CKV2_AWS_47:Sem WAF (CKV_AWS_68), não há regra de Log4j a configurar; a origem é o S3, sem Java.
  #checkov:skip=CKV_AWS_86:O painel é público e estático; o acesso que importa (a API do cliente) fica registrado no nó e no Cloudflare. O log padrão (v1) pediria ACL num bucket de logs; o v2 entra se houver uso.
  #checkov:skip=CKV_AWS_310:Uma origem só (o S3 de us-east-1, com a durabilidade do S3); uma segunda pediria réplica em outra região para um conteúdo que se refaz do release.
  #checkov:skip=CKV_AWS_374:Sem restrição geográfica: o cliente acessa o painel de onde estiver.
  #checkov:skip=CKV2_AWS_32:Os cabeçalhos de segurança vêm da função viewer-response: a CSP muda por cliente (a API dele), o que uma response headers policy fixa não faz.
  enabled         = true
  comment         = "Verax Control - paineis dos clientes (*.control.veraxsistemas.com.br)"
  aliases         = ["*.${local.panel_domain}"]
  is_ipv6_enabled = true
  http_version    = "http2and3"
  # Os clientes estão no Brasil: a classe de preço com todas as regiões inclui os pontos de presença da América do Sul.
  price_class = "PriceClass_All"
  # A viewer-request já manda a raiz para o index.html do cliente; este fica para o caso de a CloudFront olhar antes.
  default_root_object = "index.html"

  origin {
    origin_id                = local.origin_id
    domain_name              = aws_s3_bucket.panel.bucket_regional_domain_name
    origin_access_control_id = aws_cloudfront_origin_access_control.panel.id
  }

  default_cache_behavior {
    target_origin_id       = local.origin_id
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true
    cache_policy_id        = aws_cloudfront_cache_policy.panel.id

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.viewer_request.arn
    }

    function_association {
      event_type   = "viewer-response"
      function_arn = aws_cloudfront_function.viewer_response.arn
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.panel.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
