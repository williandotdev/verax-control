locals {
  name          = "verax-cp"
  ssm_prefix    = "/verax-cp"
  backup_bucket = "verax-cp-backups-${var.account_id}"
}

# A VPC padrão da conta: a VM tem IP público fixo e só 80/443 de entrada (o Caddy). O cp-worker e o Postgres ficam só
# na rede interna do Docker.
data "aws_vpc" "default" {
  default = true
}

data "aws_subnet" "vm" {
  vpc_id            = data.aws_vpc.default.id
  availability_zone = var.availability_zone
  default_for_az    = true
}

# Amazon Linux 2023: já traz o SSM Agent (operadores entram pelo Session Manager, sem SSH) e o Docker no dnf.
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# --- Imagem ---

# Uma imagem só (o mesmo apps/control-plane/Dockerfile); o papel de cada contêiner sai do ROLE.
resource "aws_ecr_repository" "control_plane" {
  #checkov:skip=CKV_AWS_136:AES256 (chave da AWS) basta: a imagem é o build do repositório público, sem segredo; uma chave própria do KMS só traria custo e política.
  name                 = "verax-control-plane/control-plane"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }
}

resource "aws_ecr_lifecycle_policy" "control_plane" {
  repository = aws_ecr_repository.control_plane.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Guarda as 15 imagens mais novas"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 15 }
      action       = { type = "expire" }
    }]
  })
}

# --- Backups do banco ---

resource "aws_s3_bucket" "backups" {
  #checkov:skip=CKV_AWS_18:Só a VM grava (um dump por dia) e só um operador lê; o CloudTrail registra a gestão do bucket.
  #checkov:skip=CKV_AWS_144:O dump diário se complementa com o snapshot diário do disco (DLM); uma cópia em outra região é custo sem ganho para o volume do plano de controle.
  #checkov:skip=CKV_AWS_145:SSE-S3 basta: só o papel da VM grava e só a conta lê; SSE-KMS acrescentaria a política da chave sem mudar quem tem acesso.
  #checkov:skip=CKV2_AWS_62:Ninguém reage a evento do bucket: o backup.sh confere o próprio envio pelo sha256 gravado nos metadados.
  bucket = local.backup_bucket

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "backups" {
  bucket = aws_s3_bucket.backups.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Exceção à regra AWS-0132 do Trivy (chave própria do KMS), pelo mesmo motivo do CKV_AWS_145 no bucket.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Dumps diários por 90 dias (as faturas antigas, de guarda fiscal, estão no próprio banco); versões antigas por mais 30.
resource "aws_s3_bucket_lifecycle_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id

  rule {
    id     = "expira-dumps"
    status = "Enabled"
    filter {
      prefix = "db/"
    }
    expiration {
      days = 90
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  # Um envio cortado no meio (a VM reiniciou durante o backup) não fica cobrando espaço.
  rule {
    id     = "aborta-envios-incompletos"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "backups_tls" {
  statement {
    sid       = "SoTLS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.backups.arn, "${aws_s3_bucket.backups.arn}/*"]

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

resource "aws_s3_bucket_policy" "backups" {
  bucket = aws_s3_bucket.backups.id
  policy = data.aws_iam_policy_document.backups_tls.json
}

# --- Papel da VM ---

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "vm" {
  name                 = local.name
  path                 = "/verax-cp/"
  description          = "Plano de controle: a VM (le a propria config no SSM, baixa a imagem do ECR e grava o backup do banco)"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.assume_ec2.json
}

data "aws_iam_policy_document" "vm" {
  # A configuração e os segredos (SecureString com a chave gerenciada do SSM), só o prefixo do plano de controle.
  statement {
    sid    = "LerAConfiguracao"
    effect = "Allow"
    actions = [
      "ssm:GetParameter",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
    ]
    resources = [
      "arn:aws:ssm:${var.region}:${var.account_id}:parameter${local.ssm_prefix}",
      "arn:aws:ssm:${var.region}:${var.account_id}:parameter${local.ssm_prefix}/*",
    ]
  }

  # O login no ECR vale para a conta inteira (o GetAuthorizationToken não aceita recurso); a leitura, só o repositório
  # do plano de controle.
  statement {
    sid       = "LoginNoEcr"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "BaixarAImagem"
    effect = "Allow"
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchCheckLayerAvailability",
    ]
    resources = [aws_ecr_repository.control_plane.arn]
  }

  # O backup do banco: só grava, só no prefixo db/ (não lê, não lista, não apaga). A restauração é feita por um
  # operador.
  statement {
    sid       = "GravarOBackup"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.backups.arn}/db/*"]
  }
}

resource "aws_iam_role_policy" "vm" {
  name   = "verax-cp-vm"
  role   = aws_iam_role.vm.id
  policy = data.aws_iam_policy_document.vm.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.vm.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "vm" {
  name = local.name
  path = "/verax-cp/"
  role = aws_iam_role.vm.name
}

# --- Rede ---

resource "aws_security_group" "vm" {
  name        = local.name
  description = "Plano de controle: so HTTP e HTTPS de entrada (o Caddy); sem SSH"
  vpc_id      = data.aws_vpc.default.id

  tags = {
    Name = local.name
  }
}

resource "aws_vpc_security_group_ingress_rule" "web" {
  #checkov:skip=CKV_AWS_260:A porta 80 é do Caddy: o desafio HTTP-01 do Let's Encrypt e o redirecionamento para HTTPS; nada é servido em HTTP.
  for_each = { http = 80, https = 443 }

  security_group_id = aws_security_group.vm.id
  description       = "${upper(each.key)} (Caddy)"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  cidr_ipv4         = "0.0.0.0/0"
}

# Saída livre: o e-mail (SMTP), o Cloudflare (Turnstile, OAuth), as APIs dos nós; a VM baixa pacotes, a imagem e os
# certificados.
# Exceção à regra AWS-0104 do Trivy (saída para qualquer endereço): os destinos (SMTP, Cloudflare, APIs dos nós, ECR,
# Let's Encrypt, pacotes) não têm faixa fixa de IP.
#trivy:ignore:AWS-0104
resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.vm.id
  description       = "Saida (APIs externas, SMTP, pacotes, ECR, Lets Encrypt)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_eip" "vm" {
  domain = "vpc"

  tags = {
    Name = local.name
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_eip_association" "vm" {
  allocation_id = aws_eip.vm.id
  instance_id   = aws_instance.vm.id
}

# --- VM ---

resource "aws_instance" "vm" {
  #checkov:skip=CKV_AWS_126:Monitoramento detalhado (1 min) pago sem consumidor, como no nó (modules/node): o plano se acompanha pelos próprios logs.
  ami                     = data.aws_ssm_parameter.al2023.value
  instance_type           = var.instance_type
  subnet_id               = data.aws_subnet.vm.id
  vpc_security_group_ids  = [aws_security_group.vm.id]
  iam_instance_profile    = aws_iam_instance_profile.vm.name
  ebs_optimized           = true
  disable_api_termination = true
  monitoring              = false

  # IMDSv2 obrigatório e salto 1: os contêineres (atrás da ponte do Docker) não chegam às credenciais da VM. Quem lê o
  # SSM e o ECR é o host, no deploy.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  credit_specification {
    cpu_credits = "unlimited"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.disk_gb
    encrypted             = true
    delete_on_termination = false

    tags = {
      Name = local.name
    }
  }

  user_data_base64 = base64gzip(file("${path.module}/user-data.sh"))

  tags = {
    Name = local.name
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [ami, user_data_base64, associate_public_ip_address]
  }
}

# Snapshot diário do disco (dados do Postgres inclusive), 7 guardados. Complementa o dump diário no S3.
data "aws_iam_policy_document" "assume_dlm" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["dlm.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "dlm" {
  name               = "verax-cp-dlm"
  path               = "/verax-cp/"
  assume_role_policy = data.aws_iam_policy_document.assume_dlm.json
}

resource "aws_iam_role_policy_attachment" "dlm" {
  role       = aws_iam_role.dlm.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSDataLifecycleManagerServiceRole"
}

resource "aws_dlm_lifecycle_policy" "disk" {
  description        = "Plano de controle - snapshot diario do disco da VM"
  execution_role_arn = aws_iam_role.dlm.arn
  state              = "ENABLED"

  policy_details {
    resource_types = ["VOLUME"]
    target_tags = {
      Name = local.name
    }

    schedule {
      name = "diario"
      create_rule {
        interval      = 24
        interval_unit = "HOURS"
        times         = ["06:30"]
      }
      retain_rule {
        count = 7
      }
      copy_tags = true
    }
  }
}
