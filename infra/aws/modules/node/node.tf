locals {
  name          = "vx-${var.slug}"
  role_name     = "verax-node-${var.slug}"
  ssm_prefix    = "/verax/nodes/${var.slug}"
  backup_prefix = "${var.slug}/"
}

# A AMI oficial do Debian 12 (bookworm), da conta da Debian na AWS: o mesmo sistema do nó na GCP, em que o pacote do nó
# (o repositório do Docker para Debian) foi testado. Uma AMI nova não recria a VM: as atualizações são feitas dentro dela.
data "aws_ami" "debian" {
  most_recent = true
  owners      = ["136693071363"]

  filter {
    name   = "name"
    values = ["debian-12-amd64-*"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# --- Papel da VM ---

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    sid     = "SoAVmDoNo"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }

    # Só uma VM desta conta: o papel não entra numa VM de outra conta, mesmo com o mesmo nome.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

# O papel do nó. O ARN dele vai na pilha de cada cliente (parâmetro NodeRoleArn): recriado, ele ganha outro ID interno
# e a confiança do cliente deixa de valer até a pilha ser atualizada. Por isso, nada aqui recria o papel.
resource "aws_iam_role" "node" {
  name                 = local.role_name
  path                 = "/verax/nodes/"
  description          = "Verax Control: o no ${local.name} (le as contas AWS do cliente pelo papel de leitura)"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.assume_ec2.json

  lifecycle {
    prevent_destroy = true
  }
}

data "aws_iam_policy_document" "node" {
  # O nó entra no papel de leitura do cliente (o mesmo nome em toda conta de cliente) só com o ExternalId dele. Quem
  # decide se ele entra é a confiança do papel do cliente (este papel, este ExternalId e o IP de saída do nó).
  statement {
    sid       = "EntrarNoPapelDeLeituraDoCliente"
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::*:role/verax/verax-control-reader"]

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }

  # A configuração e os segredos do nó (só o prefixo dele). Os segredos são SecureString com a chave gerenciada do SSM.
  statement {
    sid    = "LerAConfiguracaoDoNo"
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

  # O backup do banco: só grava, só no prefixo do nó (não lê, não lista, não apaga).
  statement {
    sid       = "GravarOBackupDoBanco"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::${var.backup_bucket}/${local.backup_prefix}*"]
  }

  # A cifra do backup (SSE-KMS do bucket), só pelo S3. O Decrypt é o do envio em partes (um dump acima de 8 MB): o S3
  # decifra a chave de dados de cada parte para fechar o objeto.
  statement {
    sid       = "CifrarOBackupPeloS3"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "node" {
  name   = "no-do-verax"
  role   = aws_iam_role.node.id
  policy = data.aws_iam_policy_document.node.json
}

# O acesso dos operadores pelo Session Manager e pelo Run Command (o SSM Agent instalado no primeiro boot).
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.node.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "node" {
  name = local.role_name
  path = "/verax/nodes/"
  role = aws_iam_role.node.name
}

# --- Rede ---

# Nenhuma porta de entrada: o painel chega ao nó pelo túnel do Cloudflare (saída), e os operadores pelo SSM. Na saída,
# só o que o nó usa.
resource "aws_security_group" "node" {
  name        = local.name
  description = "Verax Control: no ${local.name} (sem entrada; saida so para o que o no usa)"
  vpc_id      = var.vpc_id

  tags = {
    Name = local.name
  }
}

locals {
  egress = {
    https         = { protocol = "tcp", port = 443, description = "HTTPS: AWS, GHCR, GitHub, Cloudflare e repositorios de pacotes" }
    http          = { protocol = "tcp", port = 80, description = "HTTP: repositorios do Debian (os pacotes sao conferidos pela assinatura do apt)" }
    tunnel_tcp    = { protocol = "tcp", port = 7844, description = "Tunel do Cloudflare (cloudflared, TCP)" }
    tunnel_udp    = { protocol = "udp", port = 7844, description = "Tunel do Cloudflare (cloudflared, QUIC)" }
    smtp_submit   = { protocol = "tcp", port = 587, description = "SMTP de envio (avisos por e-mail)" }
    smtp_implicit = { protocol = "tcp", port = 465, description = "SMTP com TLS implicito (avisos por e-mail)" }
    ntp           = { protocol = "udp", port = 123, description = "NTP (o relogio certo para o STS e o TLS)" }
  }
}

resource "aws_vpc_security_group_egress_rule" "node" {
  for_each = local.egress

  security_group_id = aws_security_group.node.id
  description       = each.value.description
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = "0.0.0.0/0"
}

# O IP de saída fixo do nó: vai na pilha de cada cliente (NodeEgressIps), e o papel do cliente só aceita chamadas dele.
# Associado à parte da VM: uma VM recriada recebe o mesmo IP.
resource "aws_eip" "node" {
  domain = "vpc"

  tags = {
    Name = local.name
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_eip_association" "node" {
  allocation_id = aws_eip.node.id
  instance_id   = aws_instance.node.id
}

# --- VM ---

resource "aws_instance" "node" {
  #checkov:skip=CKV_AWS_126:Monitoramento detalhado (1 min) pago sem consumidor: o nó se mede pelos próprios relatórios e o alarme de custo da conta.
  ami                     = data.aws_ami.debian.id
  instance_type           = var.machine_type
  subnet_id               = var.subnet_id
  vpc_security_group_ids  = [aws_security_group.node.id]
  iam_instance_profile    = aws_iam_instance_profile.node.name
  ebs_optimized           = true
  disable_api_termination = true
  monitoring              = false

  # IMDSv2 obrigatório. O salto 2 deixa o worker (num contêiner, atrás da ponte do Docker) chegar às credenciais da VM;
  # o guarda de metadados do nó bloqueia todos os outros contêineres (docs/runbooks/no-na-aws.md).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
    instance_metadata_tags      = "disabled"
  }

  # O Wazuh usa CPU de forma contínua: sem o modo ilimitado, uma t3 seria estrangulada quando os créditos acabassem.
  credit_specification {
    cpu_credits = "unlimited"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.disk_gb
    encrypted             = true
    kms_key_id            = var.kms_key_arn
    delete_on_termination = false

    tags = {
      Name = local.name
      # O snapshot diário do disco (a política do DLM em envs/nodes).
      verax-snapshot = "daily"
    }
  }

  user_data_base64 = base64gzip(templatefile("${path.module}/cloud-init.yaml.tftpl", {
    boot_script      = base64encode(templatefile("${path.module}/boot.sh.tftpl", { node_profile = var.node_profile }))
    ssm_agent_script = filebase64("${path.module}/ssm-agent.sh")
    ssm_agent_key    = filebase64("${path.module}/ssm-agent.asc")
    region           = var.region
  }))

  tags = {
    Name       = local.name
    verax-node = var.slug
  }

  lifecycle {
    prevent_destroy = true
    # Uma AMI nova não recria a VM, e os dados de usuário só valem no primeiro boot (o script de boot muda pela VM).
    # O IP público é o fixo (aws_eip_association): a sub-rede não dá IP automático, e o provider lê o fixo como "IP
    # público" depois da associação, o que recriaria a VM se este argumento ficasse fixo.
    ignore_changes = [ami, user_data_base64, associate_public_ip_address]
  }
}
