# A chave dos nós: cifra os discos das VMs (e os snapshots deles), os backups do banco e o registro do tráfego da VPC.
# Simétrica, com rotação anual automática.

data "aws_iam_policy_document" "nodes_key" {
  #checkov:skip=CKV_AWS_109:Política de chave do KMS: o recurso `*` é a própria chave, e o administrador é a conta (o padrão da AWS), sem o qual a chave ficaria sem dono.
  #checkov:skip=CKV_AWS_111:Política de chave do KMS: o recurso `*` é a própria chave; a escrita é a administração da chave pela conta.
  #checkov:skip=CKV_AWS_356:Política de chave do KMS: o recurso `*` é a própria chave (não há outro ARN possível numa política de chave).

  # A conta administra e usa a chave pelo IAM: quem pode usá-la são os papéis com permissão nela (o nó só pelo S3, o
  # EC2 e o EBS por concessões criadas no lançamento da VM).
  statement {
    sid       = "AdministracaoPelaConta"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }

  # O CloudWatch Logs cifra só o grupo do registro do tráfego da VPC.
  statement {
    sid    = "CloudWatchLogsDoFlowLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:/verax/nodes/vpc-flow-logs"]
    }
  }
}

resource "aws_kms_key" "nodes" {
  description             = "Verax Control - nos: discos, backups do banco e registro da VPC"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.nodes_key.json

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "nodes" {
  name          = "alias/verax-nodes"
  target_key_id = aws_kms_key.nodes.key_id
}
