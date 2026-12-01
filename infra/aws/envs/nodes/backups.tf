# Backups dos nós: o dump diário do banco de cada nó (gravado pelo próprio nó, só no prefixo dele) e o snapshot diário
# do disco de cada VM (pelo Data Lifecycle Manager). Os dois por 35 dias e 7 dias, como na GCP.

module "backups" {
  source = "../../modules/private-bucket"

  name                       = "verax-node-backups-${var.account_id}"
  kms_key_arn                = aws_kms_key.nodes.arn
  expiration_days            = 35
  noncurrent_expiration_days = 7
}

# O papel do Data Lifecycle Manager, com a política gerenciada da AWS para snapshots de EBS.
data "aws_iam_policy_document" "dlm_trust" {
  statement {
    sid     = "SoODlmDestaConta"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["dlm.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "dlm" {
  name               = "verax-nodes-snapshots"
  path               = "/verax/"
  assume_role_policy = data.aws_iam_policy_document.dlm_trust.json
}

resource "aws_iam_role_policy_attachment" "dlm" {
  role       = aws_iam_role.dlm.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSDataLifecycleManagerServiceRole"
}

# Snapshot diário (5h UTC, 2h em Brasília) dos discos com a etiqueta verax-snapshot=daily (o disco de cada nó), guardado
# por 7 dias. O snapshot herda a cifra do disco.
resource "aws_dlm_lifecycle_policy" "daily" {
  # O DLM só aceita letras, números, espaço, hífen e sublinhado na descrição.
  description        = "Verax Control - snapshot diario dos discos dos nos"
  execution_role_arn = aws_iam_role.dlm.arn
  state              = "ENABLED"

  policy_details {
    resource_types = ["VOLUME"]

    target_tags = {
      verax-snapshot = "daily"
    }

    schedule {
      name      = "diario-7-dias"
      copy_tags = true

      create_rule {
        interval      = 24
        interval_unit = "HOURS"
        times         = ["05:00"]
      }

      retain_rule {
        count = 7
      }

      tags_to_add = {
        verax-snapshot-of = "node-disk"
      }
    }
  }
}
