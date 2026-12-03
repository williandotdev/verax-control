# A frota na AWS ("Promover para a frota" no console do plano de controle; decisão de 02/12/2026): o cp-worker, na conta
# Verax Plataforma, assume `verax-fleet-operator` (com o papel `verax-cp-fleet` de lá) para pedir a versão a cada nó.
# Pedir a versão é gravar `/verax/nodes/<slug>/config/release` e rodar o documento `verax-node-update` na EC2 do nó, que
# baixa o instalador da versão do release do GitHub, confere o SHA-256 (o do manifesto assinado, que o plano de controle
# já conferiu) e roda `verax-install.sh --atualizar` (que confere de novo a assinatura e faz o backup antes).
#
# O papel só: lê a etiqueta e o estado do agente do SSM das EC2; grava o parâmetro `config/release` dos nós; roda só este
# documento, só nas EC2 com a etiqueta `verax-node`; e lê o resultado. Não lê a configuração nem os segredos dos nós.
# Sem `control_plane_account_id`, nada disto é criado.

locals {
  fleet_enabled = var.control_plane_account_id != ""
}

resource "aws_ssm_document" "node_update" {
  name            = "verax-node-update"
  document_type   = "Command"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Verax Control: atualiza o no para a versao pedida (verax-install.sh --atualizar, conferido pelo SHA-256)."
    parameters = {
      release = {
        type           = "String"
        description    = "A versao do no (node-vX.Y.Z)."
        allowedPattern = "^node-v(0|[1-9][0-9]{0,3})\\.(0|[1-9][0-9]{0,3})\\.(0|[1-9][0-9]{0,3})$"
      }
      installerSha256 = {
        type           = "String"
        description    = "O SHA-256 do verax-install.sh da versao (o do manifesto assinado)."
        allowedPattern = "^[0-9a-f]{64}$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "atualizar"
      inputs = {
        timeoutSeconds = "3600"
        runCommand = [
          "#!/bin/bash",
          "set -euo pipefail",
          "umask 077",
          "release='{{ release }}'",
          "sha='{{ installerSha256 }}'",
          "work=$(mktemp -d /run/verax-node-update.XXXXXX)",
          "trap 'rm -rf \"$work\"' EXIT",
          "curl -fsSL --proto '=https' --retry 5 --max-time 120 -o \"$work/verax-install.sh\" \"https://github.com/${var.github_repository}/releases/download/$release/verax-install.sh\"",
          "echo \"$sha  $work/verax-install.sh\" | sha256sum --check --strict -",
          "bash \"$work/verax-install.sh\" --atualizar",
        ]
      }
    }]
  })
}

data "aws_iam_policy_document" "fleet_operator_assume" {
  count = local.fleet_enabled ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.control_plane_account_id}:role/verax-cp/verax-cp-fleet"]
    }
  }
}

resource "aws_iam_role" "fleet_operator" {
  count = local.fleet_enabled ? 1 : 0

  name                 = "verax-fleet-operator"
  path                 = "/verax/"
  description          = "Frota do plano de controle: pede a versao aos nos (SSM) e acompanha o resultado"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.fleet_operator_assume[0].json
}

data "aws_iam_policy_document" "fleet_operator" {
  count = local.fleet_enabled ? 1 : 0

  # Leituras sem recurso próprio na API (a de etiquetas e a lista de instâncias do SSM).
  statement {
    sid    = "VerOsNos"
    effect = "Allow"
    actions = [
      "tag:GetResources",
      "ssm:DescribeInstanceInformation",
      "ssm:ListCommandInvocations",
      "ssm:GetCommandInvocation",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "PedirAVersao"
    effect    = "Allow"
    actions   = ["ssm:GetParameter", "ssm:PutParameter"]
    resources = ["arn:aws:ssm:${var.region}:${var.account_id}:parameter/verax/nodes/*/config/release"]
  }

  statement {
    sid       = "RodarSoODocumentoDaFrota"
    effect    = "Allow"
    actions   = ["ssm:SendCommand"]
    resources = [aws_ssm_document.node_update.arn]
  }

  statement {
    sid       = "SoNasEc2DosNos"
    effect    = "Allow"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:aws:ec2:${var.region}:${var.account_id}:instance/*"]

    condition {
      test     = "StringLike"
      variable = "ssm:resourceTag/verax-node"
      values   = ["?*"]
    }
  }
}

resource "aws_iam_role_policy" "fleet_operator" {
  count = local.fleet_enabled ? 1 : 0

  name   = "verax-fleet-operator"
  role   = aws_iam_role.fleet_operator[0].id
  policy = data.aws_iam_policy_document.fleet_operator[0].json
}
