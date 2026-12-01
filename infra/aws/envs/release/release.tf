# A chave de release e a única identidade que assina com ela.
#
# Algoritmo: ECDSA P-256 com SHA-256 (chave ECC_NIST_P256, uso SIGN_VERIFY, assinatura ECDSA_SHA_256), o mesmo da chave
# do Cloud KMS que ela substitui. O nó confere com `openssl dgst -sha256 -verify` (infra/node/bin/verify-release.sh), e
# a assinatura que o KMS da AWS devolve é a DER padrão (ASN.1), a mesma que o openssl lê: o verificador e o formato do
# manifesto não mudam. O workflow manda ao KMS só o SHA-256 do manifesto (MessageType DIGEST), nunca o arquivo.
#
# A privada nunca sai do KMS. O KMS da AWS não faz rotação automática de chave assimétrica: a troca é uma chave nova,
# com a pública fixada no pacote do nó antes da primeira versão assinada com ela (docs/runbooks/versao-no.md).

locals {
  github_owner = split("/", var.github_repository)[0]
  github_name  = split("/", var.github_repository)[1]

  # O `sub` do token no formato imutável que o repositório usa (com os IDs fixos do dono e do repositório).
  github_subject = "repo:${local.github_owner}@${var.github_owner_id}/${local.github_name}@${var.github_repository_id}:environment:${var.github_environment}"
  # O arquivo do workflow, na main: outro workflow que use o mesmo environment não assina.
  github_job_workflow_ref = "${var.github_repository}/.github/workflows/${var.github_workflow}@refs/heads/main"

  # As condições do token do GitHub que o STS confere (chaves documentadas pela AWS para o GitHub). Diferente da
  # federação da GCP, o STS não lê `event_name` nem `runner_environment`: a aprovação obrigatória do environment e a
  # restrição dele à main (configuradas no GitHub) cobrem o disparo.
  github_token_conditions = {
    "token.actions.githubusercontent.com:aud"                 = "sts.amazonaws.com"
    "token.actions.githubusercontent.com:sub"                 = local.github_subject
    "token.actions.githubusercontent.com:repository_owner_id" = var.github_owner_id
    "token.actions.githubusercontent.com:repository_id"       = var.github_repository_id
    "token.actions.githubusercontent.com:environment"         = var.github_environment
    "token.actions.githubusercontent.com:ref"                 = "refs/heads/main"
    "token.actions.githubusercontent.com:job_workflow_ref"    = local.github_job_workflow_ref
  }
}

# O provedor OIDC do GitHub na conta. A AWS confere o certificado do GitHub pela própria lista de autoridades, sem
# impressão digital fixada aqui. É um por conta e por endereço: outro workflow que precise da AWS usa este mesmo.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "signer_trust" {
  statement {
    sid     = "SoOWorkflowDeVersoes"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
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

# O papel que o workflow usa. Só assina: não confere, não lê a pública, não administra a chave. O workflow confere a
# assinatura com a pública fixada no repositório, e quem administra é quem administra a conta.
resource "aws_iam_role" "signer" {
  name                 = "verax-release-signer"
  path                 = "/verax/"
  description          = "Assinatura das versões do nó (GitHub Actions, environment release)"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.signer_trust.json
}

data "aws_iam_policy_document" "signer" {
  statement {
    sid       = "AssinarODigestDoManifesto"
    effect    = "Allow"
    actions   = ["kms:Sign"]
    resources = [aws_kms_key.node_manifest.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:SigningAlgorithm"
      values   = ["ECDSA_SHA_256"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:MessageType"
      values   = ["DIGEST"]
    }
  }
}

resource "aws_iam_role_policy" "signer" {
  name   = "assinar-o-manifesto"
  role   = aws_iam_role.signer.id
  policy = data.aws_iam_policy_document.signer.json
}

# A política da chave. Numa política de chave do KMS, o recurso `*` é a própria chave.
#   1. A conta administra a chave pelo IAM (o padrão da AWS; sem isso, a chave ficaria sem administrador).
#   2. Ninguém além do papel do workflow assina: a negação vale também para quem administra a conta. Para assinar por
#      fora, seria preciso trocar a política da chave, e essa troca fica no CloudTrail.
#   3. O papel do workflow assina só o digest SHA-256, e só em ECDSA_SHA_256.
data "aws_iam_policy_document" "node_manifest_key" {
  #checkov:skip=CKV_AWS_109:Política de chave do KMS: o recurso `*` é a própria chave, e o administrador é a conta (o padrão da AWS), sem o qual a chave ficaria sem dono.
  #checkov:skip=CKV_AWS_111:Política de chave do KMS: o recurso `*` é a própria chave; a escrita é a administração da chave pela conta.
  #checkov:skip=CKV_AWS_356:Política de chave do KMS: o recurso `*` é a própria chave (não há outro ARN possível numa política de chave).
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

  statement {
    sid       = "SoOWorkflowAssina"
    effect    = "Deny"
    actions   = ["kms:Sign"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.signer.arn]
    }
  }

  statement {
    sid       = "OWorkflowAssinaSoODigest"
    effect    = "Allow"
    actions   = ["kms:Sign"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.signer.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:SigningAlgorithm"
      values   = ["ECDSA_SHA_256"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:MessageType"
      values   = ["DIGEST"]
    }
  }
}

# nosemgrep: terraform.aws.security.aws-kms-no-rotation.aws-kms-no-rotation -- mesmo motivo do checkov abaixo.
resource "aws_kms_key" "node_manifest" {
  #checkov:skip=CKV_AWS_7:Chave assimétrica de assinatura (ECC_NIST_P256): o KMS não faz rotação automática de chave assimétrica; a troca é uma chave nova com a pública fixada no pacote do nó (docs/runbooks/versao-no.md).
  description              = "Verax Control - assina o manifesto das versoes do no (ECDSA P-256)"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  enable_key_rotation      = false
  deletion_window_in_days  = 30
  policy                   = data.aws_iam_policy_document.node_manifest_key.json

  # Os nós confiam nesta chave: apagá-la por engano obriga a publicar um pacote com outra chave antes de qualquer
  # atualização.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "node_manifest" {
  name          = "alias/verax-release-node-manifest"
  target_key_id = aws_kms_key.node_manifest.key_id
}

# A pública, para o arquivo de infra/node/keys. Só lê; para no `apply` se a chave não for a que o nó confere.
data "aws_kms_public_key" "node_manifest" {
  key_id = aws_kms_key.node_manifest.arn

  lifecycle {
    postcondition {
      condition     = self.customer_master_key_spec == "ECC_NIST_P256" && self.key_usage == "SIGN_VERIFY" && contains(self.signing_algorithms, "ECDSA_SHA_256")
      error_message = "A chave de release não é uma ECDSA P-256 de assinatura."
    }
  }
}
