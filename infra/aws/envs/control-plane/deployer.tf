# Quem implanta: o workflow plano-controle.yml, no environment control-plane, na main, pelo OIDC do GitHub (o provedor da
# conta, criado em envs/release). O papel `verax-cp-deployer` só:
# - publica a imagem no repositório do ECR do plano de controle (sem ler nem apagar imagem nenhuma);
# - roda o documento AWS-RunShellScript, e só na VM do plano de controle (o `deploy.sh <tag>` em /opt/verax-cp);
# - acompanha o próprio comando (GetCommandInvocation e ListCommandInvocations não aceitam recurso na política).
# Não lê o SSM, não assume outro papel e não toca no backup: a configuração e os segredos quem lê é a VM, no deploy.sh.

locals {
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

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "deployer_trust" {
  statement {
    sid     = "SoOWorkflowDoPlanoDeControle"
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
  name                 = "verax-cp-deployer"
  path                 = "/verax-cp/"
  description          = "Implantacao do plano de controle (GitHub Actions, environment control-plane): imagem no ECR e deploy.sh na VM"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.deployer_trust.json
}

data "aws_iam_policy_document" "deployer" {
  # O GetAuthorizationToken não aceita recurso; o envio, só o repositório do plano de controle.
  statement {
    sid       = "LoginNoEcr"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  # Envio da imagem (as tags são imutáveis: uma tag que já existe não é sobrescrita) e o DescribeImages, para conferir o
  # digest publicado e reaproveitar a imagem de uma execução repetida do mesmo commit.
  statement {
    sid    = "PublicarAImagem"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "ecr:DescribeImages",
    ]
    resources = [aws_ecr_repository.control_plane.arn]
  }

  # O SendCommand é autorizado no documento e em cada instância: os dois ARNs, e nada mais.
  statement {
    sid     = "ImplantarNaVm"
    effect  = "Allow"
    actions = ["ssm:SendCommand"]
    resources = [
      "arn:aws:ssm:${var.region}::document/AWS-RunShellScript",
      aws_instance.vm.arn,
    ]
  }

  statement {
    sid    = "AcompanharOComando"
    effect = "Allow"
    actions = [
      "ssm:GetCommandInvocation",
      "ssm:ListCommandInvocations",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "deployer" {
  name   = "implantar-o-plano-de-controle"
  role   = aws_iam_role.deployer.id
  policy = data.aws_iam_policy_document.deployer.json
}
