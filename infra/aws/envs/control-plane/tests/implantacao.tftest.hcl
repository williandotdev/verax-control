# O papel de implantação do plano de controle (verax-cp-deployer): o token do GitHub aceito só do repositório e do dono
# pelos IDs, do environment control-plane, da main e do arquivo plano-controle.yml; a política só com o envio ao
# repositório do ECR do plano, o AWS-RunShellScript só na VM do plano e o acompanhamento do comando.
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_instance" {
    defaults = {
      id  = "i-0123456789abcdef0"
      arn = "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0"
    }
  }

  mock_resource "aws_ecr_repository" {
    defaults = {
      arn            = "arn:aws:ecr:us-east-1:111111111111:repository/verax-control-plane/control-plane"
      repository_url = "111111111111.dkr.ecr.us-east-1.amazonaws.com/verax-control-plane/control-plane"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/verax-cp/verax-cp-deployer"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }

  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    }
  }
}

variables {
  account_id = "111111111111"
}

run "implantacao" {
  command = apply

  assert {
    condition = {
      for c in data.aws_iam_policy_document.deployer_trust.statement[0].condition : c.variable => "${c.test} ${one(c.values)}"
      } == {
      "token.actions.githubusercontent.com:aud"                 = "StringEquals sts.amazonaws.com"
      "token.actions.githubusercontent.com:sub"                 = "StringEquals repo:williandotdev@92734416/verax-control@1441377752:environment:control-plane"
      "token.actions.githubusercontent.com:repository_owner_id" = "StringEquals 92734416"
      "token.actions.githubusercontent.com:repository_id"       = "StringEquals 1441377752"
      "token.actions.githubusercontent.com:environment"         = "StringEquals control-plane"
      "token.actions.githubusercontent.com:ref"                 = "StringEquals refs/heads/main"
      "token.actions.githubusercontent.com:job_workflow_ref"    = "StringEquals williandotdev/verax-control/.github/workflows/plano-controle.yml@refs/heads/main"
    }
    error_message = "Só o plano-controle.yml, deste repositório, na main e no environment control-plane, assume o papel."
  }

  assert {
    condition     = data.aws_iam_policy_document.deployer_trust.statement[0].actions == toset(["sts:AssumeRoleWithWebIdentity"]) && toset(one(data.aws_iam_policy_document.deployer_trust.statement[0].principals).identifiers) == toset([data.aws_iam_openid_connect_provider.github.arn])
    error_message = "O papel só confia no provedor OIDC do GitHub."
  }

  assert {
    condition = {
      for s in data.aws_iam_policy_document.deployer.statement : s.sid => {
        effect    = s.effect
        actions   = toset(s.actions)
        resources = toset(s.resources)
      }
      } == {
      LoginNoEcr = {
        effect    = "Allow"
        actions   = toset(["ecr:GetAuthorizationToken"])
        resources = toset(["*"])
      }
      PublicarAImagem = {
        effect = "Allow"
        actions = toset([
          "ecr:BatchCheckLayerAvailability",
          "ecr:InitiateLayerUpload",
          "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload",
          "ecr:PutImage",
          "ecr:DescribeImages",
        ])
        resources = toset(["arn:aws:ecr:us-east-1:111111111111:repository/verax-control-plane/control-plane"])
      }
      ImplantarNaVm = {
        effect  = "Allow"
        actions = toset(["ssm:SendCommand"])
        resources = toset([
          "arn:aws:ssm:us-east-1::document/AWS-RunShellScript",
          "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0",
        ])
      }
      AcompanharOComando = {
        effect    = "Allow"
        actions   = toset(["ssm:GetCommandInvocation", "ssm:ListCommandInvocations"])
        resources = toset(["*"])
      }
    }
    error_message = "A política do papel é só o envio da imagem, o AWS-RunShellScript na VM do plano e o acompanhamento do comando."
  }

  assert {
    condition     = output.github_environment == { AWS_CP_DEPLOY_ROLE_ARN = "arn:aws:iam::111111111111:role/verax-cp/verax-cp-deployer", CP_ECR_REPOSITORY = "111111111111.dkr.ecr.us-east-1.amazonaws.com/verax-control-plane/control-plane", CP_INSTANCE_ID = "i-0123456789abcdef0" }
    error_message = "A saída github_environment traz as três variáveis do environment control-plane."
  }
}

run "environment_de_assinatura_recusado" {
  command = plan

  variables {
    github_environment = "release"
  }

  expect_failures = [var.github_environment]
}
