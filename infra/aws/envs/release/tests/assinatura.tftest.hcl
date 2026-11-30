# A chave de release do nó na AWS e quem assina com ela: o algoritmo que o verificador do nó espera (ECDSA P-256 com
# SHA-256, o `openssl dgst -sha256 -verify` de infra/node/bin/verify-release.sh), a política da chave que nega a
# assinatura a todos menos ao papel do workflow (e a ele, só o digest), e o token do GitHub aceito só do repositório e
# do dono pelos IDs, do environment de assinatura, da main e do arquivo do workflow.
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/verax/verax-release-signer"
      id  = "verax-release-signer"
    }
  }

  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-4000-8000-000000000000"
      key_id = "00000000-0000-4000-8000-000000000000"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }

  mock_data "aws_kms_public_key" {
    defaults = {
      customer_master_key_spec = "ECC_NIST_P256"
      key_usage                = "SIGN_VERIFY"
      signing_algorithms       = ["ECDSA_SHA_256"]
      public_key_pem           = "-----BEGIN PUBLIC KEY-----\nchave-publica-de-exemplo\n-----END PUBLIC KEY-----\n"
    }
  }
}

variables {
  account_id = "111111111111"
}

run "chave_que_o_no_confere" {
  command = apply

  assert {
    condition = (
      aws_kms_key.node_manifest.customer_master_key_spec == "ECC_NIST_P256" &&
      aws_kms_key.node_manifest.key_usage == "SIGN_VERIFY"
    )
    error_message = "A chave de release assina em ECDSA P-256 (o que o verify-release.sh confere com o openssl)."
  }

  # Chave assimétrica não tem rotação automática no KMS: ligar a rotação falharia no `apply`.
  assert {
    condition     = aws_kms_key.node_manifest.enable_key_rotation == false && aws_kms_key.node_manifest.deletion_window_in_days == 30
    error_message = "Chave assimétrica sem rotação automática, e 30 dias de espera antes de uma exclusão."
  }

  assert {
    condition     = aws_kms_alias.node_manifest.name == "alias/verax-release-node-manifest"
    error_message = "O apelido da chave é o do roteiro."
  }

  assert {
    condition     = output.release_public_key_file == "infra/node/keys/release-node-manifest-aws-v1.pem" && startswith(output.release_public_key_pem, "-----BEGIN PUBLIC KEY-----")
    error_message = "A pública vai para infra/node/keys com o nome que o verificador aceita (release-*.pem)."
  }
}

run "token_do_github_so_do_workflow_de_versoes" {
  command = apply

  assert {
    condition = (
      length(data.aws_iam_policy_document.signer_trust.statement) == 1 &&
      data.aws_iam_policy_document.signer_trust.statement[0].effect == "Allow" &&
      toset(data.aws_iam_policy_document.signer_trust.statement[0].actions) == toset(["sts:AssumeRoleWithWebIdentity"])
    )
    error_message = "O papel só aceita a troca do token OIDC (AssumeRoleWithWebIdentity)."
  }

  assert {
    condition = (
      one(data.aws_iam_policy_document.signer_trust.statement[0].principals).type == "Federated" &&
      toset(one(data.aws_iam_policy_document.signer_trust.statement[0].principals).identifiers) == toset([aws_iam_openid_connect_provider.github.arn])
    )
    error_message = "Só o provedor OIDC do GitHub entra no papel."
  }

  assert {
    condition = tomap({
      for c in data.aws_iam_policy_document.signer_trust.statement[0].condition : c.variable => "${c.test} ${join(" ", c.values)}"
      }) == tomap({
      "token.actions.githubusercontent.com:aud"                 = "StringEquals sts.amazonaws.com"
      "token.actions.githubusercontent.com:sub"                 = "StringEquals repo:williandotdev@92734416/verax-control@1441377752:environment:release"
      "token.actions.githubusercontent.com:repository_owner_id" = "StringEquals 92734416"
      "token.actions.githubusercontent.com:repository_id"       = "StringEquals 1441377752"
      "token.actions.githubusercontent.com:environment"         = "StringEquals release"
      "token.actions.githubusercontent.com:ref"                 = "StringEquals refs/heads/main"
      "token.actions.githubusercontent.com:job_workflow_ref"    = "StringEquals williandotdev/verax-control/.github/workflows/versao-no.yml@refs/heads/main"
    })
    error_message = "O token só entra com o audience do STS, o subject imutável, os IDs do dono e do repositório, o environment de assinatura, a main e o arquivo do workflow (todas por igualdade exata)."
  }

  assert {
    condition = (
      aws_iam_openid_connect_provider.github.url == "https://token.actions.githubusercontent.com" &&
      toset(aws_iam_openid_connect_provider.github.client_id_list) == toset(["sts.amazonaws.com"])
    )
    error_message = "O provedor OIDC é o do GitHub Actions, com o audience do STS."
  }

  assert {
    condition     = aws_iam_role.signer.max_session_duration == 3600 && aws_iam_role.signer.path == "/verax/"
    error_message = "Sessão de no máximo 1 hora, no caminho /verax/."
  }
}

run "o_papel_so_assina_o_digest" {
  command = apply

  assert {
    condition = (
      length(data.aws_iam_policy_document.signer.statement) == 1 &&
      toset(data.aws_iam_policy_document.signer.statement[0].actions) == toset(["kms:Sign"]) &&
      toset(data.aws_iam_policy_document.signer.statement[0].resources) == toset([aws_kms_key.node_manifest.arn])
    )
    error_message = "O papel do workflow só assina, e só com a chave de release (nada de conferir, ler a pública ou administrar)."
  }

  assert {
    condition = tomap({
      for c in data.aws_iam_policy_document.signer.statement[0].condition : c.variable => "${c.test} ${join(" ", c.values)}"
      }) == tomap({
      "kms:SigningAlgorithm" = "StringEquals ECDSA_SHA_256"
      "kms:MessageType"      = "StringEquals DIGEST"
    })
    error_message = "Assina só o digest SHA-256, em ECDSA_SHA_256."
  }
}

run "ninguem_alem_do_workflow_assina" {
  command = apply

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.node_manifest_key.statement : s
      if s.sid == "SoOWorkflowAssina" && s.effect == "Deny" && toset(s.actions) == toset(["kms:Sign"]) &&
      one(s.principals).type == "AWS" && toset(one(s.principals).identifiers) == toset(["*"]) &&
      one(s.condition).test == "ArnNotEquals" && one(s.condition).variable == "aws:PrincipalArn" &&
      toset(one(s.condition).values) == toset([aws_iam_role.signer.arn])
    ]) == 1
    error_message = "A política da chave nega a assinatura a qualquer um que não seja o papel do workflow, inclusive a quem administra a conta."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.node_manifest_key.statement : s
      if s.effect == "Allow" && contains(s.actions, "kms:Sign") &&
      toset(one(s.principals).identifiers) == toset([aws_iam_role.signer.arn]) &&
      tomap({ for c in s.condition : c.variable => "${c.test} ${join(" ", c.values)}" }) == tomap({ "kms:SigningAlgorithm" = "StringEquals ECDSA_SHA_256", "kms:MessageType" = "StringEquals DIGEST" })
    ]) == 1
    error_message = "Na política da chave, o papel do workflow assina só o digest, em ECDSA_SHA_256."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.node_manifest_key.statement : s
      if s.effect == "Allow" && toset(one(s.principals).identifiers) == toset(["arn:aws:iam::111111111111:root"])
    ]) == 1
    error_message = "A conta administra a chave pelo IAM (sem isso, a chave fica sem administrador)."
  }
}

run "environment_que_nao_pede_aprovacao_nao_assina" {
  command = plan

  variables {
    github_environment = "imagens"
  }

  expect_failures = [var.github_environment]
}

run "conta_invalida" {
  command = plan

  variables {
    account_id = "conta-errada"
  }

  expect_failures = [var.account_id]
}
