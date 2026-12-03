# Os nós na AWS: a rede só de saída (sub-redes sem IP público automático, o grupo padrão sem regras e o registro do
# tráfego), a chave dos nós com rotação, o snapshot diário dos discos, as saídas que vão na pilha do cliente e o que
# as variáveis recusam (dois nós com o mesmo ExternalId entrariam no papel um do outro).
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-4000-8000-000000000000"
      key_id = "00000000-0000-4000-8000-000000000000"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-a"
      id  = "verax-node-cliente-a"
    }
  }

  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:111111111111:log-group:/verax/nodes/vpc-flow-logs"
    }
  }

  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::verax-node-backups-111111111111"
      id  = "verax-node-backups-111111111111"
    }
  }

  mock_resource "aws_eip" {
    defaults = {
      public_ip = "203.0.113.10"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }

  mock_data "aws_ami" {
    defaults = {
      id = "ami-0123456789abcdef0"
    }
  }
}

variables {
  account_id = "111111111111"
  nodes = {
    cliente-a = {
      external_id = "exemplo-external-id-0001"
    }
  }
}

run "rede_so_de_saida_e_registrada" {
  command = apply

  assert {
    condition     = alltrue([for subnet in aws_subnet.public : subnet.map_public_ip_on_launch == false])
    error_message = "As sub-redes não dão IP público automático: só o IP fixo de cada nó sai para a internet."
  }

  assert {
    condition     = length(aws_default_security_group.nodes.ingress) == 0 && length(aws_default_security_group.nodes.egress) == 0
    error_message = "O grupo padrão da VPC fica sem nenhuma regra."
  }

  assert {
    condition     = aws_flow_log.nodes.traffic_type == "ALL" && aws_cloudwatch_log_group.flow_logs.retention_in_days == 365 && aws_cloudwatch_log_group.flow_logs.kms_key_id == aws_kms_key.nodes.arn
    error_message = "O tráfego da VPC (aceito e recusado) fica registrado por 1 ano, cifrado com a chave dos nós."
  }

  assert {
    condition     = aws_kms_key.nodes.enable_key_rotation == true && aws_kms_key.nodes.deletion_window_in_days == 30
    error_message = "A chave dos nós gira sozinha todo ano e tem 30 dias de espera antes de uma exclusão."
  }
}

run "snapshot_diario_e_saidas_para_a_pilha" {
  command = apply

  assert {
    condition = (
      aws_dlm_lifecycle_policy.daily.policy_details[0].target_tags["verax-snapshot"] == "daily" &&
      aws_dlm_lifecycle_policy.daily.policy_details[0].schedule[0].retain_rule[0].count == 7
    )
    error_message = "O disco de cada nó (etiqueta verax-snapshot=daily) tem snapshot diário, guardado por 7 dias."
  }

  assert {
    condition = (
      output.nodes["cliente-a"].node_role_arn == "arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-a" &&
      output.nodes["cliente-a"].node_egress_ips == "203.0.113.10/32" &&
      output.nodes["cliente-a"].ssm_prefix == "/verax/nodes/cliente-a"
    )
    error_message = "As saídas trazem o NodeRoleArn e o NodeEgressIps da pilha do cliente e o prefixo da configuração."
  }

  assert {
    condition     = output.backup_bucket == "verax-node-backups-111111111111"
    error_message = "O bucket dos backups do banco leva o ID da conta no nome."
  }
}

run "dois_nos_com_o_mesmo_external_id" {
  command = plan

  variables {
    nodes = {
      a = { external_id = "exemplo-external-id-0001" }
      b = { external_id = "exemplo-external-id-0001" }
    }
  }

  expect_failures = [var.nodes]
}

run "slug_invalido" {
  command = plan

  variables {
    nodes = {
      "Cliente_A" = { external_id = "exemplo-external-id-0001" }
    }
  }

  expect_failures = [var.nodes]
}

run "conta_invalida" {
  command = plan

  variables {
    account_id = "conta"
  }

  expect_failures = [var.account_id]
}

# A frota: sem a conta do plano de controle, só o documento (inofensivo, ninguém o roda); com ela, o operador, que só
# grava o config/release e só roda o documento da frota nas EC2 com a etiqueta verax-node.
run "frota_desligada_sem_a_conta_do_plano" {
  command = plan

  assert {
    condition     = length(aws_iam_role.fleet_operator) == 0
    error_message = "Sem control_plane_account_id, nenhum papel da frota."
  }
}

run "frota_com_o_operador_minimo" {
  command = plan

  variables {
    control_plane_account_id = "222222222222"
  }

  assert {
    condition     = aws_iam_role.fleet_operator[0].name == "verax-fleet-operator" && aws_iam_role.fleet_operator[0].path == "/verax/"
    error_message = "O operador da frota é verax-fleet-operator em /verax/ (o nome que o plano de controle assume)."
  }

  assert {
    condition     = contains(jsondecode(aws_ssm_document.node_update.content).mainSteps[0].inputs.runCommand, "bash \"$work/verax-install.sh\" --atualizar")
    error_message = "O documento roda o instalador da versão com --atualizar."
  }

  assert {
    condition     = jsondecode(aws_ssm_document.node_update.content).parameters.installerSha256.allowedPattern == "^[0-9a-f]{64}$"
    error_message = "O SHA-256 do instalador só aceita 64 hexadecimais (nada vai ao shell sem a regra)."
  }
}
