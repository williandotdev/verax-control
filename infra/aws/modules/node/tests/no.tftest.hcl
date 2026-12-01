# O nó de um cliente na AWS: o papel só entra no papel de leitura do cliente com o ExternalId do nó, só lê a própria
# configuração e só grava o próprio backup; a VM sem porta de entrada, só com IMDSv2 (salto 2, para o worker), sem IP
# público automático, protegida contra exclusão, com o disco cifrado pela chave dos nós e na política do snapshot.
#
# Provider simulado: nada fala com a AWS, e nenhuma credencial é usada.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/verax/nodes/verax-node-cliente-a"
      id  = "verax-node-cliente-a"
    }
  }

  mock_resource "aws_eip" {
    defaults = {
      public_ip = "203.0.113.10"
      id        = "eipalloc-0123456789abcdef0"
    }
  }

  mock_resource "aws_instance" {
    defaults = {
      id = "i-0123456789abcdef0"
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
  slug          = "cliente-a"
  account_id    = "111111111111"
  region        = "us-east-1"
  vpc_id        = "vpc-0123456789abcdef0"
  subnet_id     = "subnet-0123456789abcdef0"
  kms_key_arn   = "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-4000-8000-000000000000"
  backup_bucket = "verax-node-backups-111111111111"
  external_id   = "exemplo-external-id-0001"
}

run "papel_do_no" {
  command = apply

  assert {
    condition = (
      aws_iam_role.node.name == "verax-node-cliente-a" && aws_iam_role.node.path == "/verax/nodes/" &&
      aws_iam_role.node.max_session_duration == 3600
    )
    error_message = "O papel se chama verax-node-<slug>, no caminho /verax/nodes/ (o que a pilha do cliente aceita)."
  }

  assert {
    condition = (
      one(data.aws_iam_policy_document.assume_ec2.statement[0].principals).type == "Service" &&
      toset(one(data.aws_iam_policy_document.assume_ec2.statement[0].principals).identifiers) == toset(["ec2.amazonaws.com"]) &&
      tomap({ for c in data.aws_iam_policy_document.assume_ec2.statement[0].condition : c.variable => join(" ", c.values) }) == tomap({ "aws:SourceAccount" = "111111111111" })
    )
    error_message = "Só uma VM desta conta entra no papel do nó."
  }

  assert {
    condition = tomap({
      for s in data.aws_iam_policy_document.node.statement : s.sid => "${join(",", sort(s.actions))} ${join(",", sort(s.resources))}"
      }) == tomap({
      EntrarNoPapelDeLeituraDoCliente = "sts:AssumeRole arn:aws:iam::*:role/verax/verax-control-reader"
      LerAConfiguracaoDoNo            = "ssm:GetParameter,ssm:GetParameters,ssm:GetParametersByPath arn:aws:ssm:us-east-1:111111111111:parameter/verax/nodes/cliente-a,arn:aws:ssm:us-east-1:111111111111:parameter/verax/nodes/cliente-a/*"
      GravarOBackupDoBanco            = "s3:PutObject arn:aws:s3:::verax-node-backups-111111111111/cliente-a/*"
      CifrarOBackupPeloS3             = "kms:Decrypt,kms:GenerateDataKey arn:aws:kms:us-east-1:111111111111:key/00000000-0000-4000-8000-000000000000"
    })
    error_message = "O nó só entra no papel de leitura do cliente, só lê a própria configuração, só grava o próprio backup e só cifra pelo S3."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.node.statement : s
      if s.sid == "EntrarNoPapelDeLeituraDoCliente" &&
      tomap({ for c in s.condition : c.variable => "${c.test} ${join(" ", c.values)}" }) == tomap({ "sts:ExternalId" = "StringEquals exemplo-external-id-0001" })
    ]) == 1
    error_message = "O nó só entra no papel de leitura com o próprio ExternalId."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.node.statement : s
      if s.sid == "CifrarOBackupPeloS3" &&
      tomap({ for c in s.condition : c.variable => "${c.test} ${join(" ", c.values)}" }) == tomap({ "kms:ViaService" = "StringEquals s3.us-east-1.amazonaws.com" })
    ]) == 1
    error_message = "O nó só usa a chave dos nós pelo S3."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.ssm.policy_arn == "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    error_message = "O acesso dos operadores é pelo SSM (Session Manager e Run Command)."
  }
}

run "vm_sem_entrada_e_so_com_imdsv2" {
  command = apply

  assert {
    condition = (
      aws_instance.node.metadata_options[0].http_tokens == "required" &&
      aws_instance.node.metadata_options[0].http_put_response_hop_limit == 2 &&
      aws_instance.node.metadata_options[0].instance_metadata_tags == "disabled"
    )
    error_message = "Só IMDSv2, com salto 2 (o worker atrás da ponte do Docker), sem as etiquetas nos metadados."
  }

  assert {
    condition     = aws_instance.node.disable_api_termination == true && aws_instance.node.ebs_optimized == true
    error_message = "Protegida contra exclusão (o IP público é só o fixo: a sub-rede não dá IP automático, envs/nodes)."
  }

  assert {
    condition = (
      aws_instance.node.root_block_device[0].encrypted == true &&
      aws_instance.node.root_block_device[0].kms_key_id == var.kms_key_arn &&
      aws_instance.node.root_block_device[0].volume_type == "gp3" &&
      aws_instance.node.root_block_device[0].delete_on_termination == false &&
      aws_instance.node.root_block_device[0].tags["verax-snapshot"] == "daily"
    )
    error_message = "Disco gp3 cifrado com a chave dos nós, que fica se a VM sair, e na política do snapshot diário."
  }

  assert {
    condition     = aws_instance.node.instance_type == "t3.large" && aws_instance.node.root_block_device[0].volume_size == 60
    error_message = "O padrão é o da VM do nó na GCP: 8 GB de memória e 60 GB de disco."
  }

  # O grupo do nó só tem regras de saída, e só nas portas que o nó usa.
  assert {
    condition = toset([for rule in aws_vpc_security_group_egress_rule.node : "${rule.ip_protocol}/${rule.from_port}"]) == toset([
      "tcp/443", "tcp/80", "tcp/7844", "udp/7844", "tcp/587", "tcp/465", "udp/123",
    ])
    error_message = "Saída só para HTTPS, HTTP (apt), o túnel do Cloudflare, SMTP e NTP."
  }

  assert {
    condition     = output.egress_ip == "203.0.113.10/32" && aws_eip_association.node.instance_id == aws_instance.node.id
    error_message = "O IP fixo vai na VM e sai com /32 (o NodeEgressIps da pilha do cliente)."
  }
}

run "external_id_curto" {
  command = plan

  variables {
    external_id = "curto"
  }

  expect_failures = [var.external_id]
}

run "tipo_de_vm_sem_memoria_para_o_wazuh" {
  command = plan

  variables {
    machine_type = "t3.small"
  }

  expect_failures = [var.machine_type]
}
