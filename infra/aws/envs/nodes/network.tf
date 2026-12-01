# Rede dos nós: uma VPC com duas sub-redes públicas (uma por zona) e saída direta pela internet, sem NAT. Cada nó tem o
# IP fixo dele (o que vai na pilha do cliente) e nenhuma porta de entrada aberta.

resource "aws_vpc" "nodes" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "verax-nodes"
  }
}

resource "aws_subnet" "public" {
  count = 2

  vpc_id                  = aws_vpc.nodes.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "verax-nodes-${count.index}"
  }
}

resource "aws_internet_gateway" "nodes" {
  vpc_id = aws_vpc.nodes.id

  tags = {
    Name = "verax-nodes"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.nodes.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.nodes.id
  }

  tags = {
    Name = "verax-nodes-public"
  }
}

resource "aws_route_table_association" "public" {
  count = 2

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# O grupo padrão da VPC sem nenhuma regra: nada usa ele por engano.
resource "aws_default_security_group" "nodes" {
  vpc_id = aws_vpc.nodes.id

  tags = {
    Name = "verax-nodes-default-sem-regras"
  }
}

# Registro do tráfego da VPC (aceito e recusado), cifrado com a chave dos nós e guardado por 1 ano.
resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/verax/nodes/vpc-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.nodes.arn
}

data "aws_iam_policy_document" "flow_logs_trust" {
  statement {
    sid     = "SoOFlowLogsDestaConta"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "verax-nodes-flow-logs"
  path               = "/verax/"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_trust.json
}

data "aws_iam_policy_document" "flow_logs" {
  statement {
    sid    = "GravarNoGrupoDoFlowLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.flow_logs.arn}:*"]
  }

  statement {
    sid       = "ConferirOGrupo"
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:*"]
  }
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "gravar-flow-logs"
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs.json
}

resource "aws_flow_log" "nodes" {
  vpc_id                   = aws_vpc.nodes.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 600
}
