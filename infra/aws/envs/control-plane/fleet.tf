# A frota na AWS ("Promover para a frota" no console; decisão de 02/12/2026): o cp-worker publica o painel de cada nó e
# a demonstração e pede a versão aos nós da conta Servidores. Ele não usa o papel da VM (o contêiner não alcança o
# metadata da EC2: salto 1): o host assume o papel `verax-cp-fleet` daqui e, com ele, o `verax-fleet-operator` da conta
# Servidores (envs/nodes), e grava as duas credenciais temporárias num arquivo que só o contêiner do cp-worker monta, só
# leitura (app/fleet-credentials.sh, a cada 20 minutos). Cada papel só faz o que a frota precisa:
# - `verax-cp-fleet` (esta conta): escrever na pasta `sites/` do bucket dos painéis e no bucket da demonstração, ler o
#   código publicado da função viewer-response dos painéis e invalidar as duas distribuições;
# - `verax-fleet-operator` (Servidores): ler a etiqueta e o estado das EC2 dos nós, gravar só o parâmetro
#   `config/release` de cada nó e rodar só o documento `verax-node-update` nas EC2 com a etiqueta `verax-node`.
#
# Sem as distribuições e a conta Servidores nas variáveis, nada disto é criado (a frota fica desligada no console).

locals {
  fleet_enabled = var.fleet_panel_distribution_id != "" && var.servers_account_id != ""
  panel_bucket  = "verax-panel-${var.account_id}"
  demo_bucket   = "verax-demo-${var.account_id}"
  fleet_demo    = local.fleet_enabled && var.fleet_demo_distribution_id != ""
}

data "aws_iam_policy_document" "fleet_assume" {
  count = local.fleet_enabled ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.vm.arn]
    }
  }
}

resource "aws_iam_role" "fleet" {
  count = local.fleet_enabled ? 1 : 0

  name                 = "verax-cp-fleet"
  path                 = "/verax-cp/"
  description          = "Frota do plano de controle: publica os paineis e a demonstracao e assume o operador dos nos"
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.fleet_assume[0].json
}

data "aws_iam_policy_document" "fleet" {
  count = local.fleet_enabled ? 1 : 0

  statement {
    sid       = "AssumirOOperadorDosNos"
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::${var.servers_account_id}:role/verax/verax-fleet-operator"]
  }

  # Sem condição de prefixo: com ela, o HEAD de um arquivo que ainda não existe (o primeiro envio de um site) volta
  # 403 em vez de 404. Listar só mostra os nomes dos arquivos dos painéis, os mesmos que a CloudFront serve.
  statement {
    sid       = "ListarOsSites"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${local.panel_bucket}"]
  }

  statement {
    sid       = "PublicarOsPaineis"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["arn:aws:s3:::${local.panel_bucket}/sites/*"]
  }

  dynamic "statement" {
    for_each = local.fleet_demo ? [1] : []
    content {
      sid       = "PublicarADemonstracao"
      effect    = "Allow"
      actions   = ["s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
      resources = ["arn:aws:s3:::${local.demo_bucket}", "arn:aws:s3:::${local.demo_bucket}/*"]
    }
  }

  statement {
    sid     = "InvalidarOCache"
    effect  = "Allow"
    actions = ["cloudfront:CreateInvalidation"]
    resources = concat(
      ["arn:aws:cloudfront::${var.account_id}:distribution/${var.fleet_panel_distribution_id}"],
      local.fleet_demo ? ["arn:aws:cloudfront::${var.account_id}:distribution/${var.fleet_demo_distribution_id}"] : [],
    )
  }

  # A CSP de uma versão nova só é publicada se a função no ar já a tiver (o Terraform do envs/panel a aplica).
  statement {
    sid       = "LerAFuncaoDosPaineis"
    effect    = "Allow"
    actions   = ["cloudfront:GetFunction"]
    resources = ["arn:aws:cloudfront::${var.account_id}:function/verax-panel-viewer-response"]
  }
}

resource "aws_iam_role_policy" "fleet" {
  count = local.fleet_enabled ? 1 : 0

  name   = "verax-cp-fleet"
  role   = aws_iam_role.fleet[0].id
  policy = data.aws_iam_policy_document.fleet[0].json
}

# O host (o papel da VM) só assume o papel da frota; quem o usa é o fleet-credentials.sh.
data "aws_iam_policy_document" "vm_fleet" {
  count = local.fleet_enabled ? 1 : 0

  statement {
    sid       = "AssumirOPapelDaFrota"
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.fleet[0].arn]
  }
}

resource "aws_iam_role_policy" "vm_fleet" {
  count = local.fleet_enabled ? 1 : 0

  name   = "verax-cp-vm-fleet"
  role   = aws_iam_role.vm.id
  policy = data.aws_iam_policy_document.vm_fleet[0].json
}
