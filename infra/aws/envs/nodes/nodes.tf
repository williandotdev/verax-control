# Um nó por cliente (modules/node). O slug e o ExternalId de cada um ficam no tfvars, fora do repositório.

module "node" {
  source   = "../../modules/node"
  for_each = var.nodes

  slug          = each.key
  account_id    = var.account_id
  region        = var.region
  vpc_id        = aws_vpc.nodes.id
  subnet_id     = aws_subnet.public[each.value.subnet].id
  kms_key_arn   = aws_kms_key.nodes.arn
  backup_bucket = module.backups.id
  external_id   = each.value.external_id
  machine_type  = each.value.machine_type
  disk_gb       = each.value.disk_gb
}
