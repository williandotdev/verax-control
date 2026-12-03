output "public_ip" {
  description = "IP fixo da VM (os registros A de conta e admin apontam para ele, DNS only)."
  value       = aws_eip.vm.public_ip
}

output "instance_id" {
  description = "ID da VM (Session Manager e Run Command)."
  value       = aws_instance.vm.id
}

output "ecr_repository" {
  description = "Repositório do ECR da imagem do plano de controle."
  value       = aws_ecr_repository.control_plane.repository_url
}

output "backup_bucket" {
  description = "Bucket dos dumps diários do banco."
  value       = aws_s3_bucket.backups.bucket
}
