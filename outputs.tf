###############################################################################
# Outputs
###############################################################################

# S3 Outputs
output "public_bucket_name" {
  description = "Name of the public S3 bucket"
  value       = aws_s3_bucket.public_bucket.id
}

output "sensitive_bucket_name" {
  description = "Name of the sensitive data bucket"
  value       = aws_s3_bucket.sensitive_bucket.id
}

# Network Outputs
output "vpc_id" {
  description = "ID of the vulnerable VPC"
  value       = aws_vpc.vulnerable_vpc.id
}

output "public_subnet_id" {
  description = "ID of the public subnet"
  value       = aws_subnet.public_subnet.id
}

# EC2 Outputs
output "vulnerable_instance_id" {
  description = "ID of the vulnerable EC2 instance"
  value       = aws_instance.vulnerable_instance.id
}

output "vulnerable_instance_public_ip" {
  description = "Public IP of the vulnerable EC2 instance"
  value       = aws_instance.vulnerable_instance.public_ip
}

# RDS Outputs
output "mysql_endpoint" {
  description = "Endpoint of the vulnerable MySQL instance"
  value       = aws_db_instance.vulnerable_mysql.endpoint
}

output "postgres_endpoint" {
  description = "Endpoint of the vulnerable PostgreSQL instance"
  value       = aws_db_instance.vulnerable_postgres.endpoint
}

# IAM Outputs
output "admin_user_arn" {
  description = "ARN of the overprivileged IAM user"
  value       = aws_iam_user.admin_user.arn
}

output "open_trust_role_arn" {
  description = "ARN of the role with wildcard trust policy"
  value       = aws_iam_role.overly_permissive_role.arn
}

# Access Key Output (sensitive)
output "admin_access_key_id" {
  description = "Access key ID for the admin user"
  value       = aws_iam_access_key.admin_user_key.id
  sensitive   = true
}

# Security Group Outputs
output "ssh_open_sg_id" {
  description = "ID of the SSH-open security group"
  value       = aws_security_group.ssh_open.id
}

output "all_open_sg_id" {
  description = "ID of the all-ports-open security group"
  value       = aws_security_group.all_open.id
}
