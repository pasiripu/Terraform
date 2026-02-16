###############################################################################
# RDS Vulnerabilities
# Findings expected:
#   - RDS instance publicly accessible
#   - RDS instance without encryption at rest
#   - RDS instance without encryption in transit (SSL)
#   - RDS instance without Multi-AZ
#   - RDS instance without automated backups
#   - RDS instance with default port exposed
#   - RDS instance without deletion protection
#   - RDS instance without enhanced monitoring
###############################################################################

# VULN: DB subnet group using public subnets
resource "aws_db_subnet_group" "public_db_subnet" {
  name       = "${var.project_prefix}-public-db-subnet"
  subnet_ids = [aws_subnet.public_subnet.id, aws_subnet.public_subnet_2.id]

  tags = {
    Name          = "${var.project_prefix}-public-db-subnet"
    Vulnerability = "public-subnet-for-db"
  }
}

# -------------------------------------------------------------------
# VULN: MySQL RDS instance - publicly accessible, unencrypted
# -------------------------------------------------------------------
resource "aws_db_instance" "vulnerable_mysql" {
  identifier     = "${var.project_prefix}-vulnerable-mysql"
  engine         = "mysql"
  engine_version = "8.0"
  instance_class = "db.t3.micro"

  allocated_storage = 20
  storage_type      = "gp2"
  storage_encrypted = false # VULN: No encryption at rest

  db_name  = "vulnerable_db"
  username = "admin"
  password = "Password123!" # VULN: Weak/hardcoded password

  db_subnet_group_name   = aws_db_subnet_group.public_db_subnet.name
  vpc_security_group_ids = [aws_security_group.db_open.id]

  publicly_accessible    = true  # VULN: Publicly accessible
  multi_az               = false # VULN: No Multi-AZ (no HA)
  deletion_protection    = false # VULN: No deletion protection
  skip_final_snapshot    = true  # VULN: No final snapshot on deletion
  backup_retention_period = 0    # VULN: No automated backups
  monitoring_interval    = 0     # VULN: No enhanced monitoring

  # VULN: Auto minor version upgrade disabled
  auto_minor_version_upgrade = false

  # VULN: Performance insights disabled
  performance_insights_enabled = false

  tags = {
    Name          = "${var.project_prefix}-vulnerable-mysql"
    Vulnerability = "public,unencrypted,no-backups,no-multi-az,weak-password"
  }
}

# -------------------------------------------------------------------
# VULN: PostgreSQL RDS instance - publicly accessible
# -------------------------------------------------------------------
resource "aws_db_instance" "vulnerable_postgres" {
  identifier     = "${var.project_prefix}-vulnerable-postgres"
  engine         = "postgres"
  engine_version = "15"
  instance_class = "db.t3.micro"

  allocated_storage = 20
  storage_type      = "gp2"
  storage_encrypted = false # VULN: No encryption at rest

  db_name  = "vulnerable_postgres"
  username = "postgres"
  password = "Postgres123!" # VULN: Weak/hardcoded password

  db_subnet_group_name   = aws_db_subnet_group.public_db_subnet.name
  vpc_security_group_ids = [aws_security_group.db_open.id]

  publicly_accessible     = true  # VULN: Publicly accessible
  multi_az                = false # VULN: No Multi-AZ
  deletion_protection     = false # VULN: No deletion protection
  skip_final_snapshot     = true
  backup_retention_period = 0     # VULN: No automated backups

  auto_minor_version_upgrade  = false
  performance_insights_enabled = false

  tags = {
    Name          = "${var.project_prefix}-vulnerable-postgres"
    Vulnerability = "public,unencrypted,no-backups,weak-password"
  }
}
