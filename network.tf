###############################################################################
# Network & Security Group Vulnerabilities
# Findings expected:
#   - VPC with no flow logs enabled
#   - Security group with SSH (22) open to 0.0.0.0/0
#   - Security group with RDP (3389) open to 0.0.0.0/0
#   - Security group with all ports open to 0.0.0.0/0
#   - Security group with unrestricted egress
#   - Default security group allows all traffic
#   - Subnet with public IP auto-assign
#   - No network ACL restrictions
###############################################################################

# VULN: VPC without flow logs
resource "aws_vpc" "vulnerable_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name          = "${var.project_prefix}-vulnerable-vpc"
    Vulnerability = "no-flow-logs"
  }
}

# VULN: Public subnet with auto-assign public IP
resource "aws_subnet" "public_subnet" {
  vpc_id                  = aws_vpc.vulnerable_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = {
    Name          = "${var.project_prefix}-public-subnet"
    Vulnerability = "auto-assign-public-ip"
  }
}

resource "aws_subnet" "public_subnet_2" {
  vpc_id                  = aws_vpc.vulnerable_vpc.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = data.aws_availability_zones.available.names[1]
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.project_prefix}-public-subnet-2"
  }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.vulnerable_vpc.id

  tags = {
    Name = "${var.project_prefix}-igw"
  }
}

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.vulnerable_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "${var.project_prefix}-public-rt"
  }
}

resource "aws_route_table_association" "public_rta" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_rt.id
}

resource "aws_route_table_association" "public_rta_2" {
  subnet_id      = aws_subnet.public_subnet_2.id
  route_table_id = aws_route_table.public_rt.id
}

# -------------------------------------------------------------------
# VULN: Security group with SSH open to the world
# -------------------------------------------------------------------
resource "aws_security_group" "ssh_open" {
  name        = "${var.project_prefix}-ssh-open-to-world"
  description = "VULNERABLE: SSH access open to 0.0.0.0/0"
  vpc_id      = aws_vpc.vulnerable_vpc.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name          = "${var.project_prefix}-ssh-open"
    Vulnerability = "ssh-open-to-world"
  }
}

# -------------------------------------------------------------------
# VULN: Security group with RDP open to the world
# -------------------------------------------------------------------
resource "aws_security_group" "rdp_open" {
  name        = "${var.project_prefix}-rdp-open-to-world"
  description = "VULNERABLE: RDP access open to 0.0.0.0/0"
  vpc_id      = aws_vpc.vulnerable_vpc.id

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name          = "${var.project_prefix}-rdp-open"
    Vulnerability = "rdp-open-to-world"
  }
}

# -------------------------------------------------------------------
# VULN: Security group with ALL ports open to the world
# -------------------------------------------------------------------
resource "aws_security_group" "all_open" {
  name        = "${var.project_prefix}-all-ports-open"
  description = "VULNERABLE: All ports open to 0.0.0.0/0"
  vpc_id      = aws_vpc.vulnerable_vpc.id

  ingress {
    description = "All traffic from anywhere"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "All traffic from anywhere (IPv6)"
    from_port        = 0
    to_port          = 65535
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name          = "${var.project_prefix}-all-open"
    Vulnerability = "all-ports-open-to-world"
  }
}

# -------------------------------------------------------------------
# VULN: Security group allowing database ports from the internet
# -------------------------------------------------------------------
resource "aws_security_group" "db_open" {
  name        = "${var.project_prefix}-db-ports-open"
  description = "VULNERABLE: Database ports open to the internet"
  vpc_id      = aws_vpc.vulnerable_vpc.id

  ingress {
    description = "MySQL from anywhere"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "PostgreSQL from anywhere"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "MongoDB from anywhere"
    from_port   = 27017
    to_port     = 27017
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name          = "${var.project_prefix}-db-open"
    Vulnerability = "database-ports-open-to-world"
  }
}

# -------------------------------------------------------------------
# VULN: Default security group not restricted
# -------------------------------------------------------------------
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.vulnerable_vpc.id

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name          = "${var.project_prefix}-default-sg-open"
    Vulnerability = "default-sg-unrestricted"
  }
}
