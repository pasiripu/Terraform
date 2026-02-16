###############################################################################
# EC2 & EBS Vulnerabilities
# Findings expected:
#   - EC2 instance with public IP in public subnet
#   - EC2 instance without IMDSv2 enforcement
#   - EC2 instance with detailed monitoring disabled
#   - Unencrypted EBS volume
#   - EBS volume without snapshot encryption
#   - EC2 instance using overly permissive security group
#   - EC2 instance without instance profile (or with admin role)
###############################################################################

# Latest Amazon Linux 2 AMI
data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# -------------------------------------------------------------------
# VULN: EC2 instance with public IP, no IMDSv2, admin role
# -------------------------------------------------------------------
resource "aws_iam_instance_profile" "admin_profile" {
  name = "${var.project_prefix}-admin-instance-profile"
  role = aws_iam_role.overly_permissive_role.name
}

resource "aws_instance" "vulnerable_instance" {
  ami                         = data.aws_ami.amazon_linux.id
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public_subnet.id
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.admin_profile.name
  monitoring                  = false # VULN: Detailed monitoring disabled

  vpc_security_group_ids = [
    aws_security_group.ssh_open.id,
    aws_security_group.all_open.id,
  ]

  # VULN: IMDSv2 not enforced (allows IMDSv1 - SSRF risk)
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional" # Should be "required" for IMDSv2
  }

  # VULN: User data with hardcoded credentials (exposed in metadata)
  user_data = <<-EOF
    #!/bin/bash
    echo "DB_PASSWORD=SuperSecret123!" >> /etc/environment
    echo "API_KEY=AKIAIOSFODNN7EXAMPLE" >> /etc/environment
  EOF

  root_block_device {
    volume_type = "gp3"
    volume_size = 20
    encrypted   = false # VULN: Root volume not encrypted
  }

  tags = {
    Name          = "${var.project_prefix}-vulnerable-instance"
    Vulnerability = "public-ip,imdsv1,unencrypted-ebs,admin-role,hardcoded-creds"
  }
}

# -------------------------------------------------------------------
# VULN: Standalone unencrypted EBS volume
# -------------------------------------------------------------------
resource "aws_ebs_volume" "unencrypted_volume" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 20
  type              = "gp3"
  encrypted         = false # VULN: Not encrypted

  tags = {
    Name          = "${var.project_prefix}-unencrypted-ebs"
    Vulnerability = "unencrypted-ebs-volume"
  }
}

resource "aws_volume_attachment" "unencrypted_attachment" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.unencrypted_volume.id
  instance_id = aws_instance.vulnerable_instance.id
}

# -------------------------------------------------------------------
# VULN: EBS snapshot without encryption (public)
# -------------------------------------------------------------------
resource "aws_ebs_snapshot" "unencrypted_snapshot" {
  volume_id = aws_ebs_volume.unencrypted_volume.id

  tags = {
    Name          = "${var.project_prefix}-unencrypted-snapshot"
    Vulnerability = "unencrypted-snapshot"
  }
}

# -------------------------------------------------------------------
# VULN: Launch template without encryption and IMDSv2
# -------------------------------------------------------------------
resource "aws_launch_template" "vulnerable_template" {
  name_prefix   = "${var.project_prefix}-vuln-lt-"
  image_id      = data.aws_ami.amazon_linux.id
  instance_type = "t3.micro"

  # VULN: No IMDSv2 enforcement in launch template
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  # VULN: Unencrypted block device in launch template
  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size = 20
      encrypted   = false
    }
  }

  network_interfaces {
    associate_public_ip_address = true
    security_groups             = [aws_security_group.all_open.id]
  }

  tags = {
    Name          = "${var.project_prefix}-vulnerable-launch-template"
    Vulnerability = "no-imdsv2,unencrypted-ebs,public-ip"
  }
}
