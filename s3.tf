###############################################################################
# S3 Bucket Vulnerabilities
# Findings expected:
#   - S3 bucket with public access enabled
#   - S3 bucket without server-side encryption
#   - S3 bucket without versioning
#   - S3 bucket without access logging
#   - S3 bucket with wildcard (*) public policy
#   - S3 bucket without lifecycle policy
#   - S3 bucket without MFA delete
###############################################################################

# VULN: Public S3 bucket with no encryption and no versioning
resource "aws_s3_bucket" "public_bucket" {
  bucket        = "${var.project_prefix}-public-data-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = {
    Name        = "Public Data Bucket"
    Vulnerability = "public-access,no-encryption,no-versioning"
  }
}

# VULN: Public access block deliberately disabled
resource "aws_s3_bucket_public_access_block" "public_bucket" {
  bucket = aws_s3_bucket.public_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# VULN: Bucket policy granting public read access to everyone
resource "aws_s3_bucket_policy" "public_bucket_policy" {
  bucket = aws_s3_bucket.public_bucket.id

  depends_on = [aws_s3_bucket_public_access_block.public_bucket]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicReadGetObject"
        Effect    = "Allow"
        Principal = "*"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.public_bucket.arn,
          "${aws_s3_bucket.public_bucket.arn}/*"
        ]
      }
    ]
  })
}

# VULN: No server-side encryption configured (default encryption missing)
# Intentionally NOT adding aws_s3_bucket_server_side_encryption_configuration

# VULN: Versioning explicitly disabled
resource "aws_s3_bucket_versioning" "public_bucket" {
  bucket = aws_s3_bucket.public_bucket.id

  versioning_configuration {
    status = "Disabled"
  }
}

# -------------------------------------------------------------------
# Second bucket: Sensitive data bucket with HTTP access allowed
# -------------------------------------------------------------------

resource "aws_s3_bucket" "sensitive_bucket" {
  bucket        = "${var.project_prefix}-sensitive-data-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = {
    Name          = "Sensitive Data Bucket"
    Vulnerability = "no-ssl-enforcement,no-logging"
  }
}

# VULN: Bucket policy that does NOT enforce SSL/TLS (allows HTTP)
resource "aws_s3_bucket_policy" "sensitive_bucket_policy" {
  bucket = aws_s3_bucket.sensitive_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowAllAccess"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.sensitive_bucket.arn,
          "${aws_s3_bucket.sensitive_bucket.arn}/*"
        ]
      }
    ]
  })
}

# VULN: No access logging configured for sensitive bucket
# Intentionally NOT adding aws_s3_bucket_logging
