###############################################################################
# Logging & Monitoring Vulnerabilities
# Findings expected:
#   - CloudTrail not enabled / logging disabled
#   - CloudTrail logs not encrypted
#   - CloudTrail log file validation disabled
#   - CloudTrail not logging all regions
#   - No CloudWatch alarms for critical events
#   - KMS key with overly permissive policy
#   - SNS topic without encryption
#   - Lambda function without X-Ray tracing
###############################################################################

# -------------------------------------------------------------------
# VULN: CloudTrail with multiple misconfigurations
# -------------------------------------------------------------------

# S3 bucket for CloudTrail (also vulnerable - no encryption)
resource "aws_s3_bucket" "cloudtrail_bucket" {
  bucket        = "${var.project_prefix}-cloudtrail-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = {
    Name          = "CloudTrail Log Bucket"
    Vulnerability = "no-encryption,no-versioning,no-lifecycle"
  }
}

resource "aws_s3_bucket_policy" "cloudtrail_bucket_policy" {
  bucket = aws_s3_bucket.cloudtrail_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.cloudtrail_bucket.arn
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.cloudtrail_bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "vulnerable_trail" {
  name           = "${var.project_prefix}-vulnerable-trail"
  s3_bucket_name = aws_s3_bucket.cloudtrail_bucket.id

  is_multi_region_trail         = false # VULN: Not multi-region
  enable_log_file_validation    = false # VULN: No log file validation
  include_global_service_events = false # VULN: Missing global events
  enable_logging                = true

  # VULN: No KMS encryption for CloudTrail logs
  # Intentionally NOT setting kms_key_id

  # VULN: No CloudWatch Logs integration
  # Intentionally NOT setting cloud_watch_logs_group_arn

  depends_on = [aws_s3_bucket_policy.cloudtrail_bucket_policy]

  tags = {
    Name          = "${var.project_prefix}-vulnerable-trail"
    Vulnerability = "single-region,no-validation,no-encryption,no-cloudwatch"
  }
}

# -------------------------------------------------------------------
# VULN: SNS topic without encryption
# -------------------------------------------------------------------
resource "aws_sns_topic" "unencrypted_alerts" {
  name = "${var.project_prefix}-unencrypted-alerts"

  # VULN: No KMS encryption
  # Intentionally NOT setting kms_master_key_id

  tags = {
    Name          = "Unencrypted SNS Topic"
    Vulnerability = "no-encryption"
  }
}

# -------------------------------------------------------------------
# VULN: Lambda function with poor security config
# -------------------------------------------------------------------
resource "aws_iam_role" "lambda_admin_role" {
  name = "${var.project_prefix}-lambda-admin-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Vulnerability = "lambda-with-admin"
  }
}

# VULN: Lambda role has full admin access
resource "aws_iam_role_policy" "lambda_admin_policy" {
  name = "${var.project_prefix}-lambda-admin-policy"
  role = aws_iam_role.lambda_admin_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_lambda_function" "vulnerable_lambda" {
  filename      = "${path.module}/lambda/function.zip"
  function_name = "${var.project_prefix}-vulnerable-function"
  role          = aws_iam_role.lambda_admin_role.arn
  handler       = "index.handler"
  runtime       = "python3.9" # VULN: Outdated runtime

  timeout     = 900
  memory_size = 512

  # VULN: No X-Ray tracing
  tracing_config {
    mode = "PassThrough" # Should be "Active"
  }

  # VULN: Environment variables with secrets
  environment {
    variables = {
      DB_HOST     = "vulnerable-mysql.example.com"
      DB_PASSWORD = "Password123!"
      API_SECRET  = "sk-secret-key-do-not-share"
    }
  }

  # VULN: No VPC configuration (runs in default Lambda VPC)
  # VULN: No reserved concurrency limits
  # VULN: No dead letter queue configured

  tags = {
    Name          = "${var.project_prefix}-vulnerable-lambda"
    Vulnerability = "admin-role,no-tracing,hardcoded-secrets,outdated-runtime"
  }
}

# -------------------------------------------------------------------
# VULN: KMS key with overly permissive policy
# -------------------------------------------------------------------
resource "aws_kms_key" "overly_permissive" {
  description             = "VULNERABLE: KMS key with overly permissive policy"
  deletion_window_in_days = 7
  enable_key_rotation     = false # VULN: Key rotation disabled

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAll"
        Effect = "Allow"
        Principal = {
          AWS = "*"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })

  tags = {
    Name          = "${var.project_prefix}-permissive-kms"
    Vulnerability = "wildcard-policy,no-rotation"
  }
}
