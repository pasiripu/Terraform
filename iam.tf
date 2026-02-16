###############################################################################
# IAM Vulnerabilities
# Findings expected:
#   - IAM policy with wildcard (*) actions and resources
#   - IAM user with inline admin policy
#   - IAM role with overly permissive assume-role trust
#   - IAM user with direct console access (no MFA)
#   - IAM access keys created for root-like user
#   - IAM policy allows privilege escalation
###############################################################################

# -------------------------------------------------------------------
# VULN: IAM user with full admin inline policy (no MFA)
# -------------------------------------------------------------------
resource "aws_iam_user" "admin_user" {
  name = "${var.project_prefix}-admin-user"
  path = "/"

  tags = {
    Name          = "Overprivileged Admin User"
    Vulnerability = "wildcard-admin-policy,no-mfa"
  }
}

# VULN: Inline policy with full admin access (wildcard)
resource "aws_iam_user_policy" "admin_inline_policy" {
  name = "${var.project_prefix}-admin-inline-policy"
  user = aws_iam_user.admin_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "FullAdminAccess"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# VULN: Access keys for overprivileged user
resource "aws_iam_access_key" "admin_user_key" {
  user = aws_iam_user.admin_user.name
}

# -------------------------------------------------------------------
# VULN: IAM role with overly permissive trust policy (any AWS account)
# -------------------------------------------------------------------
resource "aws_iam_role" "overly_permissive_role" {
  name = "${var.project_prefix}-open-trust-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAnyAWSAccount"
        Effect = "Allow"
        Principal = {
          AWS = "*"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Name          = "Open Trust Role"
    Vulnerability = "wildcard-trust-policy"
  }
}

# VULN: Attach full admin policy to overly permissive role
resource "aws_iam_role_policy" "overly_permissive_role_policy" {
  name = "${var.project_prefix}-admin-role-policy"
  role = aws_iam_role.overly_permissive_role.id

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

# -------------------------------------------------------------------
# VULN: IAM policy allowing privilege escalation via iam:*
# -------------------------------------------------------------------
resource "aws_iam_policy" "privilege_escalation" {
  name        = "${var.project_prefix}-privesc-policy"
  description = "VULNERABLE: Allows IAM actions enabling privilege escalation"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowIAMManipulation"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:AttachUserPolicy",
          "iam:AttachRolePolicy",
          "iam:AttachGroupPolicy",
          "iam:PutUserPolicy",
          "iam:PutGroupPolicy",
          "iam:PutRolePolicy",
          "iam:CreateUser",
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
          "iam:CreateAccessKey",
          "iam:PassRole",
          "sts:AssumeRole",
          "lambda:CreateFunction",
          "lambda:InvokeFunction",
          "lambda:UpdateFunctionCode"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Vulnerability = "privilege-escalation-paths"
  }
}

# -------------------------------------------------------------------
# VULN: IAM group with no boundary policy
# -------------------------------------------------------------------
resource "aws_iam_group" "developers" {
  name = "${var.project_prefix}-developers"
  path = "/"
}

resource "aws_iam_group_policy" "developer_policy" {
  name  = "${var.project_prefix}-developer-full-access"
  group = aws_iam_group.developers.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "FullS3Access"
        Effect = "Allow"
        Action = "s3:*"
        Resource = "*"
      },
      {
        Sid    = "FullEC2Access"
        Effect = "Allow"
        Action = "ec2:*"
        Resource = "*"
      },
      {
        Sid    = "FullLambdaAccess"
        Effect = "Allow"
        Action = "lambda:*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_group_membership" "developers" {
  name  = "${var.project_prefix}-developer-membership"
  users = [aws_iam_user.admin_user.name]
  group = aws_iam_group.developers.name
}
