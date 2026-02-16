###############################################################################
# Variables
###############################################################################

variable "aws_region" {
  description = "AWS region to deploy vulnerable resources"
  type        = string
  default     = "us-east-1"
}

variable "project_prefix" {
  description = "Prefix for all resource names"
  type        = string
  default     = "cloudguard-vuln"
}
