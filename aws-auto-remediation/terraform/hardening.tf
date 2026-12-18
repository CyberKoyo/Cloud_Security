# Phase 6. Apply AFTER recording your baseline Security Hub score, or the baseline is lost.

resource "aws_s3_account_public_access_block" "account" { # S3.1
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_encryption_by_default" "on" { # EC2.7
  enabled = true
}

data "aws_vpc" "default" {
  default = true
}

# EC2.2: adopting the default group with no ingress/egress blocks removes all its rules.
resource "aws_default_security_group" "default" {
  vpc_id = data.aws_vpc.default.id
}

resource "aws_iam_account_password_policy" "cis" {
  #checkov:skip=CKV_AWS_9:No forced expiry, per NIST SP 800-63B; CIS dropped it too
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
}

# Not fixable here: IAM.6 (hardware MFA for root). CloudTrail.2 (KMS on the trail) is optional,
# about $1/month. Record both in the README's "Accepted findings" table if you skip them.

# --- Extra fixes from the baseline's failed FSBP controls ---

data "aws_region" "current" {}

locals {
  ssm_setting = "arn:aws:ssm:${data.aws_region.current.name}:${local.account_id}:servicesetting/ssm"
}

resource "aws_ssm_service_setting" "doc_public_sharing" { # SSM.7
  setting_id    = "${local.ssm_setting}/documents/console/public-sharing-permission"
  setting_value = "Disable"
}

resource "aws_ssm_service_setting" "automation_logs" { # SSM.6
  setting_id    = "${local.ssm_setting}/automation/customer-script-log-destination"
  setting_value = "CloudWatch"
}

resource "aws_ebs_snapshot_block_public_access" "on" { # EC2.182
  state = "block-all-sharing"
}

# EC2.172: nothing in this lab runs in a VPC, so blocking internet gateway traffic costs nothing.
resource "aws_vpc_block_public_access_options" "on" {
  internet_gateway_block_mode = "block-bidirectional"
}

resource "aws_flow_log" "default_vpc" { # EC2.6: delivery is allowed in the logs bucket policy
  vpc_id               = data.aws_vpc.default.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.logs.arn
}

# GuardDuty.7/11/12/13: billed per monitored vCPU; with no EC2, ECS or EKS it costs nothing.
resource "aws_guardduty_detector_feature" "runtime" {
  detector_id = aws_guardduty_detector.main.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = "ENABLED"
  }
  additional_configuration {
    name   = "ECS_FARGATE_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
}

resource "aws_inspector2_enabler" "all" { # Inspector.1-4: free trial, then cents for one Lambda
  account_ids    = [local.account_id]
  resource_types = ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"]
}

# Account.1. Declared here, not in variables.tf, so they're only required once hardening is on.
variable "security_contact_name" {
  description = "Security contact name for Account.1. Set in terraform.tfvars."
  type        = string
}

variable "security_contact_phone" {
  description = "Security contact phone (E.164, e.g. +15555550100) for Account.1. Set in terraform.tfvars."
  type        = string
}

resource "aws_account_alternate_contact" "security" {
  alternate_contact_type = "SECURITY"
  name                   = var.security_contact_name
  title                  = "Security"
  email_address          = var.alert_email
  phone_number           = var.security_contact_phone
}
