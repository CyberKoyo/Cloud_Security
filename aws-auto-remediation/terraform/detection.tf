# --- GuardDuty ---

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Single account, no AWS Organizations admin account to delegate to
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

# --- Security Hub ---

resource "aws_securityhub_account" "main" {
  enable_default_standards = false # standards are chosen explicitly below
}

# Standards need a running Config recorder at enable time, or they stay INCOMPLETE
# (NO_AVAILABLE_CONFIGURATION_RECORDER) until disabled and re-enabled.
resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main, aws_config_configuration_recorder_status.main]
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.main, aws_config_configuration_recorder_status.main]
}

# --- AWS Config (Security Hub's checks depend on it) ---

# Config.1 requires recording through the service-linked role. It can't be given S3 permissions,
# so delivery to the logs bucket is granted in the bucket policy (logging.tf) instead.
resource "aws_iam_service_linked_role" "config" {
  aws_service_name = "config.amazonaws.com"
}

resource "aws_config_configuration_recorder" "main" {
  name     = var.project
  role_arn = aws_iam_service_linked_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = var.project
  s3_bucket_name = aws_s3_bucket.logs.id
  depends_on     = [aws_config_configuration_recorder.main, aws_s3_bucket_policy.logs]
}

# Order matters: recorder -> delivery channel -> start recording.
resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

resource "aws_config_config_rule" "managed" {
  for_each = toset([
    "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED",
    "INCOMING_SSH_DISABLED",
    "RESTRICTED_INCOMING_TRAFFIC",
    "ROOT_ACCOUNT_MFA_ENABLED",
    "CLOUD_TRAIL_ENABLED",
  ])

  name = lower(replace(each.value, "_", "-"))

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder.main]
}
