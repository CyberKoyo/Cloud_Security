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
