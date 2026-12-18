# Phase 8. Read-only identity for the Wazuh manager.
# Do NOT create the access key here: it would be stored in plain text in Terraform state.
# Create it by hand: aws iam create-access-key --user-name wazuh-reader

resource "aws_iam_user" "wazuh" {
  #checkov:skip=CKV_AWS_273:On-prem Wazuh manager cannot use SSO; IAM Roles Anywhere is a stretch goal
  name = "wazuh-reader"
}

data "aws_iam_policy_document" "wazuh" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.logs.arn]
  }

  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.logs.arn}/AWSLogs/*"]
  }

  statement {
    actions = ["logs:DescribeLogStreams", "logs:GetLogEvents"]
    resources = [
      aws_cloudwatch_log_group.lambda.arn,
      "${aws_cloudwatch_log_group.lambda.arn}:*",
    ]
  }
}

# IAM.2: permissions go on a group, never directly on the user.
resource "aws_iam_group" "wazuh" {
  name = "${var.project}-wazuh-readers"
}

resource "aws_iam_group_policy" "wazuh" {
  name   = "${var.project}-wazuh-read"
  group  = aws_iam_group.wazuh.name
  policy = data.aws_iam_policy_document.wazuh.json
}

resource "aws_iam_user_group_membership" "wazuh" {
  user   = aws_iam_user.wazuh.name
  groups = [aws_iam_group.wazuh.name]
}
