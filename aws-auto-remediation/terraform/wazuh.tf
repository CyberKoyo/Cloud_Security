# Phase 8. Read-only identity for the Wazuh manager.
# Do NOT create the access key here: it would be stored in plain text in Terraform state.
# Create it by hand: aws iam create-access-key --user-name wazuh-reader

resource "aws_iam_user" "wazuh" {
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

resource "aws_iam_user_policy" "wazuh" {
  name   = "${var.project}-wazuh-read"
  user   = aws_iam_user.wazuh.name
  policy = data.aws_iam_policy_document.wazuh.json
}
