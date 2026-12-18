# --- SNS alerts ---

resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:Alerts carry resource IDs, no secrets; a CMK would need a key policy for every publisher
  name = "${var.project}-alerts"
}

# You must click the confirmation link AWS emails you, or nothing is delivered.
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# --- Logs (created here so retention applies and destroy removes it) ---

resource "aws_cloudwatch_log_group" "lambda" {
  #checkov:skip=CKV_AWS_158:Encrypted by CloudWatch Logs by default; no $1/month CMK in a lab
  #checkov:skip=CKV_AWS_338:Lab keeps 14 days of function logs
  name              = "/aws/lambda/${var.project}"
  retention_in_days = 14
}

# --- Lambda IAM role: every action maps to a line in lambda/handler.py ---

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.project}-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "WriteLogs" # print(json.dumps(result))
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  statement {
    sid       = "RemediateS3" # remediate_s3: get_bucket_tagging, put_public_access_block
    actions   = ["s3:GetBucketTagging", "s3:PutBucketPublicAccessBlock"]
    resources = ["arn:aws:s3:::*"]
  }

  statement {
    sid       = "DescribeSecurityGroups" # EC2 Describe calls don't support resource-level permissions
    actions   = ["ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules"]
    resources = ["*"]
  }

  statement {
    sid       = "RevokeIngress" # remediate_sg: revoke_security_group_ingress
    actions   = ["ec2:RevokeSecurityGroupIngress"]
    resources = ["arn:aws:ec2:${var.region}:${local.account_id}:security-group/*"]
  }

  statement {
    sid       = "RestartTrail" # remediate_trail: start_logging
    actions   = ["cloudtrail:StartLogging"]
    resources = [aws_cloudtrail.main.arn]
  }

  statement {
    sid       = "Alert" # sns.publish
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "ReadIocKeys" # _load_keys: ssm.get_parameter (default aws/ssm key needs no kms:Decrypt)
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.account_id}:parameter${local.ioc_keys_param}"]
  }
}

# --- IOC-Inquest layer (Phase 7). Keys live in SSM, created from the CLI, never in Terraform. ---

locals {
  ioc_keys_param = "/${var.project}/ioc-inquest-keys"
}

resource "aws_lambda_layer_version" "ioc" {
  count               = var.ioc_layer_zip == "" ? 0 : 1
  layer_name          = "${var.project}-ioc-inquest"
  filename            = var.ioc_layer_zip
  source_code_hash    = filebase64sha256(var.ioc_layer_zip)
  compatible_runtimes = ["python3.12"]
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${var.project}-lambda"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

# --- Lambda function ---

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../lambda/handler.py"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_lambda_function" "remediate" {
  #checkov:skip=CKV_AWS_117:Calls AWS APIs and threat-intel sites; a VPC would need a ~$32/month NAT gateway
  #checkov:skip=CKV_AWS_115:New accounts have 10 concurrent executions; reserving any can fail the apply
  #checkov:skip=CKV_AWS_116:EventBridge retries async invokes; errors show in CloudWatch metrics
  #checkov:skip=CKV_AWS_173:Environment holds no secrets; API keys live in an SSM SecureString
  #checkov:skip=CKV_AWS_50:Single function, no downstream calls worth tracing
  #checkov:skip=CKV_AWS_272:Deployed only by Terraform from this repo, no signing profile
  function_name    = var.project
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  timeout          = 120 # cold start + up to MAX_ENRICH serial IOC-Inquest lookups; a timeout loses the alert
  memory_size      = 256
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256 # redeploy when handler.py changes
  layers           = aws_lambda_layer_version.ioc[*].arn

  environment {
    variables = {
      TOPIC_ARN      = aws_sns_topic.alerts.arn
      ADMIN_PORTS    = var.admin_ports
      XDG_CACHE_HOME = "/tmp" # IOC-Inquest's SQLite cache and rate budget; /tmp is Lambda's only writable dir
      IOC_KEYS_PARAM = local.ioc_keys_param
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

# --- EventBridge: risky events -> Lambda ---
# The Lambda's own calls (PutBucketPublicAccessBlock, RevokeSecurityGroupIngress) must never
# appear in these patterns, or it triggers itself in a loop.

locals {
  event_patterns = {
    "s3-public" = jsonencode({
      source        = ["aws.s3"]
      "detail-type" = ["AWS API Call via CloudTrail"]
      detail = {
        eventSource = ["s3.amazonaws.com"]
        eventName   = ["PutBucketAcl", "PutBucketPolicy", "DeleteBucketPublicAccessBlock"]
      }
    })
    "sg-open" = jsonencode({
      source        = ["aws.ec2"]
      "detail-type" = ["AWS API Call via CloudTrail"]
      detail = {
        eventSource = ["ec2.amazonaws.com"]
        eventName   = ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]
      }
    })
    # Account-wide guardrails from hardening.tf. Names confirmed in CloudTrail from the Phase 6 apply.
    "guard-changed" = jsonencode({
      source        = ["aws.s3", "aws.ec2"]
      "detail-type" = ["AWS API Call via CloudTrail"]
      detail = {
        eventName = ["PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock",
        "ModifyVpcBlockPublicAccessOptions", "DisableSnapshotBlockPublicAccess"]
      }
    })
    "trail-stopped" = jsonencode({
      source        = ["aws.cloudtrail"]
      "detail-type" = ["AWS API Call via CloudTrail"]
      detail        = { eventName = ["StopLogging"] }
    })
    "root-login" = jsonencode({
      source        = ["aws.signin"]
      "detail-type" = ["AWS Console Sign In via CloudTrail"]
      detail        = { userIdentity = { type = ["Root"] } }
    })
    "guardduty" = jsonencode({
      source        = ["aws.guardduty"]
      "detail-type" = ["GuardDuty Finding"]
      detail        = { severity = [{ numeric = [">=", 4] }] } # medium and up
    })
  }
}

resource "aws_cloudwatch_event_rule" "risky" {
  for_each      = local.event_patterns
  name          = "${var.project}-${each.key}"
  event_pattern = each.value
}

resource "aws_cloudwatch_event_target" "lambda" {
  for_each = aws_cloudwatch_event_rule.risky
  rule     = each.value.name
  arn      = aws_lambda_function.remediate.arn
}

resource "aws_lambda_permission" "events" {
  for_each      = aws_cloudwatch_event_rule.risky
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}

# --- Budget ---

resource "aws_budgets_budget" "monthly" {
  name         = "${var.project}-monthly"
  budget_type  = "COST"
  limit_amount = var.budget_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
