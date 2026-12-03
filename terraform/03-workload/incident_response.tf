###############################################################################
# Automated incident response
#
#  Honeytoken read (CloudTrail data event) ─┐
#  GuardDuty finding, severity >= 7 ────────┴─> EventBridge -> Step Functions
#      Parse -> (Contain) -> Preserve evidence -> Notify (SNS email)
#
#  Macie sensitive-data finding -> EventBridge -> SNS email
###############################################################################

# --- Alert topic -------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-security-alerts"
  kms_master_key_id = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "AllowEventBridgeMacieRule"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.macie_findings.arn]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# --- Step Functions playbook -------------------------------------------------
resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/vendedlogs/states/${local.name}-ir-playbook"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

data "aws_iam_policy_document" "sfn_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${local.name}-ir-state-machine"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
}

data "aws_iam_policy_document" "sfn" {
  statement {
    sid       = "InvokePlaybookFunctions"
    actions   = ["lambda:InvokeFunction"]
    resources = [for f in aws_lambda_function.ir : f.arn]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "EncryptedTopic"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  # Step Functions log delivery needs these account-wide actions.
  statement {
    sid = "LogDelivery"
    actions = [
      "logs:CreateLogDelivery",
      "logs:GetLogDelivery",
      "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries",
      "logs:PutResourcePolicy",
      "logs:DescribeResourcePolicies",
      "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
    resources = ["*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "sfn" {
  name   = "${local.name}-ir-state-machine"
  policy = data.aws_iam_policy_document.sfn.json
}

resource "aws_iam_role_policy_attachment" "sfn" {
  role       = aws_iam_role.sfn.name
  policy_arn = aws_iam_policy.sfn.arn
}

locals {
  lambda_retry = [{
    ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.SdkClientException", "Lambda.TooManyRequestsException"]
    IntervalSeconds = 2
    MaxAttempts     = 3
    BackoffRate     = 2
  }]

  catch_all = [{
    ErrorEquals = ["States.ALL"]
    ResultPath  = "$.error"
    Next        = "NotifyFailure"
  }]

  playbook = {
    Comment = "PHI incident response: parse, contain, preserve evidence, notify"
    StartAt = "ParseFinding"
    States = {
      ParseFinding = {
        Type     = "Task"
        Resource = aws_lambda_function.ir["ir_parse"].arn
        Retry    = local.lambda_retry
        Catch    = local.catch_all
        Next     = "ShouldContain"
      }
      ShouldContain = {
        Type = "Choice"
        Choices = [{
          Variable     = "$.action"
          StringEquals = "contain"
          Next         = "ContainPrincipal"
        }]
        Default = "PreserveEvidence"
      }
      ContainPrincipal = {
        Type     = "Task"
        Resource = aws_lambda_function.ir["ir_contain"].arn
        Retry    = local.lambda_retry
        Catch    = local.catch_all
        Next     = "PreserveEvidence"
      }
      PreserveEvidence = {
        Type     = "Task"
        Resource = aws_lambda_function.ir["ir_preserve"].arn
        Retry    = local.lambda_retry
        Catch    = local.catch_all
        Next     = "Notify"
      }
      Notify = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.current.partition}:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.alerts.arn
          "Subject.$" = "States.Format('[PHI-IR] {} - {}', $.action, $.incident_id)"
          "Message.$" = "States.JsonToString($)"
        }
        End = true
      }
      NotifyFailure = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.current.partition}:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.alerts.arn
          Subject     = "[PHI-IR] PLAYBOOK FAILED - manual response required"
          "Message.$" = "States.JsonToString($)"
        }
        Next = "PlaybookFailed"
      }
      PlaybookFailed = {
        Type  = "Fail"
        Error = "PlaybookFailed"
        Cause = "A playbook step failed. See the execution history."
      }
    }
  }
}

resource "aws_sfn_state_machine" "ir" {
  name       = "${local.name}-ir-playbook"
  role_arn   = aws_iam_role.sfn.arn
  definition = jsonencode(local.playbook)

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = true
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  depends_on = [aws_iam_role_policy_attachment.sfn]
}

# --- EventBridge rules -------------------------------------------------------
data "aws_iam_policy_document" "events_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "events" {
  name               = "${local.name}-events-start-playbook"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "events" {
  name = "${local.name}-start-playbook"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "states:StartExecution"
      Resource = aws_sfn_state_machine.ir.arn
    }]
  })
}

resource "aws_iam_role_policy_attachment" "events" {
  role       = aws_iam_role.events.name
  policy_arn = aws_iam_policy.events.arn
}

# 1. Anyone reading the honeytoken (except Macie's own scanner).
resource "aws_cloudwatch_event_rule" "honeytoken" {
  name        = "${local.name}-honeytoken-read"
  description = "Any read of the decoy PHI export starts incident response"

  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName   = ["GetObject", "HeadObject", "CopyObject"]
      requestParameters = {
        bucketName = [module.raw.id]
        key        = [local.honeytoken_key]
      }
      userIdentity = {
        sessionContext = {
          sessionIssuer = {
            userName = [{ "anything-but" = ["AWSServiceRoleForAmazonMacie"] }]
          }
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "honeytoken" {
  rule     = aws_cloudwatch_event_rule.honeytoken.name
  arn      = aws_sfn_state_machine.ir.arn
  role_arn = aws_iam_role.events.arn
}

# 2. High-severity GuardDuty findings.
resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${local.name}-guardduty-high"
  description = "GuardDuty findings with severity 7.0 or higher start incident response"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_high" {
  rule     = aws_cloudwatch_event_rule.guardduty_high.name
  arn      = aws_sfn_state_machine.ir.arn
  role_arn = aws_iam_role.events.arn
}

# 3. Macie found sensitive data OUTSIDE the raw PHI bucket -> email.
#    PHI inside the raw bucket is expected, so alerting on it would only
#    train people to ignore the emails (alert fatigue).
resource "aws_cloudwatch_event_rule" "macie_findings" {
  name        = "${local.name}-macie-phi-outside-raw"
  description = "Macie found sensitive data somewhere other than the raw PHI bucket"

  event_pattern = jsonencode({
    source        = ["aws.macie"]
    "detail-type" = ["Macie Finding"]
    detail = {
      resourcesAffected = {
        s3Bucket = {
          name = [{ "anything-but" = [module.raw.id] }]
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "macie_findings" {
  rule = aws_cloudwatch_event_rule.macie_findings.name
  arn  = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      type     = "$.detail.type"
      bucket   = "$.detail.resourcesAffected.s3Bucket.name"
      key      = "$.detail.resourcesAffected.s3Object.key"
      severity = "$.detail.severity.description"
    }
    input_template = "\"MACIE ALERT: <type> (<severity>) in s3://<bucket>/<key>. Review in the Macie console and remove the object if PHI is where it should not be.\""
  }
}
