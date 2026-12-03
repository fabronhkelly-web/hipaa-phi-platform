###############################################################################
# Organization trail -> CloudWatch Logs in the management account
# (Config cloud-trail-cloud-watch-logs-enabled, Security Hub CloudTrail.5)
# An organization trail's log group must live in the management account.
###############################################################################

resource "aws_cloudwatch_log_group" "org_trail" {
  #checkov:skip=CKV_AWS_158:Management-event copy for alarms only; the system of record is the KMS-encrypted Object Lock bucket (POA&M P-16)
  name              = "/aws/cloudtrail/${var.trail_name}"
  retention_in_days = 365
}

data "aws_iam_policy_document" "org_trail_to_cwl_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_iam_role" "org_trail_to_cwl" {
  name               = "${var.trail_name}-to-cwl"
  assume_role_policy = data.aws_iam_policy_document.org_trail_to_cwl_trust.json
}

data "aws_iam_policy_document" "org_trail_to_cwl" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.org_trail.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "org_trail_to_cwl" {
  name   = "deliver-to-log-group"
  role   = aws_iam_role.org_trail_to_cwl.id
  policy = data.aws_iam_policy_document.org_trail_to_cwl.json
}
