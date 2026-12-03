###############################################################################
# Part 9 add-ons: CloudTrail -> CloudWatch Logs, Amazon Inspector, SSM setting
###############################################################################

# --- Data-event trail -> CloudWatch Logs (cloud-trail-cloud-watch-logs-enabled, CloudTrail.5)
resource "aws_cloudwatch_log_group" "data_trail" {
  name              = "/aws/cloudtrail/${local.data_trail_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

data "aws_iam_policy_document" "trail_to_cwl_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.data_trail_arn]
    }
  }
}

resource "aws_iam_role" "trail_to_cwl" {
  name               = "${local.name}-data-trail-to-cwl"
  assume_role_policy = data.aws_iam_policy_document.trail_to_cwl_trust.json
}

data "aws_iam_policy_document" "trail_to_cwl" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.data_trail.arn}:log-stream:*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "trail_to_cwl" {
  name   = "${local.name}-deliver-to-log-group"
  policy = data.aws_iam_policy_document.trail_to_cwl.json
}

resource "aws_iam_role_policy_attachment" "trail_to_cwl" {
  role       = aws_iam_role.trail_to_cwl.name
  policy_arn = aws_iam_policy.trail_to_cwl.arn
}

# --- Amazon Inspector: CVE scanning for the Lambdas (Inspector.1-4) --------------
# EC2 and ECR scanning cost nothing here because there are no instances or images.
resource "aws_inspector2_enabler" "this" {
  account_ids    = [local.account_id]
  resource_types = ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"]
}

# --- Block public sharing of SSM documents (SSM.7) -----------------------------
resource "aws_ssm_service_setting" "block_public_docs" {
  setting_id    = "arn:${data.aws_partition.current.partition}:ssm:${local.region}:${local.account_id}:servicesetting/ssm/documents/console/public-sharing-permission"
  setting_value = "Disable"
}
