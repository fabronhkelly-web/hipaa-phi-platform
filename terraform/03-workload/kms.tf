###############################################################################
# Two customer-managed keys = two blast radiuses
#   phi       : raw PHI, evidence, logs, alerts. Analysts can NOT use it.
#   analytics : de-identified data + Athena results. Analysts can use it.
#
# The key policies are set with aws_kms_key_policy AFTER Macie is enabled,
# because KMS rejects a policy that names a role that doesn't exist yet
# (Macie's service-linked role is created when Macie is turned on).
###############################################################################

resource "aws_kms_key" "phi" {
  description             = "PHI data, incident evidence, logs and alerts"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "phi" {
  name          = "alias/${local.name}-phi"
  target_key_id = aws_kms_key.phi.key_id
}

resource "aws_kms_key" "analytics" {
  description             = "De-identified analytics data and Athena results"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "analytics" {
  name          = "alias/${local.name}-analytics"
  target_key_id = aws_kms_key.analytics.key_id
}

locals {
  macie_slr_arn = "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/aws-service-role/macie.amazonaws.com/AWSServiceRoleForAmazonMacie"
}

data "aws_iam_policy_document" "phi_key" {
  #checkov:skip=CKV_AWS_109:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_111:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_356:In a KMS key policy, Resource "*" means "this key only"
  statement {
    sid       = "EnableIAMPolicies"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "AllowCloudWatchLogs"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${data.aws_partition.current.partition}:logs:${local.region}:${local.account_id}:*"]
    }
  }

  statement {
    sid       = "AllowEventBridgeToEncryptedSNS"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }

  statement {
    sid       = "AllowCloudTrailDataTrail"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.data_trail_arn]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
  }

  statement {
    sid       = "AllowCloudTrailDescribeKey"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }

  statement {
    sid       = "AllowMacieToReadEncryptedObjects"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.macie_slr_arn]
    }
  }
}

data "aws_iam_policy_document" "analytics_key" {
  #checkov:skip=CKV_AWS_109:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_111:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_356:In a KMS key policy, Resource "*" means "this key only"
  statement {
    sid       = "EnableIAMPolicies"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "AllowMacieToReadEncryptedObjects"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.macie_slr_arn]
    }
  }
}

resource "aws_kms_key_policy" "phi" {
  key_id = aws_kms_key.phi.id
  policy = data.aws_iam_policy_document.phi_key.json

  depends_on = [aws_macie2_account.this]
}

resource "aws_kms_key_policy" "analytics" {
  key_id = aws_kms_key.analytics.id
  policy = data.aws_iam_policy_document.analytics_key.json

  depends_on = [aws_macie2_account.this]
}
