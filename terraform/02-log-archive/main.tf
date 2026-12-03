###############################################################################
# Stack 02 - Log Archive + organization CloudTrail
#
#   - KMS key and S3 bucket (Object Lock / WORM) live in the LOG ARCHIVE account
#   - The organization trail itself is created in the MANAGEMENT account and
#     records API activity from every account in the organization
###############################################################################

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.0"
    }
  }
}

# Default provider = management account (your SSO profile)
provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project   = "hipaa-phi-platform"
      ManagedBy = "terraform"
      Stack     = "02-log-archive"
    }
  }
}

# Second provider = log archive account, reached by assuming the admin role
provider "aws" {
  alias   = "log_archive"
  region  = var.region
  profile = var.aws_profile

  assume_role {
    role_arn     = "arn:aws:iam::${var.log_archive_account_id}:role/${var.member_admin_role_name}"
    session_name = "terraform-log-archive"
  }

  default_tags {
    tags = {
      Project   = "hipaa-phi-platform"
      ManagedBy = "terraform"
      Stack     = "02-log-archive"
    }
  }
}

data "aws_caller_identity" "mgmt" {}
data "aws_organizations_organization" "org" {}

locals {
  mgmt_account_id = data.aws_caller_identity.mgmt.account_id
  org_id          = data.aws_organizations_organization.org.id
  trail_arn       = "arn:aws:cloudtrail:${var.region}:${local.mgmt_account_id}:trail/${var.trail_name}"
  bucket_name     = "phi-org-trail-${var.log_archive_account_id}-${var.region}"
}

# ----------------------------------------------------------------------------
# KMS key for CloudTrail (log archive account)
# ----------------------------------------------------------------------------
data "aws_iam_policy_document" "trail_key" {
  #checkov:skip=CKV_AWS_109:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_111:In a KMS key policy, Resource "*" means "this key only"
  #checkov:skip=CKV_AWS_356:In a KMS key policy, Resource "*" means "this key only"
  statement {
    sid       = "EnableIAMPolicies"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.log_archive_account_id}:root"]
    }
  }

  statement {
    sid       = "AllowCloudTrailToEncrypt"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:aws:cloudtrail:*:${local.mgmt_account_id}:trail/*"]
    }
  }

  statement {
    sid       = "AllowCloudTrailToDescribeKey"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]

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

resource "aws_kms_key" "trail" {
  provider = aws.log_archive

  description             = "Encrypts organization CloudTrail logs"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.trail_key.json
}

resource "aws_kms_alias" "trail" {
  provider = aws.log_archive

  name          = "alias/phi-org-trail"
  target_key_id = aws_kms_key.trail.key_id
}

# ----------------------------------------------------------------------------
# Log bucket (log archive account) - Object Lock keeps logs tamper-proof
# ----------------------------------------------------------------------------
data "aws_iam_policy_document" "trail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = ["arn:aws:s3:::${local.bucket_name}"]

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

  statement {
    sid     = "AWSCloudTrailWrite"
    actions = ["s3:PutObject"]
    resources = [
      "arn:aws:s3:::${local.bucket_name}/AWSLogs/${local.mgmt_account_id}/*",
      "arn:aws:s3:::${local.bucket_name}/AWSLogs/${local.org_id}/*",
    ]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

module "trail_bucket" {
  source = "../modules/secure-bucket"

  providers = {
    aws = aws.log_archive
  }

  name                   = local.bucket_name
  kms_key_arn            = aws_kms_key.trail.arn
  object_lock_days       = var.object_lock_days
  expire_days            = 365
  extra_policy_documents = [data.aws_iam_policy_document.trail_bucket.json]
}

# ----------------------------------------------------------------------------
# Organization trail (management account)
# ----------------------------------------------------------------------------
resource "aws_cloudtrail" "org" {
  #checkov:skip=CKV_AWS_252:Per-file SNS notifications are not needed
  name                          = var.trail_name
  s3_bucket_name                = module.trail_bucket.id
  kms_key_id                    = aws_kms_key.trail.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.org_trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.org_trail_to_cwl.arn
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  # The bucket policy must exist before CloudTrail checks the bucket.
  depends_on = [module.trail_bucket, aws_iam_role_policy.org_trail_to_cwl]
}
