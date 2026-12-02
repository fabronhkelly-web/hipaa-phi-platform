###############################################################################
# S3 buckets
###############################################################################

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Access log bucket -------------------------------------------------------
# S3 server access logs can only be delivered to a bucket that uses SSE-S3,
# so this one bucket uses AES256 instead of the customer-managed key.
data "aws_iam_policy_document" "access_logs" {
  statement {
    sid       = "S3ServerAccessLogsPolicy"
    actions   = ["s3:PutObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${local.bucket_names.access_logs}/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

module "access_logs" {
  source = "../modules/secure-bucket"

  name                   = local.bucket_names.access_logs
  kms_key_arn            = null
  expire_days            = 365
  extra_policy_documents = [data.aws_iam_policy_document.access_logs.json]
}

# --- Raw PHI bucket ----------------------------------------------------------
module "raw" {
  source = "../modules/secure-bucket"

  name              = local.bucket_names.raw
  kms_key_arn       = aws_kms_key.phi.arn
  access_logging    = true
  access_log_bucket = module.access_logs.id
  expire_days       = 30
}

# --- De-identified analytics bucket -----------------------------------------
module "deid" {
  source = "../modules/secure-bucket"

  name              = local.bucket_names.deid
  kms_key_arn       = aws_kms_key.analytics.arn
  access_logging    = true
  access_log_bucket = module.access_logs.id
  expire_days       = 90
}

# --- Athena query results ----------------------------------------------------
module "athena_results" {
  source = "../modules/secure-bucket"

  name              = local.bucket_names.athena_results
  kms_key_arn       = aws_kms_key.analytics.arn
  access_logging    = true
  access_log_bucket = module.access_logs.id
  expire_days       = 30
}

# --- Forensic evidence (WORM) -----------------------------------------------
module "forensics" {
  source = "../modules/secure-bucket"

  name              = local.bucket_names.forensics
  kms_key_arn       = aws_kms_key.phi.arn
  object_lock_days  = var.forensics_lock_days
  access_logging    = true
  access_log_bucket = module.access_logs.id
  expire_days       = 365
}

# --- Data-event CloudTrail bucket -------------------------------------------
data "aws_iam_policy_document" "data_trail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${local.bucket_names.data_trail}"]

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

  statement {
    sid       = "AWSCloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${local.bucket_names.data_trail}/AWSLogs/${local.account_id}/*"]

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
      values   = [local.data_trail_arn]
    }
  }
}

module "data_trail_bucket" {
  source = "../modules/secure-bucket"

  name                   = local.bucket_names.data_trail
  kms_key_arn            = aws_kms_key.phi.arn
  access_logging         = true
  access_log_bucket      = module.access_logs.id
  expire_days            = 365
  extra_policy_documents = [data.aws_iam_policy_document.data_trail_bucket.json]
}

# --- AWS Config delivery bucket ---------------------------------------------
# Config history is not PHI. SSE-S3 avoids giving Config's service-linked
# role access to the PHI key.
data "aws_iam_policy_document" "config_bucket" {
  statement {
    sid       = "AWSConfigBucketPermissionsCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${local.bucket_names.config}"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "AWSConfigBucketDelivery"
    actions   = ["s3:PutObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${local.bucket_names.config}/AWSLogs/${local.account_id}/Config/*"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

module "config_bucket" {
  source = "../modules/secure-bucket"

  name                   = local.bucket_names.config
  kms_key_arn            = null
  access_logging         = true
  access_log_bucket      = module.access_logs.id
  expire_days            = 365
  extra_policy_documents = [data.aws_iam_policy_document.config_bucket.json]
}

# --- Honeytoken (decoy) object in the raw PHI bucket -------------------------
resource "aws_s3_object" "honeytoken" {
  bucket                 = module.raw.id
  key                    = local.honeytoken_key
  content_type           = "application/json"
  server_side_encryption = "aws:kms"
  kms_key_id             = aws_kms_key.phi.arn

  content = jsonencode({
    note          = "DECOY OBJECT - SYNTHETIC. Any read of this file triggers incident response."
    exportedAt    = "2019-06-30T00:00:00Z"
    recordCount   = 48211
    resourceType  = "Bundle"
    canaryVersion = 1
  })

  depends_on = [module.raw]
}
