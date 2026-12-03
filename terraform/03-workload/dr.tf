###############################################################################
# Disaster recovery: replicate raw PHI and de-identified data to us-west-2
# (HIPAA 164.308(a)(7) contingency plan; Config rule s3-bucket-replication-enabled)
#
# us-west-2 is the second region the phi-region-guardrail SCP allows.
# Replication only copies objects written AFTER it is enabled.
###############################################################################

provider "aws" {
  alias   = "dr"
  region  = var.dr_region
  profile = var.aws_profile

  assume_role {
    role_arn     = "arn:aws:iam::${var.workload_account_id}:role/${var.member_admin_role_name}"
    session_name = "terraform-phi-workload"
  }

  default_tags {
    tags = {
      Project            = "hipaa-phi-platform"
      ManagedBy          = "terraform"
      Stack              = "03-workload"
      DataClassification = "PHI-synthetic"
    }
  }
}

variable "dr_region" {
  description = "Second region for replicas. Must be allowed by the region SCP."
  type        = string
  default     = "us-west-2"
}

# One CMK in the DR region encrypts both replica buckets.
resource "aws_kms_key" "dr" {
  #checkov:skip=CKV2_AWS_64:Default key policy (account root + IAM policies) is intended; only the replication role uses this key
  provider                = aws.dr
  description             = "Encrypts DR replicas of PHI and de-identified data"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "dr" {
  provider      = aws.dr
  name          = "alias/${local.name}-dr"
  target_key_id = aws_kms_key.dr.key_id
}

locals {
  # Every bucket except forensics (Object Lock evidence stays single-region,
  # POA&M P-05). key_arn = null means the source uses SSE-S3.
  dr_sources = {
    raw = {
      bucket  = module.raw.id
      arn     = module.raw.arn
      key_arn = aws_kms_key.phi.arn
      expire  = 30
    }
    deid = {
      bucket  = module.deid.id
      arn     = module.deid.arn
      key_arn = aws_kms_key.analytics.arn
      expire  = 90
    }
    athena_results = {
      bucket  = module.athena_results.id
      arn     = module.athena_results.arn
      key_arn = aws_kms_key.analytics.arn
      expire  = 30
    }
    data_trail = {
      bucket  = module.data_trail_bucket.id
      arn     = module.data_trail_bucket.arn
      key_arn = aws_kms_key.phi.arn
      expire  = 90
    }
    config = {
      bucket  = module.config_bucket.id
      arn     = module.config_bucket.arn
      key_arn = null
      expire  = 90
    }
    access_logs = {
      bucket  = module.access_logs.id
      arn     = module.access_logs.arn
      key_arn = null
      expire  = 90
    }
  }
  dr_source_keys = distinct(compact([for s in local.dr_sources : s.key_arn]))
}

# Replica buckets reuse the hardened module (versioning, SSE-KMS, public access
# block, TLS-only policy, lifecycle), pointed at the DR region.
module "dr" {
  source    = "../modules/secure-bucket"
  for_each  = local.dr_sources
  providers = { aws = aws.dr }

  name        = "${local.name}-${replace(each.key, "_", "-")}-dr-${local.account_id}-${var.dr_region}"
  kms_key_arn = aws_kms_key.dr.arn
  expire_days = each.value.expire
}

moved {
  from = module.dr_raw
  to   = module.dr["raw"]
}

moved {
  from = module.dr_deid
  to   = module.dr["deid"]
}

locals {
  dr_destinations = { for k, m in module.dr : k => m.arn }
}

# --- Replication role ---------------------------------------------------------
data "aws_iam_policy_document" "replication_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "replication" {
  name               = "${local.name}-s3-replication"
  assume_role_policy = data.aws_iam_policy_document.replication_trust.json
}

data "aws_iam_policy_document" "replication" {
  statement {
    sid       = "ReadSourceConfig"
    actions   = ["s3:GetReplicationConfiguration", "s3:ListBucket"]
    resources = [for s in local.dr_sources : s.arn]
  }
  statement {
    sid       = "ReadSourceVersions"
    actions   = ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl", "s3:GetObjectVersionTagging"]
    resources = [for s in local.dr_sources : "${s.arn}/*"]
  }
  statement {
    sid       = "WriteReplicas"
    actions   = ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"]
    resources = [for arn in local.dr_destinations : "${arn}/*"]
  }
  statement {
    sid       = "DecryptSource"
    actions   = ["kms:Decrypt"]
    resources = local.dr_source_keys
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
  statement {
    sid       = "EncryptReplica"
    actions   = ["kms:Encrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.dr.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.dr_region}.amazonaws.com"]
    }
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "replication" {
  name   = "${local.name}-replicate-to-dr"
  policy = data.aws_iam_policy_document.replication.json
}

resource "aws_iam_role_policy_attachment" "replication" {
  role       = aws_iam_role.replication.name
  policy_arn = aws_iam_policy.replication.arn
}

resource "aws_s3_bucket_replication_configuration" "dr" {
  for_each = local.dr_sources
  bucket   = each.value.bucket
  role     = aws_iam_role.replication.arn

  rule {
    id     = "to-${var.dr_region}"
    status = "Enabled"
    filter {}

    delete_marker_replication {
      status = "Enabled"
    }

    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }

    destination {
      bucket        = local.dr_destinations[each.key]
      storage_class = "STANDARD"
      encryption_configuration {
        replica_kms_key_id = aws_kms_key.dr.arn
      }
    }
  }

  depends_on = [module.dr, aws_iam_role_policy_attachment.replication]
}
