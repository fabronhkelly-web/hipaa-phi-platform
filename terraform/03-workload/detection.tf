###############################################################################
# Detection + compliance: GuardDuty, Macie, Security Hub, Access Analyzer,
# AWS Config + HIPAA conformance pack, and a data-event CloudTrail.
###############################################################################

# --- GuardDuty (threat detection, incl. S3 data access anomalies) -----------
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Account-level detector; org-wide delegated admin is a POA&M item
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.this.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

# --- Macie (finds PHI/PII in S3) --------------------------------------------
resource "aws_macie2_account" "this" {
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = "ENABLED"
}

# Our synthetic medical record numbers look like MRN-12345678.
resource "aws_macie2_custom_data_identifier" "mrn" {
  name        = "${local.name}-medical-record-number"
  description = "Clinic medical record number (MRN-########)"
  regex       = "MRN-[0-9]{8}"

  depends_on = [aws_macie2_account.this]
}

# --- Security Hub ------------------------------------------------------------
resource "aws_securityhub_account" "this" {
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.this]

  # Large standards can stay PENDING longer than the provider's 3-minute
  # default (seen with NIST 800-53 in the landing-zone project).
  timeouts {
    create = "20m"
    delete = "20m"
  }
}

# --- IAM Access Analyzer (flags anything shared outside the account) --------
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${local.name}-account-analyzer"
  type          = "ACCOUNT"
}

# --- AWS Config + HIPAA conformance pack ------------------------------------
resource "aws_iam_service_linked_role" "config" {
  aws_service_name = "config.amazonaws.com"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "default"
  role_arn = aws_iam_service_linked_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "default"
  s3_bucket_name = module.config_bucket.id

  depends_on = [aws_config_configuration_recorder.this, module.config_bucket]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

# The AWS sample HIPAA template is larger than the 51,200-byte inline limit,
# so it is uploaded to S3 and referenced by URI.
resource "aws_s3_object" "hipaa_pack" {
  bucket = module.config_bucket.id
  key    = "conformance-packs/hipaa-security.yaml"
  source = "${path.module}/conformance-packs/hipaa-security.yaml"
  etag   = filemd5("${path.module}/conformance-packs/hipaa-security.yaml")
}

resource "aws_config_conformance_pack" "hipaa" {
  name            = "Operational-Best-Practices-for-HIPAA-Security"
  template_s3_uri = "s3://${module.config_bucket.id}/${aws_s3_object.hipaa_pack.key}"

  depends_on = [aws_config_configuration_recorder_status.this]
}

# --- CloudTrail: S3 DATA events for the raw PHI bucket ----------------------
# The organization trail (stack 02) records management events. This trail
# adds object-level reads/writes on PHI, which EventBridge needs to catch a
# honeytoken read within minutes.
resource "aws_cloudtrail" "phi_data" {
  #checkov:skip=CKV_AWS_67:Single-region on purpose - it only watches one regional bucket; the org trail is multi-region
  #checkov:skip=CKV_AWS_252:No SNS per-file notification needed
  name                          = local.data_trail_name
  s3_bucket_name                = module.data_trail_bucket.id
  kms_key_id                    = aws_kms_key.phi.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.data_trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_to_cwl.arn
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = true

  advanced_event_selector {
    name = "Object-level activity on the raw PHI bucket"

    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }

    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }

    field_selector {
      field       = "resources.ARN"
      starts_with = ["${module.raw.arn}/"]
    }
  }

  depends_on = [module.data_trail_bucket, aws_kms_key_policy.phi, aws_iam_role_policy_attachment.trail_to_cwl]
}
