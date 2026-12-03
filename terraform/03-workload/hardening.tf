###############################################################################
# Part 9 remediation, applied AFTER recording the "before" HIPAA score (73.10).
#
# Based on remediation/hardening.tf.txt, adjusted to the actual failing rules:
#   iam-password-policy             -> account password policy
#   ec2-ebs-encryption-by-default   -> EBS volumes encrypted by default
#   s3-event-notifications-enabled  -> EventBridge notifications on every bucket
#
# The guide's default-security-group fix is left out on purpose: the unused
# default VPC is deleted instead (see README), which also clears the IGW,
# route-table, subnet and flow-log rules that all pointed at that VPC.
###############################################################################

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}

# Send object events from the buckets that had no notifications to
# EventBridge. Free, and it gives detection rules a hook on every bucket.
# The raw bucket is not listed: it already has a notification (the
# de-identification Lambda trigger) and a bucket allows only one config.
locals {
  eventbridge_buckets = {
    deid           = module.deid.id
    athena_results = module.athena_results.id
    forensics      = module.forensics.id
    access_logs    = module.access_logs.id
    data_trail     = module.data_trail_bucket.id
    config         = module.config_bucket.id
  }
}

resource "aws_s3_bucket_notification" "eventbridge" {
  for_each    = local.eventbridge_buckets
  bucket      = each.value
  eventbridge = true
}
