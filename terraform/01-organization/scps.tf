###############################################################################
# Service Control Policies (guardrails)
# SCPs never apply to the management account, only to member accounts.
###############################################################################

# 1. Nobody can leave the organization, and the root user can't be used.
data "aws_iam_policy_document" "baseline" {
  statement {
    sid       = "DenyLeaveOrganization"
    effect    = "Deny"
    actions   = ["organizations:LeaveOrganization"]
    resources = ["*"]
  }

  statement {
    sid       = "DenyRootUser"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:root"]
    }
  }
}

# 2. Nobody except the admin role can switch off logging or detection.
data "aws_iam_policy_document" "protect_security_services" {
  statement {
    sid    = "ProtectSecurityServices"
    effect = "Deny"
    actions = [
      "cloudtrail:DeleteTrail",
      "cloudtrail:StopLogging",
      "cloudtrail:UpdateTrail",
      "cloudtrail:PutEventSelectors",
      "config:DeleteConfigurationRecorder",
      "config:DeleteDeliveryChannel",
      "config:StopConfigurationRecorder",
      "config:DeleteConformancePack",
      "guardduty:DeleteDetector",
      "guardduty:UpdateDetector",
      "guardduty:DisassociateFromMasterAccount",
      "guardduty:DisassociateFromAdministratorAccount",
      "securityhub:DisableSecurityHub",
      "securityhub:BatchDisableStandards",
      "macie2:DisableMacie",
      "macie2:UpdateMacieSession",
      "access-analyzer:DeleteAnalyzer",
    ]
    resources = ["*"]

    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = [local.admin_role_arn_pattern]
    }
  }
}

# 3. PHI protection: no one but the admin can open S3 to the public or
#    destroy/disable encryption keys.
data "aws_iam_policy_document" "protect_phi_data" {
  statement {
    sid    = "ProtectPublicAccessBlockAndKeys"
    effect = "Deny"
    actions = [
      "s3:PutAccountPublicAccessBlock",
      "s3:DeleteAccountPublicAccessBlock",
      "s3:PutBucketPublicAccessBlock",
      "s3:DeleteBucketPublicAccessBlock",
      "s3:DeleteBucketPolicy",
      "kms:ScheduleKeyDeletion",
      "kms:DisableKey",
      "kms:PutKeyPolicy",
    ]
    resources = ["*"]

    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = [local.admin_role_arn_pattern]
    }
  }
}

# 4. Only approved regions. Global services are excluded (NotAction) because
#    they always run from us-east-1 no matter where you call them.
data "aws_iam_policy_document" "region_guardrail" {
  statement {
    sid    = "DenyUnapprovedRegions"
    effect = "Deny"
    not_actions = [
      "a4b:*", "access-analyzer:*", "account:*", "acm:*", "aws-marketplace:*",
      "aws-portal:*", "budgets:*", "ce:*", "chatbot:*", "cloudfront:*",
      "config:*", "cur:*", "directconnect:*", "ec2:DescribeRegions",
      "fms:*", "globalaccelerator:*", "health:*", "iam:*", "kms:*",
      "networkmanager:*", "organizations:*", "pricing:*", "route53:*",
      "route53domains:*", "s3:GetAccountPublic*", "s3:ListAllMyBuckets",
      "s3:PutAccountPublic*", "shield:*", "sso:*", "sts:*", "support:*",
      "trustedadvisor:*", "waf:*", "waf-regional:*", "wafv2:*",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }

    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = [local.admin_role_arn_pattern]
    }
  }
}

locals {
  scps = {
    "phi-baseline"                  = data.aws_iam_policy_document.baseline.minified_json
    "phi-protect-security-services" = data.aws_iam_policy_document.protect_security_services.minified_json
    "phi-protect-phi-data"          = data.aws_iam_policy_document.protect_phi_data.minified_json
    "phi-region-guardrail"          = data.aws_iam_policy_document.region_guardrail.minified_json
  }

  ou_ids = {
    security  = aws_organizations_organizational_unit.security.id
    workloads = aws_organizations_organizational_unit.workloads.id
  }

  # Every SCP attached to every OU -> 8 attachments.
  scp_attachments = {
    for pair in setproduct(keys(local.scps), keys(local.ou_ids)) :
    "${pair[0]}-${pair[1]}" => { policy = pair[0], ou = pair[1] }
  }
}

resource "aws_organizations_policy" "scp" {
  for_each = local.scps

  name        = each.key
  description = "HIPAA PHI platform guardrail: ${each.key}"
  type        = "SERVICE_CONTROL_POLICY"
  content     = each.value
}

resource "aws_organizations_policy_attachment" "scp" {
  for_each = local.scp_attachments

  policy_id = aws_organizations_policy.scp[each.value.policy].id
  target_id = local.ou_ids[each.value.ou]
}
