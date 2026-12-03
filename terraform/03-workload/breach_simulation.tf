###############################################################################
# Breach simulation target
#
# phi-batch-export is a realistic "integration role" that was given more
# access than it needs (it can read the WHOLE raw bucket, including the
# archive/ prefix where the honeytoken lives). In the demo you play an
# attacker who stole a session for this role.
###############################################################################

resource "aws_iam_role" "batch_export" {
  name                 = "${local.name}-batch-export"
  description          = "Legacy nightly export job (over-privileged on purpose for the breach simulation)"
  assume_role_policy   = data.aws_iam_policy_document.same_account_assume.json
  max_session_duration = 3600

  # The IR playbook adds an inline quarantine policy that Terraform doesn't
  # know about; this lets terraform destroy remove the role anyway.
  force_detach_policies = true

  tags = {
    Purpose = "breach-simulation"
  }

  # The IR playbook rewrites this role's trust policy during containment.
  # Ignoring it stops Terraform from silently "un-quarantining" the role.
  # Use scripts/reset_breach_demo.py to restore it on purpose.
  lifecycle {
    ignore_changes = [assume_role_policy, tags]
  }
}

data "aws_iam_policy_document" "batch_export" {
  #checkov:skip=CKV_AWS_111:Intentionally over-privileged - this role is the breach-simulation target
  #checkov:skip=CKV_AWS_356:Intentionally over-privileged - this role is the breach-simulation target
  statement {
    sid       = "ReadAllRawPhi"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [module.raw.arn, "${module.raw.arn}/*"]
  }

  statement {
    sid       = "DecryptPhi"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  # Lets the demo show that the SCP blocks an attacker from disabling
  # GuardDuty even when IAM would allow it.
  statement {
    sid       = "OverlyBroadGuardDuty"
    actions   = ["guardduty:*"]
    resources = ["*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "batch_export" {
  name   = "${local.name}-batch-export"
  policy = data.aws_iam_policy_document.batch_export.json
}

resource "aws_iam_role_policy_attachment" "batch_export" {
  role       = aws_iam_role.batch_export.name
  policy_arn = aws_iam_policy.batch_export.arn
}
