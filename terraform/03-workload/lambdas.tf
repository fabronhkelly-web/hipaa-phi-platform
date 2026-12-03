###############################################################################
# Lambda functions: ingest, de-identify, incident-response playbook
###############################################################################

data "archive_file" "ingest" {
  type        = "zip"
  source_file = "${path.module}/../../lambdas/ingest/handler.py"
  output_path = "${path.module}/build/ingest.zip"
}

data "archive_file" "deidentify" {
  type        = "zip"
  source_file = "${path.module}/../../lambdas/deidentify/handler.py"
  output_path = "${path.module}/build/deidentify.zip"
}

data "archive_file" "ir_playbook" {
  type        = "zip"
  source_file = "${path.module}/../../lambdas/ir_playbook/handler.py"
  output_path = "${path.module}/build/ir_playbook.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# Log groups are created by Terraform (not by Lambda) so they get KMS
# encryption and a retention period.
locals {
  lambda_names = {
    ingest      = "${local.name}-ingest"
    deidentify  = "${local.name}-deidentify"
    ir_parse    = "${local.name}-ir-parse"
    ir_contain  = "${local.name}-ir-contain"
    ir_preserve = "${local.name}-ir-preserve"
  }
}

resource "aws_cloudwatch_log_group" "lambda" {
  for_each = local.lambda_names

  name              = "/aws/lambda/${each.value}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

# ============================================================================
# 1. INGEST - API Gateway -> Lambda -> raw PHI bucket
# ============================================================================
resource "aws_iam_role" "ingest" {
  name               = "${local.name}-ingest-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "ingest" {
  statement {
    sid       = "WriteRawBundlesOnly"
    actions   = ["s3:PutObject"]
    resources = ["${module.raw.arn}/fhir/bundle/*"]
  }

  statement {
    sid       = "UsePhiKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda["ingest"].arn}:*"]
  }

  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "ingest" {
  name   = "${local.name}-ingest"
  policy = data.aws_iam_policy_document.ingest.json
}

resource "aws_iam_role_policy_attachment" "ingest" {
  role       = aws_iam_role.ingest.name
  policy_arn = aws_iam_policy.ingest.arn
}

resource "aws_lambda_function" "ingest" {
  #checkov:skip=CKV_AWS_117:Not VPC-attached by design - no VPC data path; documented in docs/poam.md
  #checkov:skip=CKV_AWS_115:New accounts have a 10-concurrency limit, reserving concurrency would fail
  #checkov:skip=CKV_AWS_116:Synchronous API invocation - errors return to the caller, a DLQ is never used
  #checkov:skip=CKV_AWS_272:Code signing is a POA&M item (docs/poam.md)
  function_name    = local.lambda_names.ingest
  description      = "Validates FHIR bundles and stores them in the raw PHI bucket"
  role             = aws_iam_role.ingest.arn
  runtime          = local.lambda_runtime
  handler          = "handler.handler"
  filename         = data.archive_file.ingest.output_path
  source_code_hash = data.archive_file.ingest.output_base64sha256
  timeout          = 15
  memory_size      = 256
  kms_key_arn      = aws_kms_key.phi.arn

  environment {
    variables = {
      RAW_BUCKET  = module.raw.id
      KMS_KEY_ARN = aws_kms_key.phi.arn
    }
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy_attachment.ingest]
}

# ============================================================================
# 2. DE-IDENTIFY - raw bucket event -> Lambda -> de-identified bucket
# ============================================================================
resource "aws_sqs_queue" "deidentify_dlq" {
  name                      = "${local.name}-deidentify-dlq"
  kms_master_key_id         = aws_kms_key.phi.arn
  message_retention_seconds = 1209600
}

resource "aws_iam_role" "deidentify" {
  name               = "${local.name}-deidentify-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "deidentify" {
  statement {
    sid       = "ReadRawBundles"
    actions   = ["s3:GetObject"]
    resources = ["${module.raw.arn}/fhir/bundle/*"]
  }

  statement {
    sid       = "WriteDeidRecords"
    actions   = ["s3:PutObject"]
    resources = ["${module.deid.arn}/patients/*"]
  }

  statement {
    sid       = "DecryptPhi"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  statement {
    sid       = "EncryptAnalytics"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.analytics.arn]
  }

  statement {
    sid       = "DeadLetterQueue"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.deidentify_dlq.arn]
  }

  statement {
    sid       = "DlqKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda["deidentify"].arn}:*"]
  }

  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "deidentify" {
  name   = "${local.name}-deidentify"
  policy = data.aws_iam_policy_document.deidentify.json
}

resource "aws_iam_role_policy_attachment" "deidentify" {
  role       = aws_iam_role.deidentify.name
  policy_arn = aws_iam_policy.deidentify.arn
}

resource "aws_lambda_function" "deidentify" {
  #checkov:skip=CKV_AWS_117:Not VPC-attached by design; documented in docs/poam.md
  #checkov:skip=CKV_AWS_115:New accounts have a 10-concurrency limit
  #checkov:skip=CKV_AWS_272:Code signing is a POA&M item (docs/poam.md)
  function_name    = local.lambda_names.deidentify
  description      = "HIPAA Safe Harbor de-identification of FHIR bundles"
  role             = aws_iam_role.deidentify.arn
  runtime          = local.lambda_runtime
  handler          = "handler.handler"
  filename         = data.archive_file.deidentify.output_path
  source_code_hash = data.archive_file.deidentify.output_base64sha256
  timeout          = 60
  memory_size      = 256
  kms_key_arn      = aws_kms_key.phi.arn

  environment {
    variables = {
      DEID_BUCKET = module.deid.id
      KMS_KEY_ARN = aws_kms_key.analytics.arn
    }
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.deidentify_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy_attachment.deidentify]
}

resource "aws_lambda_permission" "s3_invoke_deidentify" {
  statement_id   = "AllowRawBucketInvoke"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.deidentify.function_name
  principal      = "s3.amazonaws.com"
  source_arn     = module.raw.arn
  source_account = local.account_id
}

resource "aws_s3_bucket_notification" "raw" {
  bucket = module.raw.id

  lambda_function {
    lambda_function_arn = aws_lambda_function.deidentify.arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "fhir/bundle/"
    filter_suffix       = ".json"
  }

  depends_on = [aws_lambda_permission.s3_invoke_deidentify]
}

# ============================================================================
# 3. INCIDENT RESPONSE - three small functions from one file
# ============================================================================
resource "aws_iam_role" "ir" {
  name               = "${local.name}-ir-playbook-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "ir" {
  statement {
    sid = "QuarantineRoles"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:PutRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:TagRole",
    ]
    resources = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/*"]
  }

  # Belt and braces: even if the code had a bug, it could never lock out
  # the admin role, SSO roles, or its own role.
  statement {
    sid    = "NeverTouchProtectedRoles"
    effect = "Deny"
    actions = [
      "iam:PutRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:TagRole",
    ]
    resources = [
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/${var.member_admin_role_name}",
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/aws-reserved/*",
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/aws-service-role/*",
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/${local.name}-ir-playbook-lambda",
    ]
  }

  statement {
    sid       = "LookupRecentActivity"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }

  statement {
    sid       = "WriteEvidence"
    actions   = ["s3:PutObject"]
    resources = ["${module.forensics.arn}/evidence/*"]
  }

  statement {
    sid       = "UsePhiKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }

  statement {
    sid     = "Logs"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [
      "${aws_cloudwatch_log_group.lambda["ir_parse"].arn}:*",
      "${aws_cloudwatch_log_group.lambda["ir_contain"].arn}:*",
      "${aws_cloudwatch_log_group.lambda["ir_preserve"].arn}:*",
    ]
  }

  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "ir" {
  name   = "${local.name}-ir-playbook"
  policy = data.aws_iam_policy_document.ir.json
}

resource "aws_iam_role_policy_attachment" "ir" {
  role       = aws_iam_role.ir.name
  policy_arn = aws_iam_policy.ir.arn
}

locals {
  ir_functions = {
    ir_parse    = "handler.parse"
    ir_contain  = "handler.contain"
    ir_preserve = "handler.preserve"
  }
}

resource "aws_lambda_function" "ir" {
  #checkov:skip=CKV_AWS_117:Not VPC-attached by design; documented in docs/poam.md
  #checkov:skip=CKV_AWS_115:New accounts have a 10-concurrency limit
  #checkov:skip=CKV_AWS_116:Invoked synchronously by Step Functions, which retries and catches errors
  #checkov:skip=CKV_AWS_272:Code signing is a POA&M item (docs/poam.md)
  for_each = local.ir_functions

  function_name    = local.lambda_names[each.key]
  description      = "Incident response playbook step: ${each.key}"
  role             = aws_iam_role.ir.arn
  runtime          = local.lambda_runtime
  handler          = each.value
  filename         = data.archive_file.ir_playbook.output_path
  source_code_hash = data.archive_file.ir_playbook.output_base64sha256
  timeout          = 60
  memory_size      = 256
  kms_key_arn      = aws_kms_key.phi.arn

  environment {
    variables = {
      PROTECTED_ROLES  = join(",", concat(local.protected_roles, [aws_iam_role.ir.name]))
      FORENSICS_BUCKET = module.forensics.id
      KMS_KEY_ARN      = aws_kms_key.phi.arn
    }
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy_attachment.ir]
}
